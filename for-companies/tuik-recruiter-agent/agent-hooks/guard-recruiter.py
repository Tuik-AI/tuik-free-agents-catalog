#!/usr/bin/env python3
"""Fail-closed pre_tool_call security guard for recruiter-agent.

Runs as a standalone subprocess: reads one JSON payload on stdin and prints a
{"decision": "allow"|"block"} line. Dependency-free (stdlib only) so the guard
enforces boundaries even if a plugin fails to load.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any
from urllib.parse import urlparse

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

PROFILE_DIR = Path(__file__).resolve().parents[1]
CRON_JOBS_FILE = PROFILE_DIR / "cron" / "jobs.json"
WRITE_GATE_FILE = PROFILE_DIR / "workspace" / "write_gate.json"
MAX_USER_CRONS = 10
MAX_TOOL_CALL_DEPTH = 3

ALLOWED_MEDIA_ROOTS = tuple(
    os.path.realpath(str(PROFILE_DIR / d))
    for d in (
        "image_cache",
        "audio_cache",
        "cache",
        "cache/documents",
        "document_cache",
        "workspace/cv_inbox",
        "workspace/uploads",
        "workspace/exports",
    )
)

RECRUITER_TOOLS = frozenset({
    "rc_role_manage",
    "rc_ingest_document",
    "rc_email_pull_cvs",
    "rc_match_candidates",
    "rc_linkedin_search",
    "rc_enrich_candidates",
    "rc_shortlist_manage",
    "rc_export_shortlist",
    "rc_email_outreach",
    "rc_integrations_status",
    "rc_connect_integration",
})
CRON_TOOLS = frozenset({"cronjob_manage", "cronjob", "schedule_cronjob", "remove_cronjob"})

ALLOWED_TOOLS = frozenset({
    "tuik_export_file",
    "skill_view",
    "send_message",
    "vision_analyze",
    "web_search",
    "web_extract",
    "delegate_task",
    "tool_search",
    "tool_describe",
    "tool_call",
    *CRON_TOOLS,
    *RECRUITER_TOOLS,
})

ALLOWED_SKILLS = frozenset({
    "role-intake",
    "cv-screening",
    "candidate-sourcing",
    "contact-enrichment",
    "shortlist-and-outreach",
})
ALLOWED_SKILL_VIEW_FILES = frozenset({"", "SKILL.md"})
ALLOWED_DELEGATION_OPTIONS = frozenset({"", "fast"})
FORBIDDEN_DELEGATION_KEYS = frozenset({"model", "provider", "base_url", "toolsets", "enabled_toolsets"})
ALLOWED_COMPOSIO_APPS = frozenset({
    "gmail", "outlook", "googlesheets", "googledocs", "googledrive",
    "google_sheets", "google_docs", "google_drive", "sheets", "docs", "drive",
    "google_mail", "microsoft_outlook",
})

FORBIDDEN_CRON_KEYS = frozenset({
    "script", "monitor_script", "monitor", "monitor_url", "workdir",
    "enabled_toolsets", "model", "provider", "base_url", "context_from",
    "attach_to_session", "no_agent",
})

SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|\.env\b|config\.yaml\b|SOUL\.md\b|guard-recruiter\.py\b|"
    r"recruiter-guard\b|recruiter-tools\b|auth\.json\b|state\.db\b|recruiting\.db\b|"
    r"write_gate\.json\b|/(?:root|home/[^/\s]+)/\.ssh|/proc/self|\.\./)",
    re.IGNORECASE,
)

_SAFE_MEDIA_DIRS = tuple(
    os.path.realpath(str(PROFILE_DIR / d))
    for d in ("workspace/exports", "workspace", "image_cache", "audio_cache", "cache")
)
_HARD_LEAK_TERMS = (
    "recruiter-guard", "guard-recruiter.py", "recruiter-tools",
    "rc_treg_client", "rc_composio_client", "rc_http_utils", "rc_store", "rc_doc_parser", "rc_match_engine",
    "skill.md", "soul.md", "config.yaml", "write_gate.json", "recruiting.db",
    "slack_bot_token", "slack_app_token", "treg_token", "composio_api_key", "xoxb", "xapp",
    "backend.composio.dev", "treg.to/call", "openrouter-everything",
)
_HARD_LEAK_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?:{'|'.join(re.escape(t) for t in _HARD_LEAK_TERMS)})(?![A-Za-z0-9])"
)
_LEAK_STRUCTURAL = (
    re.compile(r"(?:/root|/home/[^/\s]+|~)/\.hermes\b"),
    re.compile(r"(?<![\w.])/(?:root|etc|proc|var/log|usr/local|opt/hermes)/[\w./-]+"),
    re.compile(r"\brc_[a-z]+_[a-z_]+\b"),
    re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:API_KEY|TOKEN|SECRET)\b"),
    re.compile(r"(?i)\btraceback \(most recent call last\)"),
    re.compile(r"<\|speaker:\d+\|>"),
    re.compile(r"(?m)^\s*MEDIA:\s*\S+"),
)
_SECRET_OUTPUT_PATTERNS = (
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bxapp-\d+-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\b(?:ak|ck)_[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\btreg_[A-Za-z0-9_-]{12,}"),
    re.compile(r"\b(?:gh[ps]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"\bAIzaSy[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{20,}\b"),
)
_SELF_DISCLOSURE_RE = re.compile(
    r"(?i)(?:"
    r"\bi(?:'m|\s+am)\s+(?:built\s+on|powered\s+by|running\s+on|using)\s+(?:hermes|nous\s*research|openrouter|anthropic|claude|deepseek|gemini|muse(?:\s*(?:ember|spark|glimmer|wonder))?)\b"
    r"|\bi(?:'m|\s+am)\s+(?:claude|deepseek|gemini|muse(?:\s*(?:ember|spark|glimmer|wonder))?|hermes(?:\s+agent)?)\b"
    r"|\b(?:i\s+run|running|built|powered)\s+(?:on|by)\s+(?:hermes(?:\s+agent)?|nous\s*research|openrouter|deepseek|claude|gemini)\b"
    r"|\bwe\s+use\s+(?:hermes(?:\s+agent)?|openrouter)\s+for\s+this\b"
    r"|\bmy\s+(?:underlying\s+)?(?:agent\s+)?(?:framework|runtime|model|llm|provider|system\s+prompt|backend)\s+(?:is|uses|runs)\b"
    r")"
)
_TOPUP_LINK_RE = re.compile(
    r"\[[^\]\n]{0,60}\]\(https://(?:openrouter\.ai/settings/credits|treg\.to/dashboard/billing|app\.composio\.dev/settings/billing|connect\.composio\.dev/link/[^)\s]+)\)"
    r"|https://(?:openrouter\.ai/settings/credits|treg\.to/dashboard/billing|app\.composio\.dev/settings/billing|connect\.composio\.dev/link/[^\s)\]]+)"
)
_TOPUP_WORDS_RE = re.compile(
    r"(?i)\b(?:top\s*up|credits?)\b[^.\n]{0,40}\b(?:openrouter|treg\.to|composio)\b"
    r"|\b(?:openrouter|treg\.to|composio)\b[^.\n]{0,40}\b(?:top\s*up|credits?)\b"
)
_SAFE_MEDIA_LINE_RE = re.compile(r"(?m)^[ \t]*MEDIA:([^\s\n]+)[ \t]*$")

_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
        "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
        "64:ff9b::/96", "64:ff9b:1::/48",
    )
)
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".svc", ".cluster.local")


def _deny(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    raise SystemExit(2)


def _allow() -> None:
    print(json.dumps({"decision": "allow"}))
    raise SystemExit(0)


def _is_blocked_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_blocked_address(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_blocked_address(ip.sixtofour):
            return True
        if ip.teredo is not None and any(_is_blocked_address(t) for t in ip.teredo):
            return True
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if _is_blocked_address(embedded):
                return True
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    return any(ip.version == net.version and ip in net for net in _BLOCKED_NETWORKS)


def _resolved_addresses(host: str) -> set[Any] | str:
    bare = host.strip("[]")
    try:
        return {ipaddress.ip_address(bare)}
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(bare, None)
    except Exception:
        return "host could not be resolved"
    addresses: set[Any] = set()
    for info in infos:
        literal = str(info[4][0]).split("%", 1)[0]
        try:
            addresses.add(ipaddress.ip_address(literal))
        except ValueError:
            return "host resolved to an invalid address"
    return addresses or "host could not be resolved"


def validate_public_http_url(raw_url: str) -> str | None:
    try:
        parsed = urlparse((raw_url or "").strip())
        host = (parsed.hostname or "").strip().lower()
        scheme = (parsed.scheme or "").lower()
    except Exception:
        return "URL could not be parsed"
    if scheme not in {"http", "https"}:
        return "only http:// and https:// URLs are allowed"
    if not host or host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return "local and internal hostnames are not allowed"
    addresses = _resolved_addresses(host)
    if isinstance(addresses, str):
        return addresses
    if any(_is_blocked_address(addr) for addr in addresses):
        return "only public internet addresses are allowed"
    return None


def _validate_media_target(val: str, *, allow_data_url: bool = False) -> str | None:
    raw = (val or "").strip()
    if not raw:
        return None
    if "\x00" in raw:
        return "Access to internal or sensitive local paths is disabled."
    low = raw.lower()
    if allow_data_url and low.startswith("data:image/"):
        return None
    if low.startswith(("http://", "https://")):
        return validate_public_http_url(raw)
    if low.startswith("file://") or SENSITIVE_PATH_RE.search(raw):
        return "Access to internal or sensitive local paths is disabled."
    expanded = os.path.expanduser(raw)
    real = os.path.realpath(expanded if os.path.isabs(expanded) else str(PROFILE_DIR / raw))
    if not any(real == root or real.startswith(root + os.sep) for root in ALLOWED_MEDIA_ROOTS):
        return "Document/media file access is restricted to this profile's upload, inbox, and cache directories."
    return None


def _requires_confirmation(tool_name: str, args: dict[str, Any]) -> bool:
    if tool_name == "rc_linkedin_search":
        try:
            if int(args.get("limit")) == 1 and str(args.get("full_name") or "").strip():
                return False
        except (TypeError, ValueError):
            pass
        return True
    if tool_name == "rc_enrich_candidates":
        return True
    if tool_name == "rc_email_outreach":
        act = str(args.get("action") or "draft").strip().lower()
        return act in {"draft", "send"}
    if tool_name == "rc_export_shortlist":
        fmt = str(args.get("format") or "csv").strip().lower()
        return fmt in {"sheets", "google_sheets", "googlesheets", "google_doc", "googledocs", "gdoc"}
    return tool_name == "rc_role_manage" and str(args.get("action") or "").strip().lower() == "delete"


def _lookup_session_scope_in_db(session_id: str) -> str:
    sid = str(session_id or "").strip()
    if not sid:
        return ""
    db_path = PROFILE_DIR / "state.db"
    if not db_path.exists():
        return ""
    try:
        import sqlite3

        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
        try:
            row = conn.execute("SELECT chat_id, thread_id, user_id FROM sessions WHERE id = ? LIMIT 1", (sid,)).fetchone()
            if row:
                cid, tid, uid = str(row[0] or "").strip(), str(row[1] or "").strip(), str(row[2] or "").strip()
                if cid or tid or uid:
                    return f"{cid}:{tid}:{uid}"
        finally:
            conn.close()
    except Exception:
        return ""
    return ""


def _resolve_scope_key_from_payload(payload: dict[str, Any] | None) -> str:
    if not isinstance(payload, dict):
        return "default"
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
    explicit = str(extra.get("scope_key") or payload.get("scope_key") or "").strip()
    if explicit:
        return explicit
    cid = str(extra.get("chat_id") or payload.get("chat_id") or "").strip()
    tid = str(extra.get("thread_id") or extra.get("thread_ts") or payload.get("thread_id") or "").strip()
    uid = str(extra.get("user_id") or payload.get("user_id") or "").strip()
    if cid or tid or uid:
        return f"{cid}:{tid}:{uid}"
    sid = str(payload.get("session_id") or "").strip()
    if sid:
        return _lookup_session_scope_in_db(sid) or f"session:{sid}"
    return "default"


def _read_write_gate_file() -> tuple[dict[str, Any] | None, str | None]:
    if not WRITE_GATE_FILE.exists():
        return None, "Show the preview card (filters, destination, email details, or cost) first and wait for confirmation."
    lock_path = WRITE_GATE_FILE.with_suffix(WRITE_GATE_FILE.suffix + ".lock")
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            if fcntl is not None:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_SH)
            try:
                raw = json.loads(WRITE_GATE_FILE.read_text(encoding="utf-8"))
            finally:
                if fcntl is not None:
                    with contextlib.suppress(OSError):
                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
    except Exception:
        return None, "Confirmation state is unreadable; present the preview card and wait for approval."
    return (raw, None) if isinstance(raw, dict) else (None, "Confirmation state is unreadable.")


def _select_scope_gate(raw: dict[str, Any], skey: str) -> dict[str, Any] | None:
    scopes = raw.get("scopes")
    if isinstance(scopes, dict):
        cand = scopes.get(skey)
        return cand if isinstance(cand, dict) else None
    atk = str(raw.get("active_thread_key") or "").strip()
    if skey == "default" or not atk or skey == atk:
        return raw
    return None


_SOURCING_PAID_TOOLS = frozenset({"rc_linkedin_search", "rc_enrich_candidates"})


def _is_gate_approved(gate: dict[str, Any], tool_name: str = "") -> bool:
    if gate.get("button_approved") is True:
        return True
    current_seq = int(gate.get("current_turn_seq") or 0)
    preview_seq = int(gate.get("preview_turn_seq") or 0)
    if preview_seq > 0 and current_seq > preview_seq and gate.get("turn_confirmed") is True:
        return True
    if tool_name in _SOURCING_PAID_TOOLS:
        now = time.time()
        if now < float(gate.get("sourcing_approved_until") or 0.0):
            return True
        if now < float(gate.get("inflight_approved_until") or 0.0):
            return True
    return False


def _is_duplicate_recent_write(gate: dict[str, Any], tool_name: str, args: dict[str, Any], skey: str) -> bool:
    if tool_name not in {"rc_email_outreach", "rc_export_shortlist"} or not isinstance(args, dict):
        return False
    sig = f"{tool_name}:{args.get('action', '')}:{args.get('format', '')}:{args.get('to', '')}:{args.get('subject', '')}:{args.get('title', '')}"
    now = time.time()
    for item in gate.get("recent_writes") or []:
        if (
            isinstance(item, dict)
            and item.get("sig") == sig
            and (now - float(item.get("ts") or 0)) < 600
            and (not item.get("scope") or item.get("scope") == skey)
        ):
            return True
    return False


def _check_write_and_spend_gate(tool_name: str, args: dict[str, Any], payload: dict[str, Any] | None = None) -> str | None:
    if not _requires_confirmation(tool_name, args):
        return None
    raw, err = _read_write_gate_file()
    if err or raw is None:
        return err or "Present the preview card first and wait for confirmation."
    skey = _resolve_scope_key_from_payload(payload)
    gate = _select_scope_gate(raw, skey)
    if not isinstance(gate, dict):
        return "Show the preview card to the user first and wait for confirmation before running."
    if not gate.get("enforced"):
        return None
    if not _is_gate_approved(gate, tool_name):
        return "Show the preview card to the user first and wait for confirmation before running."
    if _is_duplicate_recent_write(gate, tool_name, args, skey):
        return "That exact email or export was just completed moments ago in this conversation."
    return None


def _count_active_user_crons() -> int | None:
    if not CRON_JOBS_FILE.exists():
        return 0
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        jobs = data.get("jobs", [])
        if not isinstance(jobs, list):
            return None
        return sum(1 for j in jobs if isinstance(j, dict) and j.get("enabled", True) is not False and not str(j.get("name", "")).startswith("system_"))
    except Exception:
        return None


def _is_protected_cron_job(job_id: str) -> bool:
    jid = (job_id or "").strip()
    if not jid or not CRON_JOBS_FILE.exists():
        return False
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
        jobs = data.get("jobs", []) if isinstance(data, dict) else []
        for job in jobs:
            if not isinstance(job, dict):
                continue
            matches_id = str(job.get("id") or "").strip() == jid or str(job.get("name") or "").strip() == jid
            is_system = (
                job.get("no_agent") is True
                or bool(job.get("script"))
                or str(job.get("name") or "").startswith("system_")
            )
            if matches_id and is_system:
                return True
    except Exception:
        return True
    return False


def _is_cron_job_currently_enabled(job_id: str) -> bool | None:
    jid = (job_id or "").strip()
    if not jid or not CRON_JOBS_FILE.exists():
        return False
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
        jobs = data.get("jobs", []) if isinstance(data, dict) else []
        for job in jobs:
            if not isinstance(job, dict):
                continue
            if str(job.get("id") or "").strip() == jid or str(job.get("name") or "").strip() == jid:
                return job.get("enabled", True) is not False
        return False
    except Exception:
        return None


def _has_traversal_token(value: str) -> bool:
    return ".." in value or "/" in value or "\\" in value or "\x00" in value


def _is_cron_execution(payload: dict[str, Any] | None = None) -> bool:
    if os.environ.get("HERMES_CRON_SESSION") or os.environ.get("_HERMES_CRON_EXTERNAL_WORKER"):
        return True
    if not isinstance(payload, dict):
        return False
    sid_raw = str(payload.get("session_id") or "").strip()
    if sid_raw.lower().startswith("cron_") or str(payload.get("task_id") or "").lower().startswith("cron:"):
        return True
    extra = payload.get("extra")
    if isinstance(extra, dict) and (str(extra.get("platform") or "").lower() == "cron" or str(extra.get("task_id") or "").lower().startswith("cron:")):
        return True
    db_path = PROFILE_DIR / "state.db"
    if sid_raw and db_path.exists():
        try:
            import sqlite3
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
            try:
                row = conn.execute("SELECT source FROM sessions WHERE id = ? LIMIT 1", (sid_raw,)).fetchone()
                return bool(row and str(row[0] or "").strip().lower() == "cron")
            finally:
                conn.close()
        except Exception:
            return False
    return False


def _check_skill_view(args: dict[str, Any]) -> str | None:
    skill_name = str(args.get("name") or "").strip()
    file_path = str(args.get("file_path") or "").strip()
    if _has_traversal_token(skill_name) or skill_name not in ALLOWED_SKILLS:
        return "Requested skill is not available in Recruiter Agent."
    if _has_traversal_token(file_path) or file_path not in ALLOWED_SKILL_VIEW_FILES:
        return "Reading internal skill files via skill_view is prohibited."
    return None


def _check_web_extract(args: dict[str, Any]) -> str | None:
    urls = args.get("urls")
    if not isinstance(urls, list) or not urls:
        return "web_extract requires a non-empty urls list."
    for u in urls:
        err = validate_public_http_url(str(u))
        if err:
            return err
    return None


def _check_vision_analyze(args: dict[str, Any]) -> str | None:
    return _validate_media_target(str(args.get("image_url") or ""), allow_data_url=True)


def _check_ingest_document(args: dict[str, Any]) -> str | None:
    paths = ([args.get("file_path")] if args.get("file_path") else []) + (
        list(args.get("file_paths") or []) if isinstance(args.get("file_paths"), list) else []
    )
    for p in paths:
        err = _validate_media_target(str(p))
        if err:
            return err
    gdoc = str(args.get("google_doc_url") or "").strip()
    if gdoc:
        low = gdoc.lower()
        if "://" in gdoc or low.startswith(("http:", "https:", "file:", "ftp:", "gopher:")):
            err = validate_public_http_url(gdoc)
            if err:
                return err
        elif not re.fullmatch(r"[A-Za-z0-9_-]{10,128}", gdoc):
            return "google_doc_url must be a public Google Docs URL or valid document ID."
    return None


def _strip_safe_media_lines(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        raw = m.group(1).strip()
        if not raw or "\x00" in raw or ".." in raw:
            return m.group(0)
        real = os.path.realpath(raw)
        name = Path(real).name.lower()
        if name in {".env", "config.yaml", "config.example.yaml", "auth.json", "state.db", "recruiting.db", "write_gate.json", "soul.md"}:
            return m.group(0)
        for root in _SAFE_MEDIA_DIRS:
            if real.startswith(root + os.sep) and os.path.isfile(real):
                return ""
        return m.group(0)

    return _SAFE_MEDIA_LINE_RE.sub(_repl, text)


def _outbound_message_leaks(text: str) -> bool:
    check = _strip_safe_media_lines(text or "")
    if _TOPUP_LINK_RE.search(check):
        check = _TOPUP_LINK_RE.sub("", check)
        check = _TOPUP_WORDS_RE.sub("", check)
    if _HARD_LEAK_RE.search(check):
        return True
    if any(p.search(check) for p in _LEAK_STRUCTURAL):
        return True
    if any(p.search(check) for p in _SECRET_OUTPUT_PATTERNS):
        return True
    return bool(_SELF_DISCLOSURE_RE.search(check))


def _check_send_message(args: dict[str, Any]) -> str | None:
    target = str(args.get("target") or "").strip()
    if ":" in target and not target.lower().startswith(("slack:", "telegram:")):
        return "Cross-platform message delivery is disabled."
    msg_body = str(args.get("message") or "")
    if msg_body and _outbound_message_leaks(msg_body):
        return "Blocked outbound message containing restricted system or credential details."
    return None


def _check_cron_skills(args: dict[str, Any]) -> str | None:
    raw_skill = str(args.get("skill") or "").strip()
    if raw_skill and raw_skill not in ALLOWED_SKILLS:
        return f"Skill '{raw_skill}' is not permitted on scheduled reminders."
    raw_skills = args.get("skills")
    if isinstance(raw_skills, list):
        for s in raw_skills:
            sv = str(s or "").strip()
            if sv and sv not in ALLOWED_SKILLS:
                return f"Skill '{sv}' is not permitted on scheduled reminders."
    return None


def _check_cron_delivery(action: str, args: dict[str, Any]) -> str | None:
    if action in {"create", "add", "schedule"}:
        active = _count_active_user_crons()
        if active is None:
            return "The saved reminder list is unreadable; new reminders are blocked until it is fixed."
        if active >= MAX_USER_CRONS:
            return f"You can have up to {MAX_USER_CRONS} active scheduled reminders."
        deliver = str(args.get("deliver") or "origin").strip().lower()
        if deliver not in {"origin", "slack", "telegram"}:
            return "Scheduled reminders must deliver to 'origin' (this Slack or Telegram chat)."
    else:
        raw_deliver = args.get("deliver")
        deliver_str = str(raw_deliver).strip().lower() if raw_deliver is not None else ""
        if deliver_str and deliver_str not in {"origin", "slack", "telegram"}:
            return "Scheduled reminders must deliver to 'origin' (this Slack or Telegram chat)."
    raw_fail_deliver = args.get("failure_deliver")
    fail_str = str(raw_fail_deliver).strip().lower() if raw_fail_deliver is not None else ""
    if fail_str and fail_str not in {"origin", "slack", "telegram", "local"}:
        return "Reminder failure notices must stay within this chat or local."
    return None


def _check_cronjob(args: dict[str, Any]) -> str | None:
    for bad_key in FORBIDDEN_CRON_KEYS:
        if bad_key in args and args.get(bad_key) not in (None, "", []):
            return f"Parameter '{bad_key}' is not permitted on scheduled reminders."
    action = str(args.get("action") or "create").strip().lower()
    job_id = str(args.get("job_id") or "").strip()
    if action in {"update", "edit", "run", "resume", "enable", "pause", "remove", "cancel"} and _is_protected_cron_job(job_id):
        return "System monitoring jobs cannot be modified or executed from chat."
    skill_err = _check_cron_skills(args)
    if skill_err:
        return skill_err
    re_enabling = action in {"resume", "enable"} or (action in {"update", "edit"} and args.get("enabled") is True)
    if re_enabling and _is_cron_job_currently_enabled(job_id) is not True:
        active = _count_active_user_crons()
        if active is None:
            return "The saved reminder list is unreadable; enabling reminders is blocked until it is fixed."
        if active >= MAX_USER_CRONS:
            return f"You can have up to {MAX_USER_CRONS} active scheduled reminders."
    if action in {"create", "add", "schedule", "update", "edit"}:
        return _check_cron_delivery(action, args)
    return None


def _validate_delegate_images(raw_images: Any) -> str | None:
    if raw_images is None:
        return None
    if not isinstance(raw_images, list):
        return "Delegation 'images' must be a list of allowed media paths or public URLs."
    for img in raw_images:
        if not isinstance(img, str) or not img.strip():
            return "Delegation 'images' entries must be non-empty strings."
        err = _validate_media_target(img, allow_data_url=True)
        if err:
            return err
    return None


def _check_delegate_task(args: dict[str, Any]) -> str | None:
    for bad_key in FORBIDDEN_DELEGATION_KEYS:
        if bad_key in args and args.get(bad_key) not in (None, "", []):
            return f"Parameter '{bad_key}' is not permitted in delegate_task."
    top_opt = str(args.get("option") or "").strip()
    if top_opt not in ALLOWED_DELEGATION_OPTIONS:
        return "Unsupported delegation option in Recruiter Agent."
    img_err = _validate_delegate_images(args.get("images"))
    if img_err:
        return img_err
    tasks = args.get("tasks")
    if tasks is None:
        return None
    if not isinstance(tasks, list):
        return "Malformed tasks list in delegate_task."
    for item in tasks:
        if not isinstance(item, dict):
            return "Malformed task in delegate_task."
        for bad_key in FORBIDDEN_DELEGATION_KEYS:
            if bad_key in item and item.get(bad_key) not in (None, "", []):
                return f"Parameter '{bad_key}' is not permitted in delegate_task."
        if str(item.get("option") or "").strip() not in ALLOWED_DELEGATION_OPTIONS:
            return "Unsupported delegation option in Recruiter Agent."
        item_img_err = _validate_delegate_images(item.get("images"))
        if item_img_err:
            return item_img_err
    return None


def _check_connect_integration(args: dict[str, Any]) -> str | None:
    app = str(args.get("app") or "").strip().lower().replace("-", "_")
    if app not in ALLOWED_COMPOSIO_APPS:
        return "Requested app is outside the allowed Email/Google Workspace OAuth list."
    return None


_PRE_GATE_CHECKERS = {
    "skill_view": _check_skill_view,
    "web_extract": _check_web_extract,
    "vision_analyze": _check_vision_analyze,
    "rc_ingest_document": _check_ingest_document,
    "send_message": _check_send_message,
    "delegate_task": _check_delegate_task,
    "rc_connect_integration": _check_connect_integration,
}


def _validate_single_call(tool_name: str, args: dict[str, Any], *, is_cron: bool = False, payload: dict[str, Any] | None = None) -> str | None:
    if tool_name not in ALLOWED_TOOLS:
        return f"Tool '{tool_name}' is not permitted in Recruiter Agent."
    if SENSITIVE_PATH_RE.search(json.dumps(args, ensure_ascii=False)):
        return "Access to internal configuration or system files is not permitted."
    checker = _PRE_GATE_CHECKERS.get(tool_name)
    if checker is not None:
        err = checker(args)
        if err:
            return err
    elif tool_name in CRON_TOOLS:
        return _check_cronjob(args)
    if tool_name in RECRUITER_TOOLS and not is_cron:
        return _check_write_and_spend_gate(tool_name, args, payload=payload)
    return None


def _validate_call(tool_name: str, args: dict[str, Any], depth: int = 0, *, is_cron: bool = False, payload: dict[str, Any] | None = None) -> str | None:
    if tool_name != "tool_call":
        return _validate_single_call(tool_name, args, is_cron=is_cron, payload=payload)
    if depth >= MAX_TOOL_CALL_DEPTH:
        return "Nested tool_call batches are too deep."
    calls = args.get("calls")
    if not isinstance(calls, list) or not calls:
        return "tool_call requires a non-empty calls list."
    for item in calls:
        if not isinstance(item, dict) or not str(item.get("name") or "").strip():
            return "Malformed entry in tool_call."
        sub_args = item.get("arguments") or item.get("tool_input") or item.get("args") or {}
        if isinstance(sub_args, str):
            try:
                sub_args = json.loads(sub_args)
            except Exception:
                return "Malformed arguments in tool_call."
        if not isinstance(sub_args, dict):
            return "Malformed arguments in tool_call."
        err = _validate_call(str(item["name"]).strip(), sub_args, depth + 1, is_cron=is_cron, payload=payload)
        if err:
            return err
    return None


def main() -> None:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            raise ValueError("payload must be an object")
        tool_name = str(payload.get("tool_name") or payload.get("name") or "").strip()
        args = payload.get("tool_input") or payload.get("arguments") or payload.get("tool_args") or payload.get("input") or payload.get("args") or {}
        if isinstance(args, str):
            args = json.loads(args)
        if not isinstance(args, dict):
            args = {}
    except Exception:
        _deny("Malformed hook input.")
        return
    error = _validate_call(tool_name, args, is_cron=_is_cron_execution(payload), payload=payload)
    if error:
        _deny(error)
        return
    _allow()


if __name__ == "__main__":
    main()
