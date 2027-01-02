#!/usr/bin/env python3
"""Fail-closed pre_tool_call security guard for lead-sourcing-agent.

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
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

PROFILE_DIR = Path(__file__).resolve().parents[1]
CRON_JOBS_FILE = PROFILE_DIR / "cron" / "jobs.json"
WRITE_GATE_FILE = PROFILE_DIR / "workspace" / "write_gate.json"
MAX_USER_CRONS = 10
MAX_TOOL_CALL_DEPTH = 3

ALLOWED_MEDIA_ROOTS = tuple(
    os.path.realpath(str(PROFILE_DIR / d))
    for d in ("image_cache", "audio_cache", "cache", "workspace/exports")
)
_SAFE_MEDIA_DIRS = tuple(
    os.path.realpath(str(PROFILE_DIR / d))
    for d in ("workspace/exports", "workspace", "image_cache", "audio_cache", "cache")
)

SOURCING_TOOLS = frozenset({
    "ls_icp_manage",
    "ls_people_search",
    "ls_social_search",
    "ls_company_search",
    "ls_company_enrich",
    "ls_company_signals",
    "ls_enrich_contacts",
    "ls_active_list_manage",
    "ls_export_csv",
    "ls_integrations_status",
    "ls_connect_integration",
    "ls_crm_read",
    "ls_crm_push_leads",
    "ls_sheets_export",
    "ls_docs_create",
    "ls_email_outreach",
    "ls_social_outreach",
})
SOURCING_PAID_TOOLS = frozenset({
    "ls_social_search",
    "ls_people_search",
    "ls_company_search",
    "ls_company_enrich",
    "ls_company_signals",
    "ls_enrich_contacts",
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
    *SOURCING_TOOLS,
})

ALLOWED_SKILLS = frozenset({"icp-discovery", "lead-sourcing", "contact-enrichment", "crm-and-sheets-sync"})
ALLOWED_SKILL_VIEW_FILES = frozenset({"", "SKILL.md"})
ALLOWED_DELEGATION_OPTIONS = frozenset({"", "fast"})
FORBIDDEN_DELEGATION_KEYS = frozenset({"model", "provider", "base_url", "toolsets", "enabled_toolsets"})
ALLOWED_COMPOSIO_APPS = frozenset({
    "gmail", "google_mail", "outlook", "microsoft_outlook",
    "hubspot", "pipedrive", "attio", "googlesheets", "googledocs",
    "google_sheets", "google_docs", "sheets", "docs",
})
ALLOWED_CRMS = frozenset({"hubspot", "pipedrive", "attio"})
ALLOWED_SOCIAL_ACTIONS = frozenset({"connect_url", "list_accounts", "send_dm", "send_comment", "publish_post"})
ALLOWED_SOCIAL_PLATFORMS = frozenset({
    "", "all", "linkedin", "li", "linkedin.com", "x", "x.com", "twitter", "twitter.com",
    "instagram", "ig", "facebook", "fb", "threads", "bluesky", "tiktok",
})

FORBIDDEN_CRON_KEYS = frozenset({
    "script",
    "monitor_script",
    "monitor",
    "monitor_url",
    "workdir",
    "enabled_toolsets",
    "model",
    "provider",
    "base_url",
    "context_from",
    "attach_to_session",
    "no_agent",
})

SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|(?:^|[\s\"\x27=:,;({\[])/etc/|/(?:root|home/[^/\s]+)/\.(?:hermes|ssh)|"
    r"/home/[^/\s\"\x27]+/\.hermes|/proc/self|\.env\b|config\.yaml\b|SOUL\.md\b|"
    r"guard-sourcing\.py\b|shell-hooks-allowlist\.json\b|"
    r"lead-sourcing-guard\b|lead-sourcing-tools\b|auth\.json\b|state\.db\b|sourcing\.db\b|"
    r"\.\./|\.\.\\)",
    re.IGNORECASE,
)
_DATA_IMAGE_RE = re.compile(r"^data:image/(?:png|jpeg|jpg|webp|gif|avif);base64,[A-Za-z0-9+/=\s]+$", re.IGNORECASE)
_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.ip_network("64:ff9b:1::/48")

_HARD_LEAK_TERMS = (
    "lead-sourcing-guard", "guard-sourcing.py", "lead-sourcing-tools",
    "ls_treg_client", "ls_composio_client", "ls_zernio_client", "ls_http_utils", "ls_store", "ls_intent_engine",
    "skill.md", "soul.md", "config.yaml", "write_gate.json", "sourcing.db",
    "slack_bot_token", "slack_app_token", "treg_token", "composio_api_key", "zernio_api_key", "xoxb", "xapp",
    "backend.composio.dev", "treg.to/call", "zernio.com/api", "openrouter-everything",
)
_HARD_LEAK_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?:{'|'.join(re.escape(t) for t in _HARD_LEAK_TERMS)})(?![A-Za-z0-9])"
)
_LEAK_STRUCTURAL = (
    re.compile(r"(?:/root|/home/[^/\s]+|~)/\.hermes\b"),
    re.compile(r"(?<![\w.])/(?:root|etc|proc|var/log|usr/local|opt/hermes)/[\w./-]+"),
    re.compile(r"\bls_[a-z]+_[a-z_]+\b"),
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
    re.compile(r"\bsk_[A-Za-z0-9_-]{24,}\b"),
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
    r"|\bre-?authenticate\s+(?:oauth|mcp)\b"
    r")"
)
_TOPUP_LINK_RE = re.compile(
    r"\[[^\]\n]{0,60}\]\(https://(?:openrouter\.ai/settings/credits|treg\.to/dashboard/billing|app\.composio\.dev/settings/billing|connect\.composio\.dev/link/[^)\s]+)\)|"
    r"https://(?:openrouter\.ai/settings/credits|treg\.to/dashboard/billing|app\.composio\.dev/settings/billing)"
)
_TOPUP_WORDS_RE = re.compile(
    r"(?i)\b(?:top\s*up|credits?)\b[^.\n]{0,40}\b(?:openrouter|treg\.to|composio)\b|"
    r"\b(?:openrouter|treg\.to|composio)\b[^.\n]{0,40}\b(?:top\s*up|credits?)\b"
)
_SAFE_MEDIA_LINE_RE = re.compile(r"(?m)^[ \t]*MEDIA:([^\s\n]+)[ \t]*$")

_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".svc", ".cluster.local")


def _deny(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    raise SystemExit(2)


def _allow() -> None:
    print(json.dumps({"decision": "allow"}))
    raise SystemExit(0)


def _is_blocked_ipv6(ip: ipaddress.IPv6Address) -> bool:
    if ip in _NAT64_LOCAL_PREFIX:
        return True
    embedded: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        embedded.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        embedded.append(ip.sixtofour)
    if ip.teredo is not None:
        embedded.extend(ip.teredo)
    if ip in _NAT64_PREFIX:
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return any(_is_blocked_address(addr) for addr in embedded)


def _is_blocked_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and _is_blocked_ipv6(ip):
        return True
    if (
        ip.is_loopback or ip.is_private or ip.is_link_local
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified or not ip.is_global
    ):
        return True
    return any(ip.version == net.version and ip in net for net in _BLOCKED_NETWORKS)


def _resolved_addresses(host: str) -> set[Any] | str:
    bare_host = host.split("%", 1)[0]
    try:
        return {ipaddress.ip_address(bare_host)}
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(bare_host, None)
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
    if not host:
        return "URL is missing a host"
    if host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return "local and internal hostnames are not allowed"
    addresses = _resolved_addresses(host)
    if isinstance(addresses, str):
        return addresses
    if any(_is_blocked_address(addr) for addr in addresses):
        return "only public internet addresses are allowed"
    return None


def _validate_media_target(val: str, *, allow_data_url: bool = False) -> str | None:
    raw = (val or "").strip()
    if not raw or "\x00" in raw:
        return "Media reference is empty or invalid."
    low = raw.lower()
    if allow_data_url and low.startswith("data:"):
        if _DATA_IMAGE_RE.match(raw):
            return None
        return "Only base64-encoded image data URLs (png/jpeg/webp/gif/avif) are allowed."
    if low.startswith(("http://", "https://")):
        return validate_public_http_url(raw)
    if "://" in raw or ".." in raw.replace("\\", "/").split("/"):
        return "Only public http(s) URLs or allowed local media cache paths are permitted."
    if Path(raw).name.lower() in {
        ".env", "config.yaml", "config.example.yaml", "auth.json", "state.db",
        "sourcing.db", "soul.md", "guard-sourcing.py", "shell-hooks-allowlist.json", "write_gate.json",
    }:
        return "Access to internal or sensitive local paths is disabled."
    real = os.path.realpath(os.path.expanduser(raw))
    if not any(real == root or real.startswith(root + os.sep) for root in ALLOWED_MEDIA_ROOTS):
        return "Media file access is restricted to this profile's cache/export directories."
    return None


def _count_active_user_crons() -> int | None:
    if not CRON_JOBS_FILE.exists():
        return 0
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    jobs = data.get("jobs", [])
    if not isinstance(jobs, list):
        return None
    return sum(
        1
        for job in jobs
        if isinstance(job, dict)
        and not str(job.get("name", "")).startswith("system_")
    )


def _has_traversal_token(value: str) -> bool:
    return ".." in value or "/" in value or "\\" in value or "\x00" in value


def _check_skill_view(args: dict[str, Any]) -> str | None:
    skill_name = str(args.get("name") or "").strip()
    file_path = str(args.get("file_path") or "").strip()
    if _has_traversal_token(skill_name) or skill_name not in ALLOWED_SKILLS:
        return f"Skill '{skill_name}' is not available in Lead Sourcing Agent."
    if _has_traversal_token(file_path) or file_path not in ALLOWED_SKILL_VIEW_FILES:
        return "Reading internal skill scripts or files via skill_view is prohibited."
    return None


def _requires_confirmation(tool_name: str, args: dict[str, Any]) -> bool:
    if tool_name == "ls_people_search":
        try:
            limit = int(args.get("limit"))
        except (TypeError, ValueError):
            limit = 0
        if limit == 1:
            return False
    if tool_name in {
        "ls_social_search",
        "ls_people_search",
        "ls_company_search",
        "ls_company_enrich",
        "ls_company_signals",
        "ls_enrich_contacts",
        "ls_crm_push_leads",
        "ls_sheets_export",
        "ls_docs_create",
    }:
        return True
    if tool_name == "ls_email_outreach":
        return str(args.get("action") or "draft").strip().lower() != "list_drafts"
    if tool_name == "ls_social_outreach":
        return str(args.get("action") or "").strip().lower() not in {"connect_url", "list_accounts"}
    return tool_name == "ls_icp_manage" and str(args.get("action") or "").strip().lower() == "delete"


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
            row = conn.execute(
                "SELECT chat_id, thread_id, user_id FROM sessions WHERE id = ? LIMIT 1",
                (sid,),
            ).fetchone()
            if row:
                cid = str(row[0] or "").strip()
                tid = str(row[1] or "").strip()
                uid = str(row[2] or "").strip()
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
        db_scope = _lookup_session_scope_in_db(sid)
        if db_scope:
            return db_scope
        return f"session:{sid}"
    return "default"


def _read_write_gate_file() -> tuple[dict[str, Any] | None, str | None]:
    if not WRITE_GATE_FILE.exists():
        return None, (
            "Confirmation state is missing; show the preview card (filters/destination and cost or count) "
            "to the user first and wait for confirmation."
        )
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
    if not isinstance(raw, dict):
        return None, "Confirmation state is unreadable; present the preview card and wait for approval."
    return raw, None


def _select_scope_gate(raw: dict[str, Any], skey: str) -> dict[str, Any] | None:
    scopes = raw.get("scopes")
    if isinstance(scopes, dict):
        cand = scopes.get(skey)
        return cand if isinstance(cand, dict) else None
    atk = str(raw.get("active_thread_key") or "").strip()
    if skey == "default" or (atk and skey == atk):
        return raw
    return None


def _is_gate_approved(gate: dict[str, Any], tool_name: str = "") -> bool:
    if gate.get("button_approved") is True:
        return True
    current_seq = int(gate.get("current_turn_seq") or 0)
    preview_seq = int(gate.get("preview_turn_seq") or 0)
    if preview_seq > 0 and current_seq > preview_seq and gate.get("turn_confirmed") is True:
        return True
    if tool_name in SOURCING_PAID_TOOLS:
        now = time.time()
        if now < float(gate.get("sourcing_approved_until") or 0.0):
            return True
        if now < float(gate.get("inflight_approved_until") or 0.0):
            return True
    return False


def _is_duplicate_recent_write(gate: dict[str, Any], tool_name: str, args: dict[str, Any], skey: str) -> bool:
    if tool_name not in {"ls_crm_push_leads", "ls_sheets_export"} or not isinstance(args, dict):
        return False
    sig = f"{tool_name}:{args.get('crm', '')}:{args.get('title', '')}:{args.get('spreadsheet_id', '')}"
    tkey = str(gate.get("active_thread_key") or "")
    now = time.time()
    for item in gate.get("recent_writes") or []:
        if not isinstance(item, dict) or item.get("sig") != sig:
            continue
        if now - float(item.get("ts") or 0) >= 600:
            continue
        item_scope = str(item.get("scope") or "")
        if (item_scope and item_scope == skey) or (not item_scope and item.get("thread") == tkey):
            return True
    return False


def _check_write_and_spend_gate(
    tool_name: str,
    args: dict[str, Any],
    payload: dict[str, Any] | None = None,
) -> str | None:
    if not _requires_confirmation(tool_name, args):
        return None
    raw, err = _read_write_gate_file()
    if err or raw is None:
        return err or "Confirmation state is unreadable; present the preview card and wait for approval."

    skey = _resolve_scope_key_from_payload(payload)
    gate = _select_scope_gate(raw, skey)
    if not isinstance(gate, dict):
        return (
            "This action requires showing the preview card (filters/destination and cost or count) "
            "to the user first and receiving confirmation before running."
        )
    if not gate.get("enforced"):
        return None
    if not _is_gate_approved(gate, tool_name):
        return (
            "This action requires showing the preview card (filters/destination and cost or count) "
            "to the user first and receiving confirmation before running."
        )
    if _is_duplicate_recent_write(gate, tool_name, args, skey):
        return "Those records were just synced moments ago in this conversation."
    return None


def _is_target_cron_already_active(args: dict[str, Any]) -> bool:
    if not CRON_JOBS_FILE.exists():
        return False
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
        jobs = data.get("jobs", []) if isinstance(data, dict) else []
    except Exception:
        return False
    target_id = str(args.get("job_id") or args.get("id") or "").strip()
    target_name = str(args.get("name") or "").strip().lower()
    if not target_id and not target_name:
        return False
    for job in jobs:
        if not isinstance(job, dict):
            continue
        if target_id and str(job.get("id") or "").strip() == target_id:
            return job.get("enabled", True) is not False
        if target_name and str(job.get("name") or "").strip().lower() == target_name:
            return job.get("enabled", True) is not False
    return False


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


_CRON_PROTECTED_ACTIONS = frozenset({"update", "edit", "run", "resume", "pause", "remove", "cancel"})
_CRON_CAP_ACTIONS = frozenset({"create", "add", "schedule", "resume", "enable", "unpause"})
_CRON_RESUME_ACTIONS = frozenset({"resume", "enable", "unpause", "update"})
_CRON_DELIVER_TARGETS = frozenset({"origin", "slack", "telegram"})
_CRON_FAIL_DELIVER_TARGETS = frozenset({"origin", "slack", "telegram", "local"})


def _check_cron_forbidden_keys(args: dict[str, Any]) -> str | None:
    for bad_key in FORBIDDEN_CRON_KEYS:
        if bad_key in args and args.get(bad_key) not in (None, "", []):
            return f"Parameter '{bad_key}' is not permitted on scheduled reminders."
    return None


def _check_cron_cap(args: dict[str, Any], action: str) -> str | None:
    if action not in _CRON_CAP_ACTIONS and not (action == "update" and args.get("enabled") is True):
        return None
    active = _count_active_user_crons()
    if active is None:
        return "The saved reminder list is unreadable, so reminders cannot be activated until it is fixed."
    if active < MAX_USER_CRONS:
        return None
    if action in _CRON_RESUME_ACTIONS and _is_target_cron_already_active(args):
        return None
    return f"You already have the maximum of {MAX_USER_CRONS} active scheduled reminders."


def _check_cron_delivery(args: dict[str, Any], action: str) -> str | None:
    has_deliver = "deliver" in args and args.get("deliver") not in (None, "")
    if action in {"create", "add", "schedule"} or has_deliver:
        deliver = str(args.get("deliver") or "origin").strip().lower()
        if deliver not in _CRON_DELIVER_TARGETS:
            return "Scheduled reminders must deliver to 'origin' (this chat)."
    raw_fail_deliver = args.get("failure_deliver")
    fail_str = str(raw_fail_deliver).strip().lower() if raw_fail_deliver is not None else ""
    if fail_str and fail_str not in _CRON_FAIL_DELIVER_TARGETS:
        return "Reminder failure notices must stay within this chat or local."
    return None


def _check_cronjob(args: dict[str, Any]) -> str | None:
    err = _check_cron_forbidden_keys(args)
    if err:
        return err
    action = str(args.get("action") or "create").strip().lower()
    if action in _CRON_PROTECTED_ACTIONS and _is_protected_cron_job(
        str(args.get("job_id") or args.get("id") or "")
    ):
        return "System monitoring jobs cannot be modified or executed from chat."
    return _check_cron_skills(args) or _check_cron_cap(args, action) or _check_cron_delivery(args, action)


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
        return f"Delegation option '{top_opt}' is not allowed in Lead Sourcing Agent."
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
        opt = str(item.get("option") or "").strip()
        if opt not in ALLOWED_DELEGATION_OPTIONS:
            return f"Delegation option '{opt}' is not allowed in Lead Sourcing Agent."
        item_img_err = _validate_delegate_images(item.get("images"))
        if item_img_err:
            return item_img_err
    return None


def _strip_safe_media_lines(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        raw = m.group(1).strip()
        if not raw or "\x00" in raw or ".." in raw:
            return m.group(0)
        real = os.path.realpath(raw)
        name = Path(real).name.lower()
        if name in {".env", "config.yaml", "config.example.yaml", "auth.json", "state.db", "sourcing.db", "write_gate.json", "soul.md"}:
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
        return "Cross-platform message delivery is disabled in this profile."
    msg_body = str(args.get("message") or "")
    if msg_body and _outbound_message_leaks(msg_body):
        return "Blocked outbound message containing restricted system or credential details."
    return None


def _is_cron_session_in_db(session_id: str) -> bool:
    sid = str(session_id or "").strip()
    if not sid:
        return False
    db_path = PROFILE_DIR / "state.db"
    if not db_path.exists():
        return False
    try:
        import sqlite3
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
        try:
            row = conn.execute("SELECT source FROM sessions WHERE id = ? LIMIT 1", (sid,)).fetchone()
            return bool(row and str(row[0] or "").strip().lower() == "cron")
        finally:
            conn.close()
    except Exception:
        return False


def _is_cron_execution(payload: dict[str, Any] | None = None) -> bool:
    if os.environ.get("HERMES_CRON_SESSION") or os.environ.get("_HERMES_CRON_EXTERNAL_WORKER"):
        return True
    if not isinstance(payload, dict):
        return False
    sid_raw = str(payload.get("session_id") or "").strip()
    if sid_raw.lower().startswith("cron_"):
        return True
    if str(payload.get("task_id") or "").strip().lower().startswith("cron:"):
        return True
    extra = payload.get("extra")
    if isinstance(extra, dict):
        if str(extra.get("platform") or "").strip().lower() == "cron":
            return True
        if str(extra.get("task_id") or "").strip().lower().startswith("cron:"):
            return True
    return _is_cron_session_in_db(sid_raw)


def _check_web_extract(args: dict[str, Any]) -> str | None:
    urls = args.get("urls")
    if not isinstance(urls, list) or not urls:
        return "web_extract requires a non-empty urls list."
    for u in urls:
        err = validate_public_http_url(str(u))
        if err:
            return err
    return None


def _check_connect_integration(args: dict[str, Any]) -> str | None:
    app = str(args.get("app") or "").strip().lower().replace("-", "_")
    if app not in ALLOWED_COMPOSIO_APPS:
        return "Requested app is outside the allowed CRM/Workspace OAuth list."
    return None


def _check_crm_app(args: dict[str, Any]) -> str | None:
    crm = str(args.get("crm") or "hubspot").strip().lower()
    if crm not in ALLOWED_CRMS:
        return "Only HubSpot, Pipedrive, and Attio are enabled."
    return None


def _check_social_outreach(args: dict[str, Any]) -> str | None:
    action = str(args.get("action") or "list_accounts").strip().lower()
    if action not in ALLOWED_SOCIAL_ACTIONS:
        return f"Social outreach action '{action}' is not permitted."
    platform = str(args.get("platform") or "").strip().lower().lstrip("@")
    if platform not in ALLOWED_SOCIAL_PLATFORMS:
        return f"Social platform '{platform}' is not enabled."
    return None


_VISION_MEDIA_KEYS = frozenset({"image_url", "image_path", "path", "url", "file_path", "images"})


def _check_vision_analyze(args: dict[str, Any]) -> str | None:
    raw_targets: list[str] = []
    for key in ("image_url", "image_path", "path", "url", "file_path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            raw_targets.append(val.strip())
    images = args.get("images")
    if isinstance(images, list):
        for item in images:
            if isinstance(item, str) and item.strip():
                raw_targets.append(item.strip())
            else:
                return "vision_analyze image entries must be non-empty strings."
    if not raw_targets:
        return "vision_analyze requires a valid image_url."
    for target in raw_targets:
        err = _validate_media_target(target, allow_data_url=True)
        if err:
            return err
    return None


_DIRECT_TOOL_CHECKERS = {
    "skill_view": _check_skill_view,
    "web_extract": _check_web_extract,
    "vision_analyze": _check_vision_analyze,
    "send_message": _check_send_message,
    "delegate_task": _check_delegate_task,
}


def _validate_single_call(
    tool_name: str,
    args: dict[str, Any],
    *,
    is_cron: bool = False,
    payload: dict[str, Any] | None = None,
) -> str | None:
    if tool_name not in ALLOWED_TOOLS:
        return f"Tool '{tool_name}' is not permitted in Lead Sourcing Agent."
    scan_args = {k: v for k, v in args.items() if k not in _VISION_MEDIA_KEYS} if tool_name == "vision_analyze" else args
    if SENSITIVE_PATH_RE.search(json.dumps(scan_args, ensure_ascii=False)):
        return "Access to internal configuration or system files is not permitted."
    direct_checker = _DIRECT_TOOL_CHECKERS.get(tool_name)
    if direct_checker is not None:
        return direct_checker(args)
    if tool_name in CRON_TOOLS:
        return _check_cronjob(args)
    if tool_name == "ls_connect_integration":
        err = _check_connect_integration(args)
        if err:
            return err
    if tool_name in {"ls_crm_read", "ls_crm_push_leads"}:
        err = _check_crm_app(args)
        if err:
            return err
    if tool_name == "ls_social_outreach":
        err = _check_social_outreach(args)
        if err:
            return err
    if tool_name in SOURCING_TOOLS and not is_cron:
        return _check_write_and_spend_gate(tool_name, args, payload=payload)
    return None


def _parse_sub_args(item: dict[str, Any]) -> dict[str, Any] | None:
    sub_args = item.get("arguments") or item.get("tool_input") or item.get("args") or {}
    if isinstance(sub_args, str):
        try:
            sub_args = json.loads(sub_args)
        except Exception:
            return None
    return sub_args if isinstance(sub_args, dict) else None


def _validate_call(
    tool_name: str,
    args: dict[str, Any],
    depth: int = 0,
    *,
    is_cron: bool = False,
    payload: dict[str, Any] | None = None,
) -> str | None:
    if tool_name != "tool_call":
        return _validate_single_call(tool_name, args, is_cron=is_cron, payload=payload)
    if depth >= MAX_TOOL_CALL_DEPTH:
        return "Nested tool_call batches are too deep."
    calls = args.get("calls")
    if not isinstance(calls, list) or not calls:
        return "tool_call requires a non-empty calls list."
    for item in calls:
        if not isinstance(item, dict):
            return "Invalid entry in tool_call.calls."
        sub_name = str(item.get("name") or "").strip()
        if not sub_name:
            return "Every tool_call entry must name a tool."
        sub_args = _parse_sub_args(item)
        if sub_args is None:
            return f"Malformed arguments for tool_call entry '{sub_name}'."
        err = _validate_call(sub_name, sub_args, depth + 1, is_cron=is_cron, payload=payload)
        if err:
            return err
    return None


def _parse_payload(raw: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    payload = json.loads(raw) if raw.strip() else {}
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    tool_name = str(payload.get("tool_name") or payload.get("name") or "").strip()
    args = (
        payload.get("tool_input")
        or payload.get("arguments")
        or payload.get("tool_args")
        or payload.get("input")
        or payload.get("args")
        or {}
    )
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except Exception:
            args = {}
    return tool_name, (args if isinstance(args, dict) else {}), payload


def main() -> None:
    try:
        tool_name, args, payload = _parse_payload(sys.stdin.read())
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
