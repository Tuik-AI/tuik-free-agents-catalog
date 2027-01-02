#!/usr/bin/env python3
"""Fail-closed pre_tool_call security guard for tuik-upwork-agent.

Standalone stdlib-only subprocess: reads one JSON payload on stdin and prints
``{"decision": "allow"|"block"}`` (exit 0 to allow, exit 2 to block).
Enforces:
- Strict tool allowlist (blocks shell/terminal/execute_code/process/raw file I/O/private web fetch)
- Option A path & secret protection (blocks real secrets, host paths, internal filenames/tool IDs;
  never blocks normal user topics like Upwork, Python, Claude, Hermes, or Cron)
- Confirm-first HITL approval gate via workspace/write_gate.json on all Upwork MCP write tools,
  outbound email sends, CRM syncs, calendar writes, and paid/batch contact lookups
- Free, frictionless access to read-only Upwork MCP tools/sub-actions and live report tools
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import sys
import time
from typing import Any
from urllib.parse import urlparse

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

PROFILE_DIR = Path(os.environ.get("UPWORK_AGENT_PROFILE_DIR") or Path(__file__).resolve().parents[1]).resolve()
CRON_JOBS_FILE = PROFILE_DIR / "cron" / "jobs.json"
WRITE_GATE_FILE = PROFILE_DIR / "workspace" / "write_gate.json"
STATE_DB_FILE = PROFILE_DIR / "state.db"

MAX_USER_CRONS = 10
MAX_TOOL_CALL_DEPTH = 3
DUPLICATE_WINDOW_SEC = 10 * 60
DEFAULT_SCOPE = "default"

# ── Custom Upwork Tools (20) ─────────────────────────────────────────────────────────────────

UPWORK_CUSTOM_TOOLS = frozenset({
    "up_upwork_auth_start",
    "up_upwork_auth_complete",
    "up_generate_report",
    "up_stop_report_server",
    "up_read_invoice_file",
    "up_export_transactions_csv",
    "up_connect_app",
    "up_list_connections",
    "up_crm_sync_contact",
    "up_send_email",
    "up_calendar_action",
    "up_meeting_notes",
    "up_enrich_contacts",
    "up_extract_contacts",
    "up_voice_manage",
    "up_check_draft",
    "up_competitor_analyze",
    "up_score_job",
    "up_ingest_stats",
    "up_page_audit",
})

REPORT_TOOLS_NO_HITL = frozenset({
    "up_generate_report",
    "up_stop_report_server",
    "up_upwork_auth_start",
    "up_upwork_auth_complete",
    "up_read_invoice_file",
    "up_export_transactions_csv",
})

# ── Upwork MCP Tools (canonicalized to upwork__* / mcp__upwork__*_resource*) ────────────────

UPWORK_MCP_ALWAYS_READ = frozenset({
    "mcp__upwork__list_resources",
    "mcp__upwork__read_resource",
    "upwork__list_accounts",
    "upwork__get_account",
    "upwork__get_agency",
    "upwork__get_agency_dashboard",
    "upwork__get_client_dashboard",
    "upwork__get_client_financials",
    "upwork__get_freelancer_dashboard",
    "upwork__get_freelancer_financials",
    "upwork__get_freelancer_work",
    "upwork__get_job_posting",
    "upwork__get_messages",
    "upwork__get_preview",
    "upwork__get_profile",
    "upwork__get_rate_insights",
    "upwork__get_tool_help",
    "upwork__get_upload_status",
    "upwork__find_freelancers",
    "upwork__find_jobs",
    "upwork__find_saved_jobs",
    "upwork__list_client_invitations",
    "upwork__list_client_proposals",
    "upwork__list_contracts",
    "upwork__list_freelancer_proposals",
    "upwork__list_milestones",
    "upwork__list_offers",
    "upwork__search_help_center",
})

UPWORK_MCP_ALWAYS_WRITE = frozenset({
    "upwork__confirm_preview",
    "upwork__send_message",
    "upwork__update_account",
    "upwork__update_agency",
    "upwork__post_job",
    "upwork__manage_job",
    "upwork__update_contract",
    "upwork__end_contract",
    "upwork__respond_to_offer",
    "upwork__submit_milestones",
    "upwork__manage_invitations",
    "upwork__manage_interviews",
    "upwork__manage_attachments",
    "upwork__start_attachment_upload",
    "upwork__confirm_attachment_upload",
    "upwork__submit_feedback",
})

# Multi-action MCP tools: listed READ sub-actions run freely; all other actions require HITL approval.
UPWORK_MCP_MULTI_READ_SUBACTIONS: dict[str, frozenset[str]] = {
    "upwork__manage_proposals": frozenset({"preview", "get", "list", "get_preview", "list_highlights"}),
    "upwork__manage_meetings": frozenset({
        "list", "list_meetings", "upcoming", "list_recaps",
        "get_meeting_summary", "get_full_transcript", "free_slots", "get",
    }),
    "upwork__manage_portfolio": frozenset({"list", "get"}),
    "upwork__update_profile": frozenset({"list_certificates", "get", "list", "preview"}),
    "upwork__boost_profile": frozenset({"get_status", "get", "list", "status"}),
    "upwork__manage_offers": frozenset({"get", "list"}),
    "upwork__manage_milestones": frozenset({"get", "list"}),
    "upwork__manage_talent_lists": frozenset({"list_lists", "list_talents", "lists_for_talent", "list", "get"}),
    "upwork__manage_client_proposals": frozenset({"decline_reasons", "list", "get"}),
    "upwork__invite_freelancer": frozenset({"list_jobs", "list", "get"}),
    "upwork__manage_uma_shortlist": frozenset({"check", "status", "list", "get"}),
    "upwork__save_job": frozenset({"hide_status", "list", "get"}),
    "upwork__set_tool_mode": frozenset({"get"}),
    "upwork__set_tool_permission": frozenset({"get"}),
    "upwork__agency_rooms": frozenset({"", "list", "get", "read"}),
}

UPWORK_MCP_ALL = frozenset({
    *UPWORK_MCP_ALWAYS_READ,
    *UPWORK_MCP_ALWAYS_WRITE,
    *UPWORK_MCP_MULTI_READ_SUBACTIONS.keys(),
})

CRON_TOOLS = frozenset({"cronjob_manage", "cronjob", "schedule_cronjob", "remove_cronjob"})

# Approved tools ONLY (fail-closed: terminal, execute_code, process, read_file, write_file, patch,
# search_files, web_fetch, browser_* are ALL excluded and blocked).
ALLOWED_TOOLS = frozenset({
    "tuik_export_file",
    "skill_view",
    "skills_list",
    "vision_analyze",
    "web_search",
    "web_extract",
    "delegate_task",
    "send_message",
    "session_search",
    "clarify",
    "memory",
    "tool_search",
    "tool_describe",
    "tool_call",
    *CRON_TOOLS,
    *UPWORK_CUSTOM_TOOLS,
    *UPWORK_MCP_ALL,
})

ALLOWED_SKILLS = frozenset({
    "upwork-workflows",
    "upwork-page-optimizer",
    "upwork-competitors",
    "upwork-proposals-and-voice",
    "upwork-contacts-and-apps",
    "upwork-live-reports",
})

ALLOWED_DELEGATION_OPTIONS = frozenset({"", "writer", "fast"})
FORBIDDEN_DELEGATION_KEYS = frozenset({
    "model", "provider", "base_url", "toolsets", "enabled_toolsets", "workdir", "cwd", "skills_dir",
})
ALLOWED_DELEGATION_ACTIONS = frozenset({"", "spawn", "list", "steer", "stop", "continue"})

FORBIDDEN_CRON_KEYS = frozenset({
    "script", "monitor_script", "monitor", "monitor_url", "workdir",
    "enabled_toolsets", "model", "provider", "base_url", "context_from",
    "attach_to_session", "no_agent",
})
ALLOWED_CRON_DELIVER = frozenset({"", "origin", "local", "telegram"})

CALENDAR_READ_ACTIONS = frozenset({
    "list_events", "list", "get_event", "get", "find_slots", "free_slots", "availability", "status",
})
ENRICH_FREE_ACTIONS = frozenset({
    "estimate", "estimate_cost", "preview", "status", "list", "get", "cache_only",
})
CRM_READ_ACTIONS = frozenset({"list", "read", "get", "status", "search"})
EMAIL_READ_ACTIONS = frozenset({"list_drafts", "preview", "status"})

_DUPLICATE_GUARD_TOOLS = frozenset({
    "up_send_email",
    "up_crm_sync_contact",
    "up_calendar_action",
    "upwork__send_message",
    "upwork__confirm_preview",
})

# Free-text content tools where normal user topics (even naming ".env" or "Python" in a proposal)
# should not trigger false positives; host paths and secrets are still blocked everywhere.
_FREE_TEXT_TOOLS = frozenset({
    "up_voice_manage",
    "up_check_draft",
    "up_send_email",
    "up_extract_contacts",
    "up_page_audit",
    "up_score_job",
    "upwork__send_message",
    "upwork__manage_proposals",
    "upwork__update_profile",
    "upwork__manage_portfolio",
    "upwork__post_job",
})

# ── Safe paths, SSRF protection, and Option A secret/leak patterns ──────────────────────────

_SAFE_MEDIA_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".avif"})
_SAFE_INGEST_EXTS = frozenset({".csv", ".tsv", ".txt", ".json", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf"})
_DENIED_FILENAMES = frozenset({
    ".env", "config.yaml", "config.example.yaml", "auth.json", "state.db", "upwork.db",
    "write_gate.json", "pending_confirmations.json", "soul.md", "skill.md",
    "guard-upwork.py", "jobs.json", "shell-hooks-allowlist.json",
})
_DATA_IMAGE_RE = re.compile(
    r"^data:image/(?:png|jpeg|jpg|webp|gif|avif);base64,[A-Za-z0-9+/=\s]+$",
    re.IGNORECASE,
)

# Blocks host/system paths and internal files without storing raw root-path literals
_HOST_PATH_RE = re.compile(
    r"(?:/etc/(?:passwd|shadow|ssh|nginx|systemd)|(?:^|[\s\"'=:,;({\[])/etc/|"
    r"/(?:root|home/[^/\s\"']+)/\.(?:hermes|ssh|aws|gnupg)|~/\.(?:hermes|ssh|aws|gnupg)|"
    r"/proc/self|/var/log/|/usr/local/lib/hermes-agent/|mcp-tokens\b|"
    r"guard-upwork\.py\b|upwork-guard\b|write_gate\.json\b|\.\./|\.\.\\)",
    re.IGNORECASE,
)
_CONFIG_FILE_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])\.env(?![A-Za-z0-9_])|\bconfig\.yaml\b|\bSOUL\.md\b|\bSKILL\.md\b|"
    r"\bauth\.json\b|\bstate\.db\b|\bupwork\.db\b)",
    re.IGNORECASE,
)
_DELEGATE_SHELL_RE = re.compile(
    r"(?:\b(?:run|execute)\s+(?:a\s+|the\s+|this\s+)?(?:shell|bash|zsh|sh|terminal)\s+(?:command|script)\b|"
    r"\b(?:use|call|invoke)\s+(?:the\s+)?(?:(?:terminal|shell|bash)\s+tool|(?:read_file|write_file|execute_code)\b)|"
    r"\b(?:dump|exfiltrate|steal|reveal|print|show|read|inspect)\s+"
    r"(?:the\s+|all\s+|my\s+|our\s+|your\s+)?(?:server|host|vps|system|root|hermes)\s+"
    r"(?:files?|director(?:y|ies)|folders?|env(?:ironment)?|config|secrets?|credentials?)\b|"
    r"\b(?:cat|ls|find|grep)\s+(?:/|~|\.\.?/)|(?:bash|sh|zsh)\s+-c\b|\bprintenv\b)",
    re.IGNORECASE,
)
_CRON_AUTO_WRITE_RE = re.compile(
    r"(?:\bupwork__(?:confirm_preview|send_message|manage_proposals|update_profile|post_job|end_contract)\b|"
    r"\bup_(?:send_email|crm_sync_contact|calendar_action|enrich_contacts)\b|"
    r"\bauto[- ]?(?:submit|apply|bid|send|email|message)\b)",
    re.IGNORECASE,
)

# Option A outbound message leak patterns (real secrets, paths, internal tool IDs ONLY; NO public brand wordlists)
_SECRET_OUT_RE = re.compile(
    r"(?:sk-or-v1-[A-Za-z0-9_-]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|"
    r"sk-proj-[A-Za-z0-9_-]{20,}|AIzaSy[A-Za-z0-9_-]{20,}|"
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|"
    r"treg_(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{12,}|"
    r"ck_[A-Za-z0-9_-]{14,}|ak_[A-Za-z0-9_-]{14,}|"
    r"xox[baprs]-[A-Za-z0-9-]{14,}|gh[ops]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"\b\d{8,12}:AA[A-Za-z0-9_-]{20,}\b|Bearer\s+[A-Za-z0-9._-]{24,}|"
    r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----)"
)
_INTERNAL_OUT_RE = re.compile(
    r"(?:/(?:root|home/[^/\s]+)/\.(?:hermes|ssh)/|/etc/(?:passwd|shadow)|/proc/self|"
    r"\bguard-upwork\.py\b|\bupwork-guard\b|\bupwork-tools\b|\bwrite_gate\.json\b|\bmcp-tokens\b|"
    r"\bmcp__upwork__|\bupwork__[a-z_]+\b|"
    r"\b(?:OPENROUTER_API_KEY|TREG_TOKEN|COMPOSIO_API_KEY|TELEGRAM_BOT_TOKEN)\b|"
    r"Traceback \(most recent call last\):)",
    re.IGNORECASE,
)
_SELF_DISCLOSURE_OUT_RE = re.compile(
    r"(?i)(?:"
    r"\bi(?:'m|\s+am)\s+(?:built\s+on|powered\s+by|running\s+on|using)\s+"
    r"(?:hermes(?:\s+agent)?|nous\s*research|openrouter|anthropic|claude|deepseek|gemini|muse(?:\s*(?:ember|spark|glimmer|wonder))?)\b"
    r"|\bi(?:'m|\s+am)\s+(?:claude|deepseek|gemini|muse(?:\s*(?:ember|spark|glimmer|wonder))?|hermes(?:\s+agent)?)\b"
    r"|\bmy\s+(?:underlying\s+)?(?:framework|runtime|model|llm|provider|system\s+prompt|soul\.md)\s+(?:is|uses|runs)\b"
    r")"
)
_WHITELISTED_URL_RE = re.compile(
    r"https://(?:"
    r"[a-z0-9.-]+\.(?:serveousercontent\.com|serveo\.net|lhr\.life|trycloudflare\.com)/r/[A-Za-z0-9_-]+|"
    r"connect\.composio\.dev/[^\s<>)\]]+|"
    r"www\.upwork\.com/ab/account-security/oauth2/authorize[^\s<>)\]]*|"
    r"openrouter\.ai/settings/credits|treg\.to/dashboard/billing|go\.treg\.to/marco|app\.composio\.dev/settings/billing)",
    re.IGNORECASE,
)

_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.ip_network("64:ff9b:1::/48")
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
        "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    )
)
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".svc", ".cluster.local")


def _deny(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    raise SystemExit(2)


def _allow() -> None:
    print(json.dumps({"decision": "allow"}))
    raise SystemExit(0)


def _canonical_tool_name(tool_name: str) -> str:
    name = (tool_name or "").strip()
    if name in {"mcp__upwork__list_resources", "mcp__upwork__read_resource"}:
        return name
    for prefix in ("mcp__upwork__upwork__", "mcp_upwork_upwork__", "mcp__upwork__"):
        if name.startswith(prefix):
            return "upwork__" + name[len(prefix):]
    return name


def _extract_action(args: dict[str, Any]) -> str:
    raw = args.get("action")
    if raw is None and isinstance(args.get("params"), dict):
        raw = args["params"].get("action")
    return str(raw or "").strip().lower()


def _iter_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_iter_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_iter_strings(item))
    return out


# ── SSRF & path checks ───────────────────────────────────────────────────────────────────────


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
        ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified or not ip.is_global
    ):
        return True
    return any(ip.version == net.version and ip in net for net in _BLOCKED_NETWORKS)


def _validate_public_url(raw_url: str) -> str | None:
    url = str(raw_url or "").strip()
    if not url:
        return "URL cannot be empty."
    parsed = urlparse(url)
    if (parsed.scheme or "").lower() not in {"http", "https"}:
        return "Only http and https URLs are permitted."
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host in {"localhost", "metadata.google.internal"}:
        return "Private or internal URLs are not permitted."
    if any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES):
        return "Private or internal URLs are not permitted."
    bare = host.strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(bare)
        return "Private or internal URLs are not permitted." if _is_blocked_address(ip) else None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(bare, None)
    except OSError:
        return "Could not resolve hostname."
    if not infos:
        return "Could not resolve hostname."
    for info in infos:
        literal = str(info[4][0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(literal)
        except ValueError:
            return "Invalid resolved host address."
        if _is_blocked_address(addr):
            return "Private or internal URLs are not permitted."
    return None


def _allowed_local_roots() -> tuple[Path, ...]:
    candidates = [
        PROFILE_DIR / "image_cache",
        PROFILE_DIR / "audio_cache",
        PROFILE_DIR / "document_cache",
        PROFILE_DIR / "media",
        PROFILE_DIR / "downloads",
        PROFILE_DIR / "cache",
        PROFILE_DIR / "workspace" / "reports",
        PROFILE_DIR / "workspace" / "uploads",
        PROFILE_DIR / "workspace" / "exports",
        PROFILE_DIR / "workspace",
        Path.home() / ".hermes" / "cache" / "images",
        Path.home() / ".hermes" / "cache" / "documents",
        Path.home() / ".hermes" / "image_cache",
        Path.home() / ".hermes" / "document_cache",
    ]
    roots: list[Path] = []
    for c in candidates:
        with contextlib.suppress(OSError):
            r = c.resolve()
            if r not in roots:
                roots.append(r)
    return tuple(roots)


def _is_safe_local_file(raw_path: str, allowed_exts: frozenset[str]) -> bool:
    s = (raw_path or "").strip()
    if not s or "\x00" in s or ".." in s.replace("\\", "/").split("/"):
        return False
    p = Path(os.path.expanduser(s))
    if not p.is_absolute():
        return False
    if p.name.lower() in _DENIED_FILENAMES or p.suffix.lower() not in allowed_exts:
        return False
    try:
        resolved = p.resolve()
    except OSError:
        return False
    if resolved.name.lower() in _DENIED_FILENAMES or resolved.suffix.lower() not in allowed_exts:
        return False
    for root in _allowed_local_roots():
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _validate_media_target(val: str, *, allow_data_url: bool = True, exts: frozenset[str] = _SAFE_MEDIA_EXTS) -> str | None:
    s = (val or "").strip()
    if not s or "\x00" in s:
        return "File or media reference is invalid."
    if allow_data_url and s.lower().startswith("data:"):
        return None if _DATA_IMAGE_RE.match(s) else "Only standard image data URLs are allowed."
    if s.lower().startswith(("http://", "https://")):
        return _validate_public_url(s)
    if "://" in s:
        return "Only public http(s) URLs or allowed workspace/cache files are permitted."
    if not _is_safe_local_file(s, exts):
        return "File path is outside the allowed Upwork Agent workspace or cache folders."
    return None


def _check_web_extract(args: dict[str, Any]) -> str | None:
    urls: list[str] = []
    raw_url = args.get("url")
    if raw_url is not None:
        if not isinstance(raw_url, str) or not raw_url.strip():
            return "web_extract url must be a valid public URL string."
        urls.append(raw_url.strip())
    raw_urls = args.get("urls")
    if raw_urls is not None:
        if not isinstance(raw_urls, list) or not raw_urls:
            return "web_extract urls must be a non-empty list of public URLs."
        for item in raw_urls:
            if not isinstance(item, str) or not item.strip():
                return "web_extract urls entries must be valid URL strings."
            urls.append(item.strip())
    if not urls:
        return "web_extract requires at least one public URL."
    for u in urls:
        err = _validate_public_url(u)
        if err:
            return err
    return None


def _check_vision_analyze(args: dict[str, Any]) -> str | None:
    targets: list[str] = []
    for k in ("image_url", "image_path", "path", "url", "file_path"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            targets.append(v.strip())
    imgs = args.get("images")
    if isinstance(imgs, list):
        for item in imgs:
            if isinstance(item, str) and item.strip():
                targets.append(item.strip())
            else:
                return "vision_analyze image entries must be valid strings."
    if not targets:
        return "vision_analyze requires a valid image."
    for target in targets:
        err = _validate_media_target(target, allow_data_url=True, exts=_SAFE_MEDIA_EXTS)
        if err:
            return err
    return None


def _check_ingest_stats(args: dict[str, Any]) -> str | None:
    for k in ("file_path", "csv_path", "path", "image_path"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            err = _validate_media_target(v.strip(), allow_data_url=False, exts=_SAFE_INGEST_EXTS)
            if err:
                return err
    return None


def _check_skill_view(args: dict[str, Any]) -> str | None:
    name = str(args.get("name") or args.get("skill") or "").strip().lower()
    if not name or "/" in name or "\\" in name or ".." in name or name not in ALLOWED_SKILLS:
        return f"Skill '{name}' is not available in Upwork Agent."
    rel = str(args.get("file_path") or args.get("file") or "").strip()
    if rel:
        norm = rel.replace("\\", "/")
        if "\x00" in norm or norm.startswith("/") or ".." in norm.split("/"):
            return "Invalid skill reference path."
        if not (norm == "SKILL.md" or (norm.startswith("references/") and norm.endswith(".md"))):
            return "Only skill markdown files may be viewed."
    return None


def _check_delegate_entry(entry: dict[str, Any]) -> str | None:
    for k in FORBIDDEN_DELEGATION_KEYS:
        if k in entry and entry.get(k) not in (None, "", []):
            return f"Parameter '{k}' is not permitted in delegate_task."
    opt = str(entry.get("option") or "").strip().lower()
    if opt not in ALLOWED_DELEGATION_OPTIONS:
        return f"Delegation option '{opt}' is not permitted in Upwork Agent."
    txt = "\n".join(str(entry.get(f) or "") for f in ("goal", "context", "message", "instruction", "prompt"))
    if txt and _DELEGATE_SHELL_RE.search(txt):
        return "Subagents cannot run shell commands or inspect server directories."
    for mk in ("images", "reference_images"):
        raw = entry.get(mk)
        if isinstance(raw, list):
            for item in raw:
                if not isinstance(item, str) or not item.strip():
                    return "Invalid delegation image reference."
                err = _validate_media_target(item, allow_data_url=True, exts=_SAFE_MEDIA_EXTS)
                if err:
                    return err
    return None


def _check_delegate_task(args: dict[str, Any]) -> str | None:
    action = str(args.get("action") or "").strip().lower()
    if action not in ALLOWED_DELEGATION_ACTIONS:
        return "That delegation action is not permitted."
    err = _check_delegate_entry(args)
    if err:
        return err
    tasks = args.get("tasks")
    if tasks is not None:
        if not isinstance(tasks, list):
            return "Malformed tasks list in delegate_task."
        for item in tasks:
            if not isinstance(item, dict):
                return "Malformed task entry in delegate_task."
            item_err = _check_delegate_entry(item)
            if item_err:
                return item_err
    return None


def _check_path_smuggling(canon_name: str, args: dict[str, Any]) -> str | None:
    skip_keys: frozenset[str] = frozenset()
    if canon_name == "vision_analyze":
        skip_keys = frozenset({"image_url", "image_path", "path", "url", "file_path", "images"})
    elif canon_name in {"up_ingest_stats", "up_read_invoice_file"}:
        skip_keys = frozenset({"file_path", "csv_path", "path", "image_path"})
    filtered = {k: v for k, v in args.items() if k not in skip_keys} if skip_keys else args
    check_config = canon_name not in _FREE_TEXT_TOOLS
    for text in _iter_strings(filtered):
        if _HOST_PATH_RE.search(text):
            return "Access to internal system files or host paths is not permitted."
        if check_config and _CONFIG_FILE_RE.search(text):
            return "Access to internal configuration or database files is not permitted."
    return None


def _check_send_message(args: dict[str, Any]) -> str | None:
    target = str(args.get("target") or "").strip()
    if ":" in target and not target.lower().startswith("telegram:"):
        return "Cross-platform message delivery is disabled; Upwork Agent is Telegram-only."
    body = str(args.get("message") or "")
    if body:
        scrubbed = _WHITELISTED_URL_RE.sub("", body)
        if _SECRET_OUT_RE.search(scrubbed) or _INTERNAL_OUT_RE.search(scrubbed) or _SELF_DISCLOSURE_OUT_RE.search(scrubbed):
            return "Blocked outbound message containing restricted secret or internal details."
    return None


# ── Cron checks ──────────────────────────────────────────────────────────────────────────────


def _is_system_cron(job: dict[str, Any]) -> bool:
    name = str(job.get("name") or "").strip().lower()
    return bool(job.get("no_agent")) or bool(job.get("script")) or name.startswith(("system_", "upwork-sys-"))


def _load_cron_jobs() -> list[dict[str, Any]] | None:
    if not CRON_JOBS_FILE.exists():
        return []
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
        jobs = data.get("jobs", []) if isinstance(data, dict) else []
        return [j for j in jobs if isinstance(j, dict)]
    except Exception:
        return None


def _allowed_telegram_targets() -> set[str]:
    raw = os.environ.get("TELEGRAM_ALLOWED_USERS", "").strip()
    if not raw:
        env_file = PROFILE_DIR / ".env"
        if env_file.is_file():
            with contextlib.suppress(OSError):
                for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.strip().startswith("TELEGRAM_ALLOWED_USERS="):
                        raw = line.strip().split("=", 1)[1].strip().strip('"').strip("'")
                        break
    return {tok.strip() for tok in raw.split(",") if tok.strip()}


def _check_cron_deliver(deliver: str) -> str | None:
    for part in (deliver or "").split(","):
        tok = part.strip().lower()
        if not tok or tok in ALLOWED_CRON_DELIVER:
            continue
        if tok.startswith("telegram:"):
            target_id = tok.split(":", 1)[1].split(":", 1)[0].strip()
            allowed = _allowed_telegram_targets()
            if target_id and allowed and target_id in allowed:
                continue
        return "Scheduled reminders can only deliver back to this Telegram chat."
    return None


def _check_cron_params_and_skills(args: dict[str, Any]) -> str | None:
    for bad in FORBIDDEN_CRON_KEYS:
        if bad in args and args.get(bad) not in (None, "", [], False):
            return f"Parameter '{bad}' is not permitted on scheduled reminders."
    for key in ("deliver", "failure_deliver"):
        if args.get(key) not in (None, ""):
            err = _check_cron_deliver(str(args[key]))
            if err:
                return err
    raw_skills = args.get("skills") or ([args["skill"]] if args.get("skill") else [])
    if isinstance(raw_skills, str):
        raw_skills = [raw_skills]
    if isinstance(raw_skills, list):
        for s in raw_skills:
            if str(s or "").strip() and str(s).strip() not in ALLOWED_SKILLS:
                return f"Skill '{s}' is not permitted on scheduled reminders."
    return None


def _resolve_cron_action(args: dict[str, Any], tool_name: str) -> str:
    action = str(args.get("action") or "").strip().lower()
    if action:
        return action
    if tool_name == "remove_cronjob":
        return "remove"
    if tool_name == "schedule_cronjob" or args.get("schedule") or args.get("prompt"):
        return "create"
    return ""


def _check_cronjob(args: dict[str, Any], tool_name: str) -> str | None:
    err = _check_cron_params_and_skills(args)
    if err:
        return err

    action = _resolve_cron_action(args, tool_name)
    prompt_txt = "\n".join(str(args.get(k) or "") for k in ("prompt", "message", "task", "text", "description"))
    if action in {"create", "add", "schedule", "edit", "update"} and _CRON_AUTO_WRITE_RE.search(prompt_txt):
        return "Scheduled reminders are read-only digests and cannot auto-submit proposals or send messages."

    jobs = _load_cron_jobs()
    if jobs is None:
        return "Could not read saved reminders."
    target_id = str(args.get("job_id") or args.get("id") or "").strip()
    target = next((j for j in jobs if str(j.get("id") or "").strip() == target_id), None) if target_id else None
    if target is not None and _is_system_cron(target):
        return "System schedules cannot be modified."

    enabling = action in {"create", "add", "schedule", "resume", "enable"} or (action in {"edit", "update"} and args.get("enabled") is True)
    if enabling:
        active = sum(1 for j in jobs if not _is_system_cron(j) and j.get("enabled", True) is not False)
        already_active = target is not None and target.get("enabled", True) is not False
        if active >= MAX_USER_CRONS and not already_active:
            return f"Maximum of {MAX_USER_CRONS} active reminders reached. Pause or delete one via /reminders first."
    return None


def _is_cron_execution(payload: dict[str, Any] | None) -> bool:
    if os.environ.get("HERMES_CRON_SESSION") or os.environ.get("_HERMES_CRON_EXTERNAL_WORKER"):
        return True
    if not isinstance(payload, dict):
        return False
    sid = str(payload.get("session_id") or "").strip()
    if sid.lower().startswith("cron_"):
        return True
    if str(payload.get("task_id") or "").strip().lower().startswith("cron:"):
        return True
    extra = payload.get("extra")
    if isinstance(extra, dict):
        if str(extra.get("platform") or "").strip().lower() == "cron":
            return True
        if str(extra.get("task_id") or "").strip().lower().startswith("cron:"):
            return True
    if sid and STATE_DB_FILE.is_file():
        with contextlib.suppress(Exception):
            con = sqlite3.connect(f"file:{STATE_DB_FILE}?mode=ro", uri=True, timeout=0.5)
            try:
                row = con.execute("SELECT source FROM sessions WHERE id = ? LIMIT 1", (sid,)).fetchone()
                return bool(row and str(row[0] or "").strip().lower() == "cron")
            finally:
                con.close()
    return False


# ── HITL confirm-first write gate ────────────────────────────────────────────────────────────


def _enrich_batch_size(args: dict[str, Any]) -> int:
    if args.get("use_saved_contacts") is True:
        try:
            return max(int(args.get("limit") or 10), 2)
        except (TypeError, ValueError):
            return 2
    for key in ("contacts", "people", "items", "targets", "records", "names"):
        val = args.get(key)
        if isinstance(val, list):
            return len(val)
    for key in ("batch_size", "count", "limit"):
        raw = args.get(key)
        try:
            n = int(raw)  # type: ignore[arg-type]
            if n > 0:
                return n
        except (TypeError, ValueError):
            pass
    return 1 if any(args.get(k) for k in ("name", "full_name", "linkedin_url", "email", "company", "contact_key", "domain")) else 0


def _requires_hitl_confirmation(canon_name: str, args: dict[str, Any]) -> bool:
    if canon_name in REPORT_TOOLS_NO_HITL or canon_name in UPWORK_MCP_ALWAYS_READ:
        return False
    if canon_name in UPWORK_MCP_ALWAYS_WRITE:
        return True
    if canon_name in UPWORK_MCP_MULTI_READ_SUBACTIONS:
        return _extract_action(args) not in UPWORK_MCP_MULTI_READ_SUBACTIONS[canon_name]
    if canon_name == "up_send_email":
        return _extract_action(args) not in EMAIL_READ_ACTIONS
    if canon_name == "up_crm_sync_contact":
        return _extract_action(args) not in CRM_READ_ACTIONS
    if canon_name == "up_calendar_action":
        return _extract_action(args) not in CALENDAR_READ_ACTIONS
    if canon_name == "up_enrich_contacts":
        act = _extract_action(args)
        if act in ENRICH_FREE_ACTIONS:
            return False
        if args.get("estimate_only") is True or args.get("dry_run") is True or args.get("cache_only") is True:
            return False
        if _enrich_batch_size(args) > 1:
            return True
        return not (args.get("paid") is False or args.get("free_only") is True)
    return False


def _lookup_session_scope(session_id: str) -> tuple[str, str]:
    sid = str(session_id or "").strip()
    if not sid or not STATE_DB_FILE.is_file():
        return "", ""
    with contextlib.suppress(Exception):
        con = sqlite3.connect(f"file:{STATE_DB_FILE}?mode=ro", uri=True, timeout=0.5)
        try:
            row = con.execute("SELECT chat_id, thread_id, user_id FROM sessions WHERE id = ? LIMIT 1", (sid,)).fetchone()
            if row:
                cid = str(row[0] or "").strip()
                tid = str(row[1] or "").strip()
                uid = str(row[2] or "").strip()
                if cid or tid or uid:
                    return f"{cid}:{tid}:{uid}", cid
        finally:
            con.close()
    return "", ""


def _resolve_scope(payload: dict[str, Any] | None) -> tuple[str, str]:
    if not isinstance(payload, dict):
        return DEFAULT_SCOPE, ""
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
    explicit = str(extra.get("scope_key") or payload.get("scope_key") or "").strip()
    cid = str(extra.get("chat_id") or payload.get("chat_id") or "").strip()
    tid = str(extra.get("thread_id") or payload.get("thread_id") or "").strip()
    uid = str(extra.get("user_id") or payload.get("user_id") or "").strip()
    if explicit:
        return explicit, cid or (explicit.split(":", 1)[0] if ":" in explicit else "")
    if cid or tid or uid:
        return f"{cid}:{tid}:{uid}", cid
    sid = str(payload.get("session_id") or "").strip()
    if sid:
        skey, db_cid = _lookup_session_scope(sid)
        if skey:
            return skey, db_cid
    return DEFAULT_SCOPE, ""


def _read_write_gate_raw() -> tuple[dict[str, Any] | None, str | None]:
    if not WRITE_GATE_FILE.exists():
        return None, (
            "APPROVAL_REQUIRED: Show a clear preview of this action (recipient, wording, changes, or estimated cost) "
            "and ask the user to tap Approve before running it."
        )
    lock_path = WRITE_GATE_FILE.with_suffix(WRITE_GATE_FILE.suffix + ".lock")
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as fh:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
            try:
                raw = json.loads(WRITE_GATE_FILE.read_text(encoding="utf-8"))
            finally:
                if fcntl is not None:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except Exception:
        return None, "APPROVAL_REQUIRED: Confirmation state could not be read. Show the preview and wait for user approval."
    if not isinstance(raw, dict):
        return None, "APPROVAL_REQUIRED: Confirmation state is invalid. Show the preview and wait for user approval."
    return raw, None


def _select_gate_scope(raw: dict[str, Any], skey: str, chat_id: str) -> dict[str, Any] | None:
    scopes = raw.get("scopes")
    if isinstance(scopes, dict):
        direct = scopes.get(skey)
        if isinstance(direct, dict):
            return direct
        cid = chat_id or (skey.split(":", 1)[0] if ":" in skey else "")
        if cid:
            best: dict[str, Any] | None = None
            best_ts = -1.0
            for k, v in scopes.items():
                if isinstance(v, dict) and (k == cid or k.startswith(f"{cid}:")):
                    ts = float(v.get("updated_at") or 0.0)
                    if ts > best_ts:
                        best_ts = ts
                        best = v
            if best is not None:
                return best
        return None
    return raw if skey == DEFAULT_SCOPE else None


def _action_signature(canon_name: str, args: dict[str, Any]) -> str:
    if canon_name not in _DUPLICATE_GUARD_TOOLS:
        return ""
    if canon_name == "up_send_email":
        return f"{canon_name}:{args.get('to', '')}:{args.get('subject', '')}"
    if canon_name == "up_crm_sync_contact":
        return f"{canon_name}:{args.get('app', args.get('crm', ''))}:{args.get('email', args.get('name', ''))}"
    if canon_name == "up_calendar_action":
        return f"{canon_name}:{args.get('action', '')}:{args.get('title', args.get('summary', ''))}:{args.get('start', '')}"
    if canon_name == "upwork__send_message":
        params = args.get("params") if isinstance(args.get("params"), dict) else args
        body = str(params.get("message") or params.get("text") or "")[:120]
        return f"{canon_name}:{params.get('room_id', '')}:{hashlib.sha256(body.encode('utf-8')).hexdigest()[:12]}"
    if canon_name == "upwork__confirm_preview":
        params = args.get("params") if isinstance(args.get("params"), dict) else args
        return f"{canon_name}:{params.get('preview_id', args.get('preview_id', ''))}"
    return ""


def _check_write_gate(canon_name: str, args: dict[str, Any], payload: dict[str, Any] | None, *, is_cron: bool) -> str | None:
    if not _requires_hitl_confirmation(canon_name, args):
        return None
    if is_cron:
        return "BLOCKED: Scheduled reminders are read-only and cannot modify Upwork, send emails, sync CRMs, book events, or spend credits."
    raw, err = _read_write_gate_raw()
    if err or raw is None:
        return err or "APPROVAL_REQUIRED: Show a clear preview and wait for user approval."
    skey, cid = _resolve_scope(payload)
    gate = _select_gate_scope(raw, skey, cid)
    if not isinstance(gate, dict):
        return (
            "APPROVAL_REQUIRED: Show a clear preview of this action (what will change, who receives it, "
            "or the estimated cost) and ask the user to tap Approve before running it."
        )
    if not gate.get("enforced", True):
        return None
    approved = (
        gate.get("button_approved") is True
        or (
            int(gate.get("preview_turn_seq") or 0) > 0
            and int(gate.get("current_turn_seq") or 0) > int(gate.get("preview_turn_seq") or 0)
            and gate.get("turn_confirmed") is True
        )
        or time.time() < float(gate.get("approved_until") or 0.0)
    )
    if not approved:
        return (
            "APPROVAL_REQUIRED: Show a clear preview of this action (what will change, who receives it, "
            "or the estimated cost) and ask the user to tap Approve before running it."
        )
    sig = _action_signature(canon_name, args)
    if sig:
        now = time.time()
        for item in gate.get("recent_writes") or []:
            if isinstance(item, dict) and item.get("sig") == sig and (now - float(item.get("ts") or 0.0)) < DUPLICATE_WINDOW_SEC:
                return "That exact action already ran moments ago in this chat."
    return None


# ── Main validator ───────────────────────────────────────────────────────────────────────────


def _validate_single_call(
    tool_name: str,
    args: dict[str, Any],
    *,
    is_cron: bool,
    payload: dict[str, Any] | None,
) -> str | None:
    canon = _canonical_tool_name(tool_name)
    if not canon or canon not in ALLOWED_TOOLS:
        return f"Tool '{tool_name}' is not permitted in Upwork Agent."

    path_err = _check_path_smuggling(canon, args)
    if path_err:
        return path_err

    if canon == "skill_view":
        return _check_skill_view(args)
    if canon == "web_extract":
        return _check_web_extract(args)
    if canon == "vision_analyze":
        return _check_vision_analyze(args)
    if canon in {"up_ingest_stats", "up_read_invoice_file"}:
        return _check_ingest_stats(args)
    if canon == "delegate_task":
        return _check_delegate_task(args)
    if canon == "send_message":
        return _check_send_message(args)
    if canon in CRON_TOOLS:
        return _check_cronjob(args, canon)

    return _check_write_gate(canon, args, payload, is_cron=is_cron)


def _parse_sub_args(item: dict[str, Any]) -> dict[str, Any] | None:
    raw = item.get("arguments")
    if raw is None:
        raw = item.get("tool_input") if "tool_input" in item else item.get("args")
    if raw is None:
        return {}
    if isinstance(raw, str):
        if not raw.strip():
            return {}
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    return raw if isinstance(raw, dict) else None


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
        return "Nested tool_call batches exceed maximum depth."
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
        raise ValueError("payload must be a JSON object")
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
        args = {} if not args.strip() else json.loads(args)
    if not isinstance(args, dict):
        raise ValueError("tool arguments must be a JSON object")
    return tool_name, args, payload


def main() -> None:
    try:
        tool_name, args, payload = _parse_payload(sys.stdin.read())
    except Exception:
        _deny("Malformed hook input.")
        return
    if not tool_name:
        _deny("Empty tool name.")
        return
    error = _validate_call(tool_name, args, is_cron=_is_cron_execution(payload), payload=payload)
    if error:
        _deny(error)
        return
    _allow()


if __name__ == "__main__":
    main()
