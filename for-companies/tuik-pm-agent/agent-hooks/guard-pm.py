#!/usr/bin/env python3
"""Fail-closed pre_tool_call security guard for pm-agent.

Runs as a standalone subprocess: reads one JSON payload on stdin and prints a
``{"decision": "allow"|"block"}`` line. Dependency-free (stdlib only) so the
guard enforces boundaries even if a plugin fails to load.
"""
from __future__ import annotations

import contextlib
import fcntl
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

PROFILE_DIR = Path(__file__).resolve().parents[1]
CRON_JOBS_FILE = PROFILE_DIR / "cron" / "jobs.json"
WRITE_GATE_FILE = PROFILE_DIR / "workspace" / "write_gate.json"
STATE_DB_FILE = PROFILE_DIR / "state.db"
MAX_USER_CRONS = 10
MAX_TOOL_CALL_DEPTH = 3
DUPLICATE_WINDOW_SEC = 15 * 60
DEFAULT_SCOPE = "__default__"

ALLOWED_MEDIA_ROOTS = tuple(
    os.path.realpath(str(PROFILE_DIR / d))
    for d in ("image_cache", "audio_cache", "cache")
)
_SAFE_MEDIA_DIRS = tuple(
    os.path.realpath(str(PROFILE_DIR / d))
    for d in ("workspace/exports", "workspace", "image_cache", "audio_cache", "cache")
)

NOTION_READ_TOOLS = frozenset({
    "mcp__notion__notion_search",
    "mcp__notion__notion_fetch",
    "mcp__notion__notion_query_data_sources",
    "mcp__notion__notion_get_comments",
    "mcp__notion__notion_get_users",
})
NOTION_WRITE_TOOLS = frozenset({
    "mcp__notion__notion_create_pages",
    "mcp__notion__notion_update_page",
    "mcp__notion__notion_create_comment",
})
CRON_TOOLS = frozenset({"cronjob_manage", "cronjob", "schedule_cronjob", "remove_cronjob"})

ALLOWED_TOOLS = frozenset({
    "tuik_export_file",
    "get_bug_routing",
    "skill_view",
    "send_message",
    "vision_analyze",
    "web_search",
    "delegate_task",
    "tool_search",
    "tool_describe",
    "tool_call",
    *CRON_TOOLS,
    *NOTION_READ_TOOLS,
    *NOTION_WRITE_TOOLS,
})

ALLOWED_SKILLS = frozenset({"notion", "prd-writing", "pm-agent-bug-triage"})
ALLOWED_SKILL_VIEW_FILES = frozenset({"", "SKILL.md"})
ALLOWED_DELEGATION_OPTIONS = frozenset({"", "prd_writer", "fast"})
FORBIDDEN_DELEGATION_KEYS = frozenset({"model", "provider", "base_url", "toolsets", "enabled_toolsets"})

FORBIDDEN_UPDATE_KEYS = frozenset({"in_trash", "archived", "allow_deleting_content"})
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

# Full path/file protection applied to local-path / media / skill / cron parameters.
# (Local media paths are also strictly confined to ALLOWED_MEDIA_ROOTS via realpath.)
SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|\.env\b|config\.yaml\b|SOUL\.md\b|guard-pm\.py\b|"
    r"pm-agent-guard\b|mcp-tokens\b|auth\.json\b|state\.db\b|/(?:root|home/[^/\s]+)/\.ssh|/proc/self|\.\./)",
    re.IGNORECASE,
)

# Narrow host/internal-artifact check applied to all tool args: blocks host system & Hermes internals
# while allowing benign Notion queries for `.env`/`config.yaml` and legitimate media cache paths.
_INTERNAL_HOST_PATH_RE = re.compile(
    rf"(?:/etc/passwd|/etc/shadow|/(?:root|home/[^/\s]+)/\.ssh|/proc/self|guard-pm\.py\b|pm-agent-guard\b|mcp-tokens\b|"
    rf"(?:/root|/home/[^/\s]+|~)/\.hermes(?!/profiles/{re.escape(PROFILE_DIR.name)}/(?:image_cache|audio_cache|cache)/))",
    re.IGNORECASE,
)

_HARD_LEAK_TERMS = (
    "pm_cli", "pm-agent-guard", "guard-pm.py", "notion.py", "get_bug_routing",
    "skill.md", "soul.md", "config.yaml", "write_gate.json", "pm-agent-bug-routing.json",
    "slack_bot_token", "slack_app_token", "xoxb", "xapp",
    "mcp.notion.com", "mcp__notion__", "hermes mcp", "mcp-tokens",
    "notion-search", "notion-fetch", "notion-query-data-sources", "notion-create-pages", "notion-update-page",
    "notion-create-comment", "notion-get-comments", "notion-get-users", "needs_reauth",
    "openrouter-everything",
)
_HARD_LEAK_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?:{'|'.join(re.escape(t) for t in _HARD_LEAK_TERMS)})(?![A-Za-z0-9])"
)
_LEAK_STRUCTURAL = (
    re.compile(r"(?:/root|/home/[^/\s]+|~)/\.hermes\b"),
    re.compile(r"(?<![\w.])/(?:root|etc|proc|var/log|usr/local|opt/hermes)/[\w./-]+"),
    re.compile(r"\b(?:OPENROUTER|SLACK|NOTION|COMPOSIO|TREG|HERMES|ANTHROPIC|OPENAI)(?:_[A-Z0-9]+)*_(?:API_KEY|TOKEN|SECRET)\b"),
    re.compile(r"(?i)\btraceback \(most recent call last\)"),
    re.compile(r"<\|speaker:\d+\|>"),
    re.compile(r"(?m)^\s*MEDIA:\s*\S+"),
)
_SECRET_OUTPUT_PATTERNS = (
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bxapp-\d+-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bntn_[A-Za-z0-9]{20,}"),
    re.compile(r"\bsecret_[A-Za-z0-9]{20,}"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}"),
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
    r"\[[^\]\n]{0,60}\]\(https://openrouter\.ai/settings/credits\)|https://openrouter\.ai/settings/credits"
)
_TOPUP_WORDS_RE = re.compile(
    r"(?i)\b(?:top\s*up|credits?)\b[^.\n]{0,40}\bopenrouter\b|\bopenrouter\b[^.\n]{0,40}\b(?:top\s*up|credits?)\b"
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


def _is_blocked_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_blocked_address(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_blocked_address(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server, client = ip.teredo
            if _is_blocked_address(server) or _is_blocked_address(client):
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
    """Return rejection reason if *raw_url* is not a public http(s) URL, else None."""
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
    real = os.path.realpath(os.path.expanduser(raw) if os.path.isabs(os.path.expanduser(raw)) else str(PROFILE_DIR / raw))
    if not any(real == root or real.startswith(root + os.sep) for root in ALLOWED_MEDIA_ROOTS):
        return "Media file access is restricted to this profile's cache directories."
    return None


def _contains_forbidden_update_flag(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_UPDATE_KEYS and v not in (False, None, "", 0):
                return True
            if _contains_forbidden_update_flag(v):
                return True
    elif isinstance(obj, list):
        return any(_contains_forbidden_update_flag(item) for item in obj)
    return False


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
        and job.get("enabled", True) is not False
        and not str(job.get("name", "")).startswith("system_")
    )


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


def _has_traversal_token(value: str) -> bool:
    return ".." in value or "/" in value or "\\" in value or "\x00" in value


def _check_skill_view(args: dict[str, Any]) -> str | None:
    skill_name = str(args.get("name") or "").strip()
    file_path = str(args.get("file_path") or "").strip()
    if _has_traversal_token(skill_name) or skill_name not in ALLOWED_SKILLS:
        return f"Skill '{skill_name}' is not available in PM Agent."
    if _has_traversal_token(file_path) or file_path not in ALLOWED_SKILL_VIEW_FILES:
        return "Reading internal skill scripts or files via skill_view is prohibited."
    return None


def _is_cron_execution(payload: dict[str, Any] | None = None) -> bool:
    if os.environ.get("HERMES_CRON_SESSION") or os.environ.get("_HERMES_CRON_EXTERNAL_WORKER"):
        return True
    if not isinstance(payload, dict):
        return False
    sid = str(payload.get("session_id") or "").strip().lower()
    if sid.startswith("cron_"):
        return True
    extra = payload.get("extra")
    return isinstance(extra, dict) and str(extra.get("platform") or "").strip().lower() == "cron"


def _extract_create_title(args: dict[str, Any]) -> str:
    pages = args.get("pages")
    if not isinstance(pages, list) or not pages:
        return ""
    first = pages[0] if isinstance(pages[0], dict) else {}
    props = first.get("properties") if isinstance(first.get("properties"), dict) else {}
    for key in ("title", "Title", "Name", "name", "Task", "task"):
        val = props.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for val in props.values():
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _lookup_scope_from_state_db(session_id: str = "", conversation_id: str = "") -> str:
    candidates = [s.strip() for s in (session_id, conversation_id) if (s or "").strip()]
    if not candidates or not STATE_DB_FILE.exists():
        return ""
    try:
        con = sqlite3.connect(f"file:{STATE_DB_FILE}?mode=ro", uri=True, timeout=0.5)
        try:
            for sid in dict.fromkeys(candidates):
                row = con.execute(
                    "SELECT chat_id, thread_id, user_id FROM sessions WHERE id = ? LIMIT 1",
                    (sid,),
                ).fetchone()
                if row and (row[0] or row[2]):
                    return f"{str(row[0] or '').strip()}:{str(row[1] or '').strip()}:{str(row[2] or '').strip()}"
        finally:
            con.close()
    except Exception:
        return ""
    return ""


def _read_write_gate_locked() -> tuple[dict[str, Any] | None, str | None]:
    if not WRITE_GATE_FILE.exists():
        return None, "missing"
    lock_path = WRITE_GATE_FILE.with_suffix(WRITE_GATE_FILE.suffix + ".lock")
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as lfh:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_SH)
            try:
                if not WRITE_GATE_FILE.exists():
                    return None, "missing"
                raw = json.loads(WRITE_GATE_FILE.read_text(encoding="utf-8"))
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
    except Exception:
        return None, "corrupt"
    if not isinstance(raw, dict):
        return None, "corrupt"
    return raw, None


_WRITE_CONFIRM_MSG = (
    "Notion writes require showing the full preview card to the user first and receiving "
    "explicit confirmation (clicking the Confirm button or replying affirmatively in a separate turn)."
)


def _resolve_gate_scope_state(
    gate: dict[str, Any],
    session_id: str,
    conversation_id: str,
) -> tuple[str, dict[str, Any] | None]:
    if not isinstance(gate.get("scopes"), dict):
        return "", gate
    sess_map = gate.get("session_scopes") if isinstance(gate.get("session_scopes"), dict) else {}
    scope_key = ""
    if (session_id or "").strip() or (conversation_id or "").strip():
        for sid in (session_id, conversation_id):
            s = (sid or "").strip()
            if s and s in sess_map:
                scope_key = str(sess_map[s])
                break
        if not scope_key:
            scope_key = _lookup_scope_from_state_db(session_id, conversation_id)
        if not scope_key:
            return "", None
    else:
        scope_key = str(gate.get("active_scope") or "").strip() or DEFAULT_SCOPE
    scope_state = gate["scopes"].get(scope_key)
    return scope_key, (scope_state if isinstance(scope_state, dict) else None)


def _is_scope_approved(scope_state: dict[str, Any]) -> bool:
    if scope_state.get("button_approved") is True:
        return True
    current_seq = int(scope_state.get("current_turn_seq") or 0)
    preview_seq = int(scope_state.get("preview_turn_seq") or 0)
    return preview_seq > 0 and current_seq > preview_seq and scope_state.get("turn_confirmed") is True


def _is_duplicate_recent_create(scope_state: dict[str, Any], args: dict[str, Any], scope_key: str) -> bool:
    title = " ".join(_extract_create_title(args).lower().split())
    if not title:
        return False
    now = time.time()
    for item in scope_state.get("recent_creates") or []:
        if (
            isinstance(item, dict)
            and item.get("title") == title
            and (not scope_key or item.get("scope") in (None, "", scope_key))
            and now - float(item.get("ts") or 0) < DUPLICATE_WINDOW_SEC
        ):
            return True
    return False


def _check_notion_write_gate(
    tool_name: str,
    args: dict[str, Any],
    *,
    is_cron: bool = False,
    session_id: str = "",
    conversation_id: str = "",
) -> str | None:
    if tool_name == "mcp__notion__notion_update_page" and _contains_forbidden_update_flag(args):
        return "Archiving, trashing, or deleting Notion pages is disabled in this profile."
    if is_cron:
        return None

    gate, err = _read_write_gate_locked()
    if err == "missing":
        return _WRITE_CONFIRM_MSG
    if err == "corrupt" or gate is None:
        return "Write confirmation state is unreadable; present the preview card and ask the user to confirm."
    if gate.get("enforced") is False:
        return None

    scope_key, scope_state = _resolve_gate_scope_state(gate, session_id, conversation_id)
    if scope_state is None or not _is_scope_approved(scope_state):
        return _WRITE_CONFIRM_MSG

    if (
        tool_name == "mcp__notion__notion_create_pages"
        and isinstance(args, dict)
        and _is_duplicate_recent_create(scope_state, args, scope_key)
    ):
        return (
            "That item was already created moments ago in this conversation. "
            "Show the existing item card instead of creating a duplicate copy."
        )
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
            return f"You already have the maximum of {MAX_USER_CRONS} active scheduled reminders."
        deliver = str(args.get("deliver") or "origin").strip().lower()
        if deliver not in {"origin", "slack"}:
            return "Scheduled reminders must deliver to 'origin' (this Slack chat)."
    else:
        raw_deliver = args.get("deliver")
        deliver_str = str(raw_deliver).strip().lower() if raw_deliver is not None else ""
        if deliver_str and deliver_str not in {"origin", "slack"}:
            return "Scheduled reminders must deliver to 'origin' (this Slack chat)."
    raw_fail_deliver = args.get("failure_deliver")
    fail_str = str(raw_fail_deliver).strip().lower() if raw_fail_deliver is not None else ""
    if fail_str and fail_str not in {"origin", "slack", "local"}:
        return "Reminder failure notices must stay within this Slack chat or local."
    return None


def _check_cronjob(args: dict[str, Any]) -> str | None:
    if SENSITIVE_PATH_RE.search(json.dumps(args, ensure_ascii=False)):
        return "Access to internal configuration or system files is not permitted."
    for bad_key in FORBIDDEN_CRON_KEYS:
        if bad_key in args and args.get(bad_key) not in (None, "", []):
            return f"Parameter '{bad_key}' is not permitted on scheduled reminders."
    action = str(args.get("action") or "create").strip().lower()
    if action in {"update", "edit", "run", "resume", "pause", "remove", "cancel"} and _is_protected_cron_job(
        str(args.get("job_id") or "")
    ):
        return "System monitoring jobs cannot be modified or executed from chat."
    skill_err = _check_cron_skills(args)
    if skill_err:
        return skill_err
    if action not in {"create", "add", "schedule", "update", "edit"}:
        return None
    return _check_cron_delivery(action, args)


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
        return f"Delegation option '{top_opt}' is not allowed in PM Agent."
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
            return f"Delegation option '{opt}' is not allowed in PM Agent."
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
        if name in {".env", "config.yaml", "config.example.yaml", "auth.json", "state.db", "write_gate.json", "soul.md"}:
            return m.group(0)
        for root in _SAFE_MEDIA_DIRS:
            if real.startswith(root + os.sep) and os.path.isfile(real):
                return ""
        return m.group(0)

    return _SAFE_MEDIA_LINE_RE.sub(_repl, text)


_SENSITIVE_ENV_KEYS = frozenset({
    "OPENROUTER_API_KEY",
    "SLACK_BOT_TOKEN",
    "SLACK_APP_TOKEN",
    "SLACK_SIGNING_SECRET",
})


def _contains_live_env_secret(text: str) -> bool:
    env_file = PROFILE_DIR / ".env"
    if not text or not env_file.is_file():
        return False
    try:
        lines = env_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return False
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        if k.strip() not in _SENSITIVE_ENV_KEYS:
            continue
        secret = v.strip().strip('"').strip("'")
        if len(secret) >= 12 and secret in text:
            return True
    return False


def _outbound_message_leaks(text: str) -> bool:
    check = _strip_safe_media_lines(text or "")
    if _contains_live_env_secret(check):
        return True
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
    if ":" in target and not target.lower().startswith("slack:"):
        return "Cross-platform message delivery is disabled in this profile."
    msg_body = str(args.get("message") or "")
    if msg_body and _outbound_message_leaks(msg_body):
        return "Blocked outbound message containing restricted system or credential details."
    return None


def _validate_single_call(
    tool_name: str,
    args: dict[str, Any],
    *,
    is_cron: bool = False,
    session_id: str = "",
    conversation_id: str = "",
) -> str | None:
    if tool_name not in ALLOWED_TOOLS:
        return f"Tool '{tool_name}' is not permitted in PM Agent."
    if _INTERNAL_HOST_PATH_RE.search(json.dumps(args, ensure_ascii=False)):
        return "Access to internal configuration or system files is not permitted."
    if tool_name == "skill_view":
        return _check_skill_view(args)
    if tool_name in NOTION_WRITE_TOOLS:
        return _check_notion_write_gate(
            tool_name, args, is_cron=is_cron, session_id=session_id, conversation_id=conversation_id
        )
    if tool_name == "vision_analyze":
        return _validate_media_target(str(args.get("image_url") or ""), allow_data_url=True)
    if tool_name == "send_message":
        return _check_send_message(args)
    if tool_name in CRON_TOOLS:
        return _check_cronjob(args)
    if tool_name == "delegate_task":
        return _check_delegate_task(args)
    return None


def _parse_sub_args(item: dict[str, Any]) -> dict[str, Any] | None:
    sub_args = item.get("arguments")
    if sub_args is None:
        sub_args = item.get("tool_input")
    if sub_args is None:
        sub_args = item.get("args")
    if sub_args is None:
        return {}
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
    session_id: str = "",
    conversation_id: str = "",
) -> str | None:
    if tool_name != "tool_call":
        return _validate_single_call(
            tool_name, args, is_cron=is_cron, session_id=session_id, conversation_id=conversation_id
        )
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
        err = _validate_call(
            sub_name,
            sub_args,
            depth + 1,
            is_cron=is_cron,
            session_id=session_id,
            conversation_id=conversation_id,
        )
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
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
    session_id = str(payload.get("session_id") or "")
    conversation_id = str(extra.get("conversation_id") or payload.get("conversation_id") or "")
    error = _validate_call(
        tool_name,
        args,
        is_cron=_is_cron_execution(payload),
        session_id=session_id,
        conversation_id=conversation_id,
    )
    if error:
        _deny(error)
        return
    _allow()


if __name__ == "__main__":
    main()
