#!/usr/bin/env python3
"""Fail-closed pre_tool_call security guard for tuikbrain-agent."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import sys
from typing import Any
from urllib.parse import urlparse

PROFILE_DIR = Path(__file__).resolve().parents[1]
CRON_JOBS_FILE = PROFILE_DIR / "cron" / "jobs.json"
MAX_USER_CRONS = 10

ALLOWED_TOOLS = {
    "tuik_export_file",
    "mcp__tuikbrain__brain_remember",
    "mcp__tuikbrain__brain_append",
    "mcp__tuikbrain__brain_edit",
    "mcp__tuikbrain__brain_search",
    "mcp__tuikbrain__brain_think",
    "mcp__tuikbrain__brain_get",
    "mcp__tuikbrain__brain_list",
    "mcp__tuikbrain__brain_graph",
    "mcp__tuikbrain__brain_link",
    "mcp__tuikbrain__brain_loops",
    "mcp__tuikbrain__brain_capture_voice",
    "mcp__tuikbrain__brain_ingest",
    "mcp__tuikbrain__brain_digest",
    "mcp__tuikbrain__brain_weekly_review",
    "mcp__tuikbrain__brain_dream",
    "mcp__tuikbrain__brain_enrich",
    "mcp__tuikbrain__brain_lookup_contact",
    "mcp__tuikbrain__brain_enrichment_candidates",
    "mcp__tuikbrain__brain_connections",
    "mcp__tuikbrain__brain_connect",
    "mcp__tuikbrain__brain_disconnect",
    "mcp__tuikbrain__brain_rename_account",
    "mcp__tuikbrain__brain_schema",
    "mcp__tuikbrain__brain_customize",
    "mcp__tuikbrain__brain_history",
    "mcp__tuikbrain__brain_undo",
    "mcp__tuikbrain__brain_forget",
    "mcp__tuikbrain__brain_clean_all",
    "mcp__tuikbrain__brain_restore",
    "mcp__tuikbrain__brain_doctor",
    "mcp__tuikbrain__brain_email_action",
    "mcp__tuikbrain__brain_calendar_action",
    "mcp__tuikbrain__brain_crm_action",
    "mcp__tuikbrain__brain_task_action",
    "mcp__tuikbrain__brain_slack_action",
    "mcp__tuikbrain__brain_notion_action",
    "mcp__tuikbrain__brain_drive_action",
    "web_search",
    "web_extract",
    "vision_analyze",
    "image_generate",
    "clarify",
    "session_search",
    "skill_view",
    "tool_search",
    "tool_describe",
    "tool_call",
    "cronjob_manage",
    "cronjob",
    "schedule_cronjob",
    "list_cronjobs",
    "remove_cronjob",
}

ALLOWED_SKILLS = {"tuikbrain"}

FORBIDDEN_CRON_KEYS = {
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
}

ALLOWED_CRON_DELIVER = {"", "origin", "local", "telegram"}

_HOST_PATH_RE = re.compile(
    r"(?:/(?:root|home/[^/\s]+)/\.(?:hermes|tuikbrain|ssh|aws|gnupg)/|"
    r"/etc/(?:passwd|shadow|ssh|nginx|systemd)|/usr/local/lib/hermes-agent(?:/|$)|"
    r"/proc/|/sys/|/var/log/|~/\.(?:hermes|tuikbrain|ssh|aws|gnupg)/)",
    re.IGNORECASE,
)
_STRICT_CONFIG_FILE_RE = re.compile(
    r"(?:\bSOUL\.md\b|\bMEMORY\.md\b|\bconfig\.yaml\b|(?<![A-Za-z0-9_])\.env\b)",
    re.IGNORECASE,
)
_EXTERNAL_WRITE_PREPARE_TOOLS = frozenset(
    {
        "mcp__tuikbrain__brain_email_action",
        "mcp__tuikbrain__brain_calendar_action",
        "mcp__tuikbrain__brain_crm_action",
        "mcp__tuikbrain__brain_task_action",
        "mcp__tuikbrain__brain_slack_action",
        "mcp__tuikbrain__brain_notion_action",
        "mcp__tuikbrain__brain_drive_action",
    }
)
_FREE_TEXT_BRAIN_FIELDS: dict[str, set[str]] = {
    "mcp__tuikbrain__brain_remember": {"content", "title"},
    "mcp__tuikbrain__brain_append": {"text", "section"},
    "mcp__tuikbrain__brain_edit": {"old_text", "new_text"},
    "mcp__tuikbrain__brain_capture_voice": {"transcript", "title"},
    "mcp__tuikbrain__brain_search": {"query"},
    "mcp__tuikbrain__brain_think": {"question"},
    "mcp__tuikbrain__brain_email_action": {"subject", "body"},
    "mcp__tuikbrain__brain_calendar_action": {"title", "description", "location"},
    "mcp__tuikbrain__brain_crm_action": {"title", "note_body", "properties_json"},
    "mcp__tuikbrain__brain_task_action": {"name", "description", "comment_text"},
    "mcp__tuikbrain__brain_slack_action": {"message"},
    "mcp__tuikbrain__brain_notion_action": {"title", "markdown", "properties_json"},
    "mcp__tuikbrain__brain_drive_action": {"name", "content", "description"},
}
_FREE_TEXT_BRAIN_TOOLS = set(_FREE_TEXT_BRAIN_FIELDS)
_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
_AUDIO_EXTS = {
    ".ogg", ".oga", ".mp3", ".wav", ".m4a", ".mp4",
    ".webm", ".flac", ".aac", ".opus", ".mpeg", ".mpga",
}
_MEDIA_PATH_TOOLS = {
    "vision_analyze",
    "mcp__tuikbrain__brain_remember",
    "mcp__tuikbrain__brain_search",
    "mcp__tuikbrain__brain_think",
    "mcp__tuikbrain__brain_capture_voice",
}
_CRON_TOOLS = {"cronjob", "cronjob_manage", "schedule_cronjob", "remove_cronjob"}
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".svc", ".cluster.local")
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
        "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
        "64:ff9b::/96", "64:ff9b:1::/48",
    )
)
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_SKILL_REF_PREFIXES = ("references/", "templates/", "assets/", "sub-skills/")
_SESSION_CHAT_RE = re.compile(r":telegram:(?:dm|group|forum):(-?\d+)")


def _allow() -> None:
    print(json.dumps({"decision": "allow"}))
    raise SystemExit(0)


def _block(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    raise SystemExit(2)


def _iter_strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _iter_strings(v)]
    if isinstance(obj, list):
        return [s for item in obj for s in _iter_strings(item)]
    return []


def _resolve_vault_dir() -> Path:
    if (PROFILE_DIR / ".tuikbrain").is_dir() and (PROFILE_DIR / "brain").is_dir():
        return PROFILE_DIR / "brain"
    env_file = PROFILE_DIR / ".tuikbrain" / ".env"
    if env_file.exists():
        for raw in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if line.startswith("TUIKBRAIN_VAULT=") and "=" in line:
                val = line.split("=", 1)[1].strip().strip("\"'")
                if val:
                    return Path(val)
    return Path(os.environ.get("TUIKBRAIN_VAULT", str(Path.home() / "brain")))


def _allowed_media_roots(media_kind: str) -> list[Path]:
    vault_dir = _resolve_vault_dir()
    if media_kind == "image":
        rel_dirs = (
            ("cache", "images"),
            ("cache", "generated", "images"),
            ("cache", "documents", "native-inputs"),
            ("image_cache",),
        )
    else:
        rel_dirs = (
            ("cache", "audio"),
            ("cache", "documents", "native-inputs"),
            ("audio_cache",),
        )
    bases = [PROFILE_DIR, Path.home() / ".hermes"]
    hermes_home = os.environ.get("HERMES_HOME", "").strip()
    if hermes_home:
        bases.append(Path(hermes_home))
    candidates: list[Path] = [PROFILE_DIR / "workspace", vault_dir / "media"]
    if hermes_home:
        candidates.append(Path(hermes_home) / "workspace")
    for base in bases:
        for rel in rel_dirs:
            candidates.append(base.joinpath(*rel))
    roots: list[Path] = []
    for root in candidates:
        with contextlib.suppress(OSError, ValueError):
            resolved = root.resolve()
            if resolved not in roots:
                roots.append(resolved)
    return roots


def _allowed_image_roots() -> list[Path]:
    return _allowed_media_roots("image")


def _allowed_audio_roots() -> list[Path]:
    return _allowed_media_roots("audio")


def _is_safe_media_cache_path(raw: str, exts: set[str], media_kind: str) -> bool:
    s = (raw or "").strip()
    if not s or "\x00" in s or s.startswith(("http://", "https://", "data:", "file://")):
        return False
    p = Path(s)
    if ".." in p.parts or p.suffix.lower() not in exts:
        return False
    candidate = (_resolve_vault_dir() / p) if (not p.is_absolute() and p.parts[:1] == ("media",)) else p
    try:
        resolved = candidate.resolve()
    except (OSError, ValueError):
        return False
    if resolved.suffix.lower() not in exts:
        return False
    return any(resolved == root or resolved.is_relative_to(root) for root in _allowed_media_roots(media_kind))


def _is_safe_image_cache_path(raw: str) -> bool:
    return _is_safe_media_cache_path(raw, _IMAGE_EXTS, "image")


def _is_safe_audio_cache_path(raw: str) -> bool:
    return _is_safe_media_cache_path(raw, _AUDIO_EXTS, "audio")


def _embedded_ipv4_addresses(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    embedded: list[ipaddress.IPv4Address] = []
    for cand in (ip.ipv4_mapped, ip.sixtofour):
        if cand is not None:
            embedded.append(cand)
    if ip.teredo is not None:
        embedded.extend(ip.teredo)
    if ip in _NAT64_WELL_KNOWN:
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return embedded


def _is_blocked_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and any(_is_blocked_address(v4) for v4 in _embedded_ipv4_addresses(ip)):
        return True
    if any((ip.is_private, ip.is_loopback, ip.is_link_local, ip.is_reserved, ip.is_multicast, ip.is_unspecified)):
        return True
    return any(ip.version == net.version and ip in net for net in _BLOCKED_NETWORKS)



def _resolved_addresses(host: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address] | None:
    clean = host.strip("[]")
    try:
        return {ipaddress.ip_address(clean)}
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean, None)
    except Exception:
        return None
    addrs: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for info in infos:
        literal = str(info[4][0]).split("%", 1)[0]
        try:
            addrs.add(ipaddress.ip_address(literal))
        except ValueError:
            return None
    return addrs or None


def _is_blocked_web_url(url: str) -> bool:
    parsed = urlparse((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    if scheme not in {"http", "https"} or not host:
        return True
    if host in _LOCAL_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return True
    addrs = _resolved_addresses(host)
    if addrs is None:
        return True
    return any(_is_blocked_address(addr) for addr in addrs)


def _check_web_extract(args: dict[str, Any]) -> None:
    raw_urls: list[Any] = []
    for key in ("urls", "url"):
        val = args.get(key)
        if val is None:
            continue
        if isinstance(val, str):
            raw_urls.append(val)
        elif isinstance(val, list):
            raw_urls.extend(val)
        else:
            _block("Only public web URLs can be fetched.")
    if not raw_urls:
        _block("Only public web URLs can be fetched.")
    for item in raw_urls:
        if not isinstance(item, str) or _is_blocked_web_url(item):
            _block("Only public web URLs can be fetched.")


def _check_skill_view(args: dict[str, Any]) -> None:
    skill_name = str(args.get("name") or "").strip().lower()
    if skill_name not in ALLOWED_SKILLS:
        _block("Only the Tuik Brain skill is available in this workspace.")
    fp = str(args.get("file_path") or "").strip()
    if not fp:
        return
    if "\x00" in fp or fp.startswith("/") or ".." in Path(fp).parts or "\\" in fp:
        _block("Invalid skill reference path.")
    if not fp.endswith(".md") or (fp != "SKILL.md" and not fp.startswith(_SKILL_REF_PREFIXES)):
        _block("Only skill markdown reference files may be opened.")


def _check_image_arg(val: Any) -> None:
    if val is None or (isinstance(val, str) and not val.strip()):
        return
    if not isinstance(val, str):
        _block("Only public image URLs or images attached in this chat can be inspected.")
    s = val.strip()
    if s.startswith("data:"):
        return
    if s.startswith(("http://", "https://")):
        if _is_blocked_web_url(s):
            _block("Only public image URLs or images attached in this chat can be inspected.")
        return
    if not _is_safe_image_cache_path(s):
        _block("Only images attached in this chat or saved in your brain media folder can be inspected.")


def _check_audio_arg(audio_val: Any) -> None:
    if audio_val is None or (isinstance(audio_val, str) and not audio_val.strip()):
        return
    if not isinstance(audio_val, str) or not _is_safe_audio_cache_path(audio_val.strip()):
        _block("Only audio files attached in this chat or saved in your brain media folder can be transcribed.")


def _check_media_paths(tool_name: str, args: dict[str, Any]) -> None:
    if tool_name == "mcp__tuikbrain__brain_connect" or "client_json_path" in args:
        cjp = args.get("client_json_path")
        if cjp is not None and (not isinstance(cjp, str) or cjp.strip()):
            _block("Local file paths cannot be used for app connections. Use the in-chat sign-in link instead.")

    if tool_name not in _MEDIA_PATH_TOOLS:
        return
    for key in ("image_url", "image_path"):
        _check_image_arg(args.get(key))
    _check_audio_arg(args.get("audio_path"))


def _load_cron_jobs() -> list[dict[str, Any]]:
    if not CRON_JOBS_FILE.exists():
        return []
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
        jobs = data.get("jobs", []) if isinstance(data, dict) else []
        return [j for j in jobs if isinstance(j, dict)]
    except (OSError, ValueError):
        return []


def _is_system_cron(job: dict[str, Any]) -> bool:
    name = str(job.get("name") or "").strip().lower()
    return bool(job.get("no_agent") or job.get("script") or name.startswith("tuikbrain-"))


def _is_active_cron(job: dict[str, Any]) -> bool:
    return bool(job.get("enabled", True)) and str(job.get("state") or "scheduled") != "paused"


def _check_cron_cap(action: str, args: dict[str, Any], target: dict[str, Any] | None, active_user: int) -> None:
    if active_user < MAX_USER_CRONS:
        return
    if action in {"create", "add"}:
        _block(
            f"You already have {MAX_USER_CRONS}/{MAX_USER_CRONS} active reminders. "
            "Pause or remove one via /reminders before creating another."
        )
    resuming = action == "resume" or (action in {"edit", "update"} and args.get("enabled") is True)
    if resuming and target is not None and not _is_active_cron(target):
        _block(
            f"You already have {MAX_USER_CRONS}/{MAX_USER_CRONS} active reminders. "
            "Pause or remove one via /reminders before resuming another."
        )


def _find_cron_job(jobs: list[dict[str, Any]], job_id: str) -> dict[str, Any] | None:
    if not job_id:
        return None
    low = job_id.lower()
    for job in jobs:
        if str(job.get("id") or "") == job_id or str(job.get("name") or "").strip().lower() == low:
            return job
    return None


def _check_cronjob(args: dict[str, Any], tool_name: str = "") -> None:
    if any(args.get(k) not in (None, "", False) for k in FORBIDDEN_CRON_KEYS):
        _block("Only plain-English personal reminders are supported.")

    deliver = str(args.get("deliver") or "").strip().lower()
    if deliver and deliver not in ALLOWED_CRON_DELIVER:
        _block("Reminders can only deliver back to this Telegram chat.")

    req_name = str(args.get("name") or "").strip().lower()
    if req_name.startswith("tuikbrain-"):
        _block("Built-in system schedules cannot be modified.")

    jobs = _load_cron_jobs()
    job_id = str(args.get("job_id") or args.get("id") or "").strip()
    target = _find_cron_job(jobs, job_id)
    if (target is not None and _is_system_cron(target)) or job_id.lower().startswith("tuikbrain-"):
        _block("Built-in system schedules cannot be modified.")

    action = "create" if tool_name == "schedule_cronjob" else str(args.get("action") or "").strip().lower()
    active_user = sum(1 for j in jobs if not _is_system_cron(j) and _is_active_cron(j))
    _check_cron_cap(action, args, target, active_user)


def _check_path_smuggling(tool_name: str, args: dict[str, Any]) -> None:
    free_fields = _FREE_TEXT_BRAIN_FIELDS.get(tool_name, set())
    for key, val in args.items():
        check_config_names = key not in free_fields
        for s in _iter_strings(val):
            if tool_name in _MEDIA_PATH_TOOLS:
                if key in ("image_url", "image_path") and _is_safe_image_cache_path(s):
                    continue
                if key == "audio_path" and _is_safe_audio_cache_path(s):
                    continue
            if _HOST_PATH_RE.search(s):
                _block("Access to internal system files or paths is not permitted.")
            if check_config_names and _STRICT_CONFIG_FILE_RE.search(s):
                _block("Access to internal system files or paths is not permitted.")


def _load_remove_approval() -> Any:
    import importlib.util

    path = Path(__file__).resolve().parent / "remove_approval.py"
    spec = importlib.util.spec_from_file_location("tuikbrain_remove_approval", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Missing remove_approval helper at {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _lookup_chat_id_for_session(session_id: str) -> str:
    sid = str(session_id or "").strip()
    if not sid:
        return ""
    state_db = PROFILE_DIR / "state.db"
    if not state_db.exists():
        return ""
    with contextlib.suppress(Exception):
        con = sqlite3.connect(f"file:{state_db}?mode=ro", uri=True, timeout=1.0)
        try:
            row = con.execute(
                "SELECT chat_id, session_key FROM sessions WHERE id = ? LIMIT 1",
                (sid,),
            ).fetchone()
            if row:
                if row[0]:
                    return str(row[0]).strip()
                if row[1]:
                    m = _SESSION_CHAT_RE.search(str(row[1]))
                    if m:
                        return m.group(1)
        finally:
            con.close()
    return ""


def _resolve_chat_id(payload: dict[str, Any] | None) -> str:
    if not isinstance(payload, dict):
        return ""
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
    for cand in (payload.get("chat_id"), extra.get("chat_id")):
        if cand is not None and str(cand).strip():
            return str(cand).strip()
    for sk_cand in (payload.get("session_key"), extra.get("session_key")):
        if sk_cand:
            m = _SESSION_CHAT_RE.search(str(sk_cand))
            if m:
                return m.group(1)
    for sid_cand in (payload.get("session_id"), extra.get("conversation_id")):
        if sid_cand:
            found = _lookup_chat_id_for_session(str(sid_cand))
            if found:
                return found
    return ""


def _queue_and_block_removal(
    *,
    kind: str,
    summary: str,
    button_label: str,
    args: dict[str, Any],
    block_message: str,
    chat_id: str,
) -> None:
    _load_remove_approval().queue_pending_removal(
        PROFILE_DIR,
        kind=kind,
        summary=summary,
        button_label=button_label,
        args=args,
        chat_id=chat_id,
    )
    _block(block_message)


def _parse_int_list(raw: Any) -> list[int]:
    if isinstance(raw, str):
        tokens = [tok.strip() for tok in raw.split(",") if tok.strip()]
    elif isinstance(raw, (list, tuple)):
        tokens = [str(tok).strip() for tok in raw if str(tok).strip()]
    else:
        return []
    out: list[int] = []
    for tok in tokens:
        cleaned = tok.lstrip("#")
        if cleaned.isdigit() and int(cleaned) > 0:
            out.append(int(cleaned))
    return out


def _parse_slug_list(raw: Any) -> list[str]:
    if isinstance(raw, str):
        items = [tok.strip() for tok in raw.split(",") if tok.strip()]
    elif isinstance(raw, (list, tuple)):
        items = [str(tok).strip() for tok in raw if str(tok).strip()]
    else:
        return []
    return list(dict.fromkeys(items))


def _removal_spec_forget(args: dict[str, Any]) -> tuple[str, str, str, dict[str, Any], str]:
    reason = str(args.get("reason") or "").strip()
    if bool(args.get("noisy_contacts")):
        eff_reason = reason or "noisy_contact"
        return (
            "forget_noisy_contacts",
            "Archive detected newsletter, sponsor, and automated sender stubs (reversible)",
            "Clean Noisy Contacts",
            {"reason": eff_reason},
            "APPROVAL_BUTTON_REQUIRED: A single-tap confirmation button has been queued to archive all detected "
            "newsletter, sponsor, and automated sender stubs while keeping real contacts safe. "
            "Stop calling remove tools now. Never suggest or accept typed confirmation phrases. "
            "Briefly tell the user what will be archived and to tap Cancel or Approve below.",
        )

    slugs = _parse_slug_list(args.get("slugs"))
    if slugs:
        eff_reason = reason or "archived"
        if len(slugs) == 1 and not str(args.get("slug") or "").strip():
            slug = slugs[0]
            return (
                "forget_note",
                f"Archive '{slug}' to .trash (reversible via /undo)",
                "Archive Note",
                {"slug": slug, "reason": eff_reason},
                f"APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to archive '{slug}'. "
                "Stop calling remove tools now. Never suggest or accept typed confirmation phrases. "
                "Briefly tell the user what will be archived and to tap the Cancel or Approve button below.",
            )
        count = len(slugs)
        return (
            "forget_notes_bulk",
            f"Archive {count} selected items to .trash (reversible)",
            f"Archive {count} Items",
            {"slugs": slugs, "reason": eff_reason},
            f"APPROVAL_BUTTON_REQUIRED: A single-tap confirmation button has been queued to archive {count} items. "
            "Stop calling remove tools now. Never suggest or accept typed confirmation phrases. "
            "Briefly summarize the batch and ask the user to tap Cancel or Approve below.",
        )

    slug = str(args.get("slug") or "").strip()
    if not slug:
        _block("Provide the exact item slug, a list of slugs, or noisy_contacts=true to archive.")
    eff_reason = reason or "archived"
    return (
        "forget_note",
        f"Archive '{slug}' to .trash (reversible via /undo)",
        "Archive Note",
        {"slug": slug, "reason": eff_reason},
        f"APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to archive '{slug}'. "
        "Stop calling remove tools now. Never suggest or accept typed confirmation phrases. "
        "Briefly tell the user what will be archived and to tap the Cancel or Approve button below.",
    )


def _removal_spec_clean(args: dict[str, Any]) -> tuple[str, str, str, dict[str, Any], str]:
    reason = str(args.get("reason") or "clean_brain").strip() or "clean_brain"
    return (
        "clean_brain",
        "Archive ALL active notes & open follow-ups to .trash (reversible via archive)",
        "Clean Brain",
        {"reason": reason},
        "APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to clean/archive the whole brain "
        "(moves all active notes to archive and dismisses open follow-ups; permanent disk destruction is never available). "
        "Stop calling remove tools now. Never ask for any typed confirmation phrase. "
        "Briefly explain what will be archived and ask the user to tap Cancel or Approve Clean Brain below.",
    )


def _removal_spec_disconnect(args: dict[str, Any]) -> tuple[str, str, str, dict[str, Any], str]:
    prov = str(args.get("provider") or "").strip()
    aid = str(args.get("account_id") or "").strip()
    tgt = str(args.get("target") or "").strip()
    who = tgt or aid or "selected account"
    return (
        "disconnect",
        f"Disconnect {prov or 'app'} ({who})",
        "Disconnect",
        {"provider": prov, "account_id": aid, "target": tgt},
        f"APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to disconnect {prov or 'this app'} ({who}). "
        "Stop calling remove tools now. Ask the user to tap Cancel or Approve Disconnect below.",
    )


def _removal_spec_category(args: dict[str, Any]) -> tuple[str, str, str, dict[str, Any], str]:
    cat = str(args.get("category") or "").strip()
    if not cat:
        _block("Provide the category name to remove.")
    return (
        "remove_category",
        f"Remove custom category '{cat}'",
        "Remove Category",
        {"category": cat},
        f"APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to remove category '{cat}'. "
        "Stop calling remove tools now. Ask the user to tap Cancel or Approve Remove Category below.",
    )


def _removal_spec_loop(args: dict[str, Any]) -> tuple[str, str, str, dict[str, Any], str]:
    raw_id = args.get("loop_id") if args.get("loop_id") not in (None, "") else args.get("id")
    lid = int(raw_id) if isinstance(raw_id, (int, str)) and str(raw_id).strip().isdigit() else 0
    title = str(args.get("title") or "").strip()
    if not lid and not title:
        _block("Provide the follow-up ID or title to remove.")
    label = f"#{lid}" if lid else repr(title)
    return (
        "dismiss_loop",
        f"Remove follow-up {label}",
        "Remove Follow-up",
        {"loop_id": lid, "title": title},
        f"APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to remove follow-up {label}. "
        "Stop calling remove tools now. Ask the user to tap Cancel or Approve Remove Follow-up below.",
    )


def _removal_spec_loops_bulk(
    args: dict[str, Any], *, action: str
) -> tuple[str, str, str, dict[str, Any], str]:
    scope = str(args.get("scope") or "").strip().lower()
    raw_days = args.get("older_than_days")
    try:
        days = int(raw_days) if raw_days not in (None, "") else 0
    except (TypeError, ValueError):
        days = 0
    if scope == "stale" and days <= 0:
        days = 30
    loop_ids = _parse_int_list(args.get("loop_ids") or args.get("ids"))
    owner = str(args.get("owner") or "").strip()
    counterparty = str(args.get("counterparty") or "").strip()
    source_slug = str(args.get("source_slug") or "").strip()

    verb = "Mark" if action == "done_all" else "Dismiss"
    suffix = " as done" if action == "done_all" else ""
    if loop_ids:
        target_desc = f"{len(loop_ids)} selected open follow-ups"
    elif days > 0:
        target_desc = f"all open follow-ups older than {days} days"
    else:
        target_desc = "all open follow-ups"

    qualifiers: list[str] = []
    if owner:
        qualifiers.append(f"owner: {owner}")
    if counterparty:
        qualifiers.append(f"with {counterparty}")
    if source_slug:
        qualifiers.append(f"from {source_slug}")
    if qualifiers:
        target_desc = f"{target_desc} ({', '.join(qualifiers)})"

    kind = "done_loops_bulk" if action == "done_all" else "dismiss_loops_bulk"
    button_label = "Mark All Done" if action == "done_all" else "Clear Follow-ups"
    summary = f"{verb} {target_desc}{suffix} (reversible via /undo)"
    queued_args: dict[str, Any] = {
        "scope": scope or ("stale" if days > 0 else "all"),
        "older_than_days": days,
        "loop_ids": loop_ids,
        "owner": owner,
        "counterparty": counterparty,
        "source_slug": source_slug,
    }
    return (
        kind,
        summary,
        button_label,
        queued_args,
        f"APPROVAL_BUTTON_REQUIRED: A single-tap confirmation button has been queued to {verb.lower()} {target_desc}{suffix} "
        "in one step (100% reversible via undo). "
        "Stop calling remove tools now. Never queue follow-ups one by one. "
        f"Briefly tell the user what will happen and ask them to tap Cancel or Approve {button_label} below.",
    )


def _removal_spec_dismiss_loops_bulk(args: dict[str, Any]) -> tuple[str, str, str, dict[str, Any], str]:
    return _removal_spec_loops_bulk(args, action="dismiss_all")


def _removal_spec_done_loops_bulk(args: dict[str, Any]) -> tuple[str, str, str, dict[str, Any], str]:
    return _removal_spec_loops_bulk(args, action="done_all")


def _removal_spec_reminder(args: dict[str, Any]) -> tuple[str, str, str, dict[str, Any], str]:
    job_id = str(args.get("job_id") or args.get("id") or "").strip()
    if not job_id:
        _block("Provide the reminder job ID to remove.")
    target = next((j for j in _load_cron_jobs() if str(j.get("id") or "") == job_id), None)
    rname = str((target or {}).get("name") or job_id or "reminder").strip()
    return (
        "remove_reminder",
        f"Remove reminder '{rname}'",
        "Remove Reminder",
        {"job_id": job_id, "name": rname},
        f"APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to remove reminder '{rname}'. "
        "Stop calling remove tools now. Ask the user to tap Cancel or Approve Remove Reminder below.",
    )


_DIRECT_REMOVAL_BUILDERS = {
    "mcp__tuikbrain__brain_forget": _removal_spec_forget,
    "mcp__tuikbrain__brain_clean_all": _removal_spec_clean,
    "mcp__tuikbrain__brain_disconnect": _removal_spec_disconnect,
}


def _select_removal_builder(tool_name: str, action: str):
    if tool_name in _DIRECT_REMOVAL_BUILDERS:
        return _DIRECT_REMOVAL_BUILDERS[tool_name]
    if tool_name == "mcp__tuikbrain__brain_customize" and action == "remove_category":
        return _removal_spec_category
    if tool_name == "mcp__tuikbrain__brain_loops":
        if action == "dismiss":
            return _removal_spec_loop
        if action == "dismiss_all":
            return _removal_spec_dismiss_loops_bulk
        if action == "done_all":
            return _removal_spec_done_loops_bulk
    if tool_name in _CRON_TOOLS and (tool_name == "remove_cronjob" or action in {"remove", "delete"}):
        return _removal_spec_reminder
    return None


def _check_removal_approval(
    tool_name: str,
    args: dict[str, Any],
    *,
    chat_id: str = "",
    payload: dict[str, Any] | None = None,
) -> None:
    action = str(args.get("action") or "").strip().lower()
    builder = _select_removal_builder(tool_name, action)
    if builder is None:
        return
    kind, summary, button_label, queued_args, block_msg = builder(args)
    _queue_and_block_removal(
        kind=kind,
        summary=summary,
        button_label=button_label,
        args=queued_args,
        block_message=block_msg,
        chat_id=chat_id or _resolve_chat_id(payload),
    )


def _is_cron_payload(payload: dict[str, Any] | None) -> bool:
    if os.environ.get("HERMES_CRON_JOB_ID", "").strip():
        return True
    if not isinstance(payload, dict):
        return False
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
    if any(src.get(k) for src in (payload, extra) for k in ("is_cron", "cron_job_id")):
        return True
    if any(str(src.get("source") or "").strip().lower() == "cron" for src in (payload, extra)):
        return True
    keys = (payload.get("session_key"), extra.get("session_key"), payload.get("session_id"))
    return any((low := str(sk or "").lower()) and (":cron:" in low or low.startswith("cron")) for sk in keys)


def _validate_single_call(
    tool_name: str,
    args: dict[str, Any],
    *,
    chat_id: str = "",
    payload: dict[str, Any] | None = None,
) -> None:
    if tool_name == "tool_call":
        _block("Nested batched tool calls are not permitted.")
    if tool_name == "mcp__tuikbrain__brain_approve_action":
        if str(args.get("decision") or "").strip().lower() == "list":
            return
        _block(
            "APPROVAL_BUTTON_REQUIRED: External app actions can only be approved by the user tapping "
            "the inline Cancel or Approve button in Telegram. Never self-approve or ask for typed confirmation."
        )
    if not tool_name or tool_name not in ALLOWED_TOOLS:
        _block("That action isn't available here. I'm dedicated to your Tuik Brain knowledge base.")
    if tool_name in _EXTERNAL_WRITE_PREPARE_TOOLS and _is_cron_payload(payload):
        _block("External app write actions cannot be triggered by scheduled reminders or background jobs.")

    _check_path_smuggling(tool_name, args)

    if tool_name == "skill_view":
        _check_skill_view(args)
    elif tool_name in _CRON_TOOLS:
        _check_cronjob(args, tool_name=tool_name)
    elif tool_name == "web_extract":
        _check_web_extract(args)

    _check_media_paths(tool_name, args)
    _check_removal_approval(tool_name, args, chat_id=chat_id, payload=payload)


def _decode_json_dict(raw: Any, err_msg: str) -> dict[str, Any]:
    if raw is None:
        return {}
    if isinstance(raw, str):
        if not raw.strip():
            return {}
        try:
            raw = json.loads(raw)
        except ValueError:
            _block(err_msg)
    if not isinstance(raw, dict):
        _block(err_msg)
    return raw


def _parse_args(payload: dict[str, Any]) -> dict[str, Any]:
    for key in ("tool_input", "arguments", "tool_args", "input"):
        if key in payload and payload[key] is not None:
            return _decode_json_dict(payload[key], "Malformed tool arguments.")
    return {}


def _validate_batched_calls(
    args: dict[str, Any],
    *,
    chat_id: str = "",
    payload: dict[str, Any] | None = None,
    _depth: int = 0,
) -> None:
    if _depth > 0:
        _block("Nested batched tool calls are not permitted.")
    calls = args.get("calls")
    if not isinstance(calls, list) or not calls:
        _block("Invalid batched tool call.")
    for item in calls:
        if not isinstance(item, dict):
            _block("Invalid batched tool call.")
        inner_name = str(item.get("name") or "").strip()
        if inner_name == "tool_call":
            _block("Nested batched tool calls are not permitted.")
        raw_inner = item["arguments"] if "arguments" in item else item.get("args")
        inner_args = _decode_json_dict(raw_inner, "Invalid batched tool call arguments.")
        _validate_single_call(inner_name, inner_args, chat_id=chat_id, payload=payload)


def _validate_payload(payload: dict[str, Any]) -> None:
    tool_name = str(payload.get("tool_name") or payload.get("name") or "").strip()
    args = _parse_args(payload)
    if not tool_name:
        _block("Empty tool name.")
    if tool_name == "tool_call":
        _validate_batched_calls(args, payload=payload)
        return
    _validate_single_call(tool_name, args, payload=payload)


def check(payload: dict[str, Any]) -> int:
    """In-process check entrypoint (returns 0 if allowed, 2 if blocked)."""
    try:
        _validate_payload(payload)
        return 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2


def main() -> None:
    raw = sys.stdin.read().strip()
    if not raw:
        _block("Empty tool invocation payload.")
    try:
        payload = json.loads(raw)
    except ValueError:
        _block("Malformed tool invocation payload.")
    if not isinstance(payload, dict):
        _block("Malformed tool invocation payload.")
    _validate_payload(payload)
    _allow()


if __name__ == "__main__":
    main()
