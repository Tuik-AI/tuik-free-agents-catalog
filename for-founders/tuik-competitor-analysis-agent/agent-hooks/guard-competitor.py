#!/usr/bin/env python3
"""Fail-closed pre_tool_call security guard for competitor-analysis-agent.

Runs as a standalone subprocess: reads one JSON payload on stdin and prints a
``{"decision": "allow"|"block"}`` line. Everything here must stay dependency-free
(standard library only) so the guard works even when the agent's venv is broken.
"""

from __future__ import annotations

import contextlib
import importlib.util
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
BRANDS_STATE_FILE = PROFILE_DIR / "workspace" / "brands_state.json"
MAX_USER_CRONS = 10
MAX_TOOL_CALL_DEPTH = 3

ALLOWED_TOOLS = {
    "tuik_export_file",
    "competitor_brand_focus",
    "competitor_discover",
    "competitor_analyze_website",
    "competitor_social_and_channels",
    "competitor_fetch_reviews",
    "competitor_render_matrix",
    "skill_view",
    "web_search",
    "web_extract",
    "vision_analyze",
    "session_search",
    "cronjob_manage",
    "cronjob",
    "schedule_cronjob",
    "remove_cronjob",
    "tool_search",
    "tool_describe",
    "tool_call",
}

CRON_TOOLS = {"cronjob_manage", "cronjob", "schedule_cronjob", "remove_cronjob"}

ALLOWED_SKILLS = {
    "brand-setup-and-discovery",
    "competitor-product-pricing-tech",
    "competitor-marketing-social-brand",
    "competitor-reviews-sentiment",
    "competitor-swot-positioning",
}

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

SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|(?:^|[\s\"'=:,;({\[])/(?:etc|proc|sys)/|"
    r"/(?:root|home/[^/\s]+)/\.(?:hermes|ssh|aws|gnupg)|"
    r"/home/[^/\s\"']+/\.hermes|/proc/self|\.env\b|config\.yaml\b|SOUL\.md\b|"
    r"auth\.json\b|state\.db\b|jobs\.json\b|"
    r"guard-competitor\.py\b|brands_state\.json\b|pending_removals\.json\b|\.\./|\.\.\\)",
    re.IGNORECASE,
)

# On search queries, allow legitimate DevOps competitor searches mentioning ".env" or "config.yaml"
# while keeping all host paths, internal profile files, and traversal strictly blocked.
SEARCH_TOOLS = {"web_search", "session_search", "competitor_discover"}
SEARCH_SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|(?:^|[\s\"'=:,;({\[])/(?:etc|proc|sys)/|"
    r"/(?:root|home/[^/\s]+)/\.(?:hermes|ssh|aws|gnupg)|"
    r"/home/[^/\s\"']+/\.hermes|/proc/self|SOUL\.md\b|guard-competitor\.py\b|"
    r"brands_state\.json\b|pending_removals\.json\b|\.\./|\.\.\\)",
    re.IGNORECASE,
)

_IMAGE_SUBDIRS = (
    "workspace/charts",
    "workspace/exports",
    "image_cache",
    "cache/images",
    "cache/generated",
    "cache/generated/images",
    "cache/vision",
    "cache/documents",
)
_HERMES_IMAGE_SUBDIRS = (
    "cache/images",
    "cache/generated",
    "cache/generated/images",
    "image_cache",
    "cache/vision",
    "cache/documents",
)


def _safe_image_roots() -> tuple[Path, ...]:
    candidates: list[Path] = [*(PROFILE_DIR / sub for sub in _IMAGE_SUBDIRS)]
    candidates.extend(Path.home() / ".hermes" / sub for sub in _HERMES_IMAGE_SUBDIRS)
    hermes_home = os.environ.get("HERMES_HOME", "").strip()
    if hermes_home:
        hh = Path(hermes_home)
        candidates.extend(hh / sub for sub in _IMAGE_SUBDIRS)
    roots: list[Path] = []
    for root in candidates:
        with contextlib.suppress(OSError):
            resolved = root.resolve()
            if resolved not in roots:
                roots.append(resolved)
    return tuple(roots)


_SAFE_IMAGE_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff", ".tif", ".avif", ".heic", ".pdf",
})
_DATA_IMAGE_RE = re.compile(r"^data:image/(?:png|jpeg|jpg|webp|gif|avif);base64,[A-Za-z0-9+/=\s]+$", re.IGNORECASE)
_SESSION_CHAT_RE = re.compile(r":telegram:(?:dm|group|forum):(-?\d+)")

_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.ip_network("64:ff9b:1::/48")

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

BULK_TARGETS = {"", "all", "*", "everything", "all brands", "all competitors"}

_REMOVE_APPROVAL_MOD: Any = None


def _load_remove_approval() -> Any:
    global _REMOVE_APPROVAL_MOD
    if _REMOVE_APPROVAL_MOD is not None:
        return _REMOVE_APPROVAL_MOD
    path = Path(__file__).resolve().with_name("remove_approval.py")
    spec = importlib.util.spec_from_file_location("competitor_remove_approval", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not load remove_approval helper")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _REMOVE_APPROVAL_MOD = mod
    return mod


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


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def _is_blocked_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and _is_blocked_ipv6(ip):
        return True
    if _is_non_public_ip(ip):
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
    """Return the rejection reason when *raw_url* is not a public http(s) URL, else ``None``."""
    try:
        parsed = urlparse((raw_url or "").strip())
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        scheme = parsed.scheme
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


def _check_static_host_safety(raw_value: str, *, require_scheme: bool = False) -> str | None:
    """Reject non-http(s) schemes, localhost/internal hosts, and non-public IP literals without DNS lookup."""
    s = (raw_value or "").strip()
    if not s:
        return None
    has_scheme = "://" in s
    if require_scheme and not has_scheme:
        target = f"https://{s}"
    else:
        target = s if has_scheme else f"https://{s}"
    try:
        parsed = urlparse(target)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        scheme = parsed.scheme.lower()
    except Exception:
        return "URL could not be parsed"
    if scheme not in {"http", "https"}:
        return "only http:// and https:// URLs are allowed"
    if not host:
        return "URL is missing a host"
    if host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return "local and internal hostnames are not allowed"
    bare_host = host.split("%", 1)[0]
    with contextlib.suppress(ValueError):
        if _is_blocked_address(ipaddress.ip_address(bare_host)):
            return "only public internet addresses are allowed"
    return None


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


def _first_payload_str(payload: dict[str, Any], keys: tuple[str, ...]) -> str:
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
    source = payload.get("source") if isinstance(payload.get("source"), dict) else {}
    for container in (payload, extra, source):
        for key in keys:
            val = container.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()
    return ""


def _resolve_chat_id(payload: dict[str, Any] | None) -> str:
    if not isinstance(payload, dict):
        return ""
    direct = _first_payload_str(payload, ("chat_id",))
    if direct:
        return direct
    session_key = _first_payload_str(payload, ("session_key",))
    if session_key:
        m = _SESSION_CHAT_RE.search(session_key)
        if m:
            return m.group(1)
    session_id = _first_payload_str(payload, ("session_id", "conversation_id"))
    return _lookup_chat_id_for_session(session_id) if session_id else ""


def _resolve_caller_scope(payload: dict[str, Any] | None) -> tuple[str, str, str]:
    if not isinstance(payload, dict):
        return "", "", ""
    chat_id = _resolve_chat_id(payload)
    user_id = _first_payload_str(payload, ("user_id", "sender_id"))
    thread_id = _first_payload_str(payload, ("thread_id", "message_thread_id"))
    return chat_id, user_id, thread_id


def _load_brands_state() -> dict[str, Any]:
    override = os.environ.get("COMPETITOR_AGENT_STATE_FILE", "").strip()
    state_file = Path(override) if override else BRANDS_STATE_FILE
    if not state_file.exists():
        return {}
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _resolve_brand_display(ref: str) -> str:
    state = _load_brands_state()
    brands = state.get("brands") if isinstance(state.get("brands"), list) else []
    low = ref.strip().lower()
    for idx, b in enumerate(brands, start=1):
        if not isinstance(b, dict):
            continue
        slot = str(b.get("slot") or idx)
        name = str(b.get("name") or "").strip()
        dom = str(b.get("domain") or "").strip().lower()
        if low in {slot, name.lower(), dom, str(b.get("id") or "").lower()}:
            return name or ref
    return ref


def _brand_matches_ref(brand: dict[str, Any], low_brand: str, active_id: str) -> bool:
    if not low_brand:
        return not active_id or str(brand.get("id") or "") == active_id
    return low_brand in {
        str(brand.get("slot") or ""),
        str(brand.get("name") or "").strip().lower(),
        str(brand.get("domain") or "").strip().lower(),
        str(brand.get("id") or "").lower(),
    }


def _find_competitor_name(brand: dict[str, Any], low_comp: str) -> str | None:
    for comp in brand.get("competitors") or []:
        if not isinstance(comp, dict):
            continue
        cname = str(comp.get("name") or "").strip()
        cdom = str(comp.get("domain") or "").strip().lower()
        if low_comp in {cname.lower(), cdom, str(comp.get("id") or "").lower()}:
            return cname
    return None


def _resolve_competitor_display(comp_ref: str, brand_ref: str = "") -> str:
    state = _load_brands_state()
    brands = state.get("brands") if isinstance(state.get("brands"), list) else []
    active_id = str(state.get("active_brand_id") or "")
    low_comp = comp_ref.strip().lower()
    low_brand = brand_ref.strip().lower()
    for brand in brands:
        if not isinstance(brand, dict) or not _brand_matches_ref(brand, low_brand, active_id):
            continue
        found = _find_competitor_name(brand, low_comp)
        if found is not None:
            return found or comp_ref
    return comp_ref


def _load_cron_jobs() -> list[dict[str, Any]] | None:
    """Saved cron job records; ``None`` when ``jobs.json`` exists but is unreadable (fail closed)."""
    if not CRON_JOBS_FILE.exists():
        return []
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    jobs = data.get("jobs", [])
    if not isinstance(jobs, list):
        return None
    return [job for job in jobs if isinstance(job, dict)]


def _count_active_user_crons() -> int | None:
    """Active user briefings; ``None`` when ``jobs.json`` exists but is unreadable (fail closed)."""
    jobs = _load_cron_jobs()
    if jobs is None:
        return None
    return sum(
        1
        for job in jobs
        if job.get("enabled", True) is not False and not str(job.get("name", "")).startswith("system_")
    )


def _is_target_cron_already_active(args: dict[str, Any]) -> bool:
    """True only when the target job already exists and is currently enabled."""
    jobs = _load_cron_jobs()
    if not jobs:
        return False
    target_id = str(args.get("job_id") or args.get("id") or "").strip()
    target_name = str(args.get("name") or "").strip().lower()
    if not target_id and not target_name:
        return False
    for job in jobs:
        if target_id and str(job.get("id") or "").strip() == target_id:
            return job.get("enabled", True) is not False
        if target_name and str(job.get("name") or "").strip().lower() == target_name:
            return job.get("enabled", True) is not False
    return False


def _queue_removal(
    *,
    kind: str,
    summary: str,
    button_label: str,
    args: dict[str, Any],
    block_message: str,
    payload: dict[str, Any] | None = None,
) -> str:
    chat_id, user_id, thread_id = _resolve_caller_scope(payload)
    try:
        _load_remove_approval().queue_pending_removal(
            PROFILE_DIR,
            kind=kind,
            summary=summary,
            button_label=button_label,
            args=args,
            chat_id=chat_id,
            user_id=user_id,
            thread_id=thread_id,
        )
    except Exception:
        return "Removal confirmation could not be prepared right now. Nothing was removed."
    return block_message


def _check_domain_and_url_args(args: dict[str, Any]) -> str | None:
    for key in ("brand_domain", "competitor_domain", "linkedin_url"):
        raw = str(args.get(key) or "").strip()
        if not raw:
            continue
        reason = _check_static_host_safety(raw, require_scheme=(key == "linkedin_url"))
        if reason:
            return f"Parameter '{key}' is not a public website ({reason})."
    return None


def _check_brand_focus(args: dict[str, Any], payload: dict[str, Any] | None = None) -> str | None:
    url_err = _check_domain_and_url_args(args)
    if url_err:
        return url_err
    action = str(args.get("action") or "get").strip().lower()
    if action not in {"remove_brand", "remove_competitor"}:
        return None
    if action == "remove_brand":
        raw_ref = str(
            args.get("brand_name")
            or args.get("brand_domain")
            or args.get("replace_slot")
            or ""
        ).strip()
        if raw_ref.lower() in BULK_TARGETS:
            return "Specify a single brand to remove; bulk wipes are not permitted."
        display = _resolve_brand_display(raw_ref)
        return _queue_removal(
            kind="remove_brand",
            summary=f"Remove saved brand '{display}'",
            button_label="Remove Brand",
            args={"brand_ref": raw_ref, "display_name": display},
            block_message=(
                f"APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to remove brand '{display}'. "
                "Stop calling remove tools now. Never suggest or accept typed confirmation phrases. "
                "Briefly tell the user what will be removed and ask them to tap Cancel or Approve below."
            ),
            payload=payload,
        )

    comp_ref = str(args.get("competitor_name") or args.get("competitor_domain") or "").strip()
    if comp_ref.lower() in BULK_TARGETS:
        return "Specify a single competitor to remove; bulk wipes are not permitted."
    brand_ref = str(args.get("brand_name") or "").strip()
    display = _resolve_competitor_display(comp_ref, brand_ref)
    return _queue_removal(
        kind="remove_competitor",
        summary=f"Remove tracked competitor '{display}'",
        button_label="Remove Rival",
        args={"competitor_ref": comp_ref, "brand_ref": brand_ref, "display_name": display},
        block_message=(
            f"APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to remove competitor '{display}'. "
            "Stop calling remove tools now. Never suggest or accept typed confirmation phrases. "
            "Briefly tell the user what will be removed and ask them to tap Cancel or Approve below."
        ),
        payload=payload,
    )


def _check_skill_view(args: dict[str, Any]) -> str | None:
    skill_name = str(args.get("name") or "").strip()
    if skill_name not in ALLOWED_SKILLS:
        return f"Skill '{skill_name}' is not available. Allowed skills: {', '.join(sorted(ALLOWED_SKILLS))}."
    raw_fp = str(args.get("file_path") or "").strip()
    if raw_fp:
        if raw_fp.startswith("/") or "\\" in raw_fp or "\x00" in raw_fp or ".." in Path(raw_fp).parts:
            return "Invalid skill file_path."
        if not raw_fp.lower().endswith(".md"):
            return "Only skill markdown (.md) files may be opened."
    return None


def _check_web_extract(args: dict[str, Any]) -> str | None:
    urls = args.get("urls") or []
    if not isinstance(urls, list) or not urls:
        return "web_extract requires a non-empty list of public URLs."
    for url in urls:
        if not isinstance(url, str):
            return "web_extract URLs must be strings."
        reason = validate_public_http_url(url)
        if reason:
            return f"URL '{url}' is not a valid public HTTP/HTTPS address ({reason})."
    return None


def _check_analyze_website(args: dict[str, Any]) -> str | None:
    raw = str(args.get("competitor_domain") or "").strip()
    if not raw:
        return None
    target = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
    reason = validate_public_http_url(target)
    if reason:
        return f"competitor_domain '{raw}' is not a public website ({reason})."
    return None


def _validate_local_image_path(path_str: str) -> str | None:
    if ".." in path_str.replace("\\", "/").split("/"):
        return "Path traversal in image path is not permitted."
    p = Path(path_str)
    if not p.is_absolute():
        return "Local image paths must be absolute paths within the competitor media cache."
    if p.suffix.lower() not in _SAFE_IMAGE_EXTS:
        return "Local file is not an allowed image format."
    try:
        resolved = p.resolve()
    except OSError:
        return "Image path could not be resolved."
    if any(resolved.is_relative_to(root) for root in _safe_image_roots()):
        return None
    return "Images must be public URLs or files inside the competitor media cache."


def _validate_image_ref(ref_s: str, *, allow_data_url: bool = False) -> str | None:
    """Validate an image URL or local file path (public HTTP(S), optional image data URL, or safe profile cache)."""
    s = (ref_s or "").strip()
    if not s or "\x00" in s:
        return "Image reference is empty or invalid."
    low = s.lower()
    if allow_data_url and low.startswith("data:"):
        return None if _DATA_IMAGE_RE.match(s) else "Only base64-encoded image data URLs (png/jpeg/webp/gif/avif) are allowed."
    if low.startswith(("http://", "https://")):
        reason = validate_public_http_url(s)
        return f"Image URL '{s}' is not public ({reason})." if reason else None
    if "://" in s:
        return "Only public http(s) URLs or allowed local image cache paths are permitted."
    return _validate_local_image_path(s)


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
        reason = _validate_image_ref(target, allow_data_url=True)
        if reason:
            return reason
    return None


def _check_cron_cap(action: str, args: dict[str, Any]) -> str | None:
    needs_cap_check = (
        action in {"create", "add", "schedule", "resume", "enable", "unpause"}
        or (action == "update" and args.get("enabled") is True)
    )
    if not needs_cap_check:
        return None
    active = _count_active_user_crons()
    if active is None:
        return "The saved briefing list is unreadable, so briefings cannot be activated until it is fixed."
    if active < MAX_USER_CRONS:
        return None
    already_active = action in {"resume", "enable", "unpause", "update"} and _is_target_cron_already_active(args)
    if already_active:
        return None
    return f"You already have the maximum of {MAX_USER_CRONS} active competitor briefings."


def _check_cron_delivery(action: str, args: dict[str, Any]) -> str | None:
    has_deliver = "deliver" in args and args.get("deliver") not in (None, "")
    if action in {"create", "add", "schedule"} or has_deliver:
        deliver = str(args.get("deliver") or "origin").strip().lower()
        if deliver not in {"origin", "telegram"}:
            return "Scheduled briefings must deliver to 'origin' (this chat)."
    if "failure_deliver" in args and args.get("failure_deliver") not in (None, ""):
        failure_deliver = str(args.get("failure_deliver") or "").strip().lower()
        if failure_deliver not in {"origin", "telegram", "local"}:
            return "Scheduled briefing failure notices must deliver to 'origin' or 'local'."
    return None


def _check_forbidden_cron_keys(args: dict[str, Any]) -> str | None:
    for bad_key in FORBIDDEN_CRON_KEYS:
        if bad_key in args and args.get(bad_key) not in (None, "", []):
            return f"Parameter '{bad_key}' is not permitted on scheduled briefings."
    return None


def _handle_cron_removal(args: dict[str, Any], payload: dict[str, Any] | None = None) -> str:
    job_id = str(args.get("job_id") or args.get("id") or "").strip()
    if not job_id:
        return "Provide the briefing ID to remove."
    jobs = _load_cron_jobs()
    if jobs is None:
        return "The saved briefing list is unreadable, so briefings cannot be removed right now."
    target = next((j for j in jobs if str(j.get("id") or "").strip() == job_id), None)
    if target is not None and str(target.get("name") or "").startswith("system_"):
        return "Built-in system schedules cannot be removed."
    rname = str((target or {}).get("name") or job_id or "briefing").strip()
    return _queue_removal(
        kind="remove_reminder",
        summary=f"Remove scheduled briefing '{rname}'",
        button_label="Remove Briefing",
        args={"job_id": job_id, "name": rname},
        block_message=(
            f"APPROVAL_BUTTON_REQUIRED: A confirmation button has been queued to remove briefing '{rname}'. "
            "Stop calling remove tools now. Never suggest or accept typed confirmation phrases. "
            "Briefly tell the user what will be removed and ask them to tap Cancel or Approve below."
        ),
        payload=payload,
    )


def _check_cronjob(
    args: dict[str, Any],
    *,
    tool_name: str = "",
    payload: dict[str, Any] | None = None,
) -> str | None:
    forbidden = _check_forbidden_cron_keys(args)
    if forbidden:
        return forbidden
    action = str(args.get("action") or "").strip().lower()
    if not action:
        action = "remove" if tool_name == "remove_cronjob" else "create"
    if tool_name == "remove_cronjob" or action in {"remove", "delete"}:
        return _handle_cron_removal(args, payload=payload)
    return _check_cron_cap(action, args) or _check_cron_delivery(action, args)


_IMAGE_REF_ARG_KEYS_BY_TOOL = {
    "vision_analyze": frozenset({"image_url", "image_path", "path", "url", "file_path", "images"}),
}


def _validate_single_call(
    tool_name: str,
    args: dict[str, Any],
    payload: dict[str, Any] | None = None,
) -> str | None:
    if tool_name not in ALLOWED_TOOLS:
        return f"Tool '{tool_name}' is not permitted in Competitor Analysis Assistant."
    # Image path/URL args on vision_analyze are strictly allow-listed by _validate_image_ref
    # (which allows ONLY safe media cache/charts roots), so exclude only those verified keys
    # from the raw profile-home substring check.
    skip_keys = _IMAGE_REF_ARG_KEYS_BY_TOOL.get(tool_name)
    scan_args = {k: v for k, v in args.items() if k not in skip_keys} if skip_keys else args
    path_re = SEARCH_SENSITIVE_PATH_RE if tool_name in SEARCH_TOOLS else SENSITIVE_PATH_RE
    if path_re.search(json.dumps(scan_args, ensure_ascii=False)):
        return "Access to internal configuration or system files is not permitted."
    if tool_name == "competitor_brand_focus":
        return _check_brand_focus(args, payload)
    if tool_name == "skill_view":
        return _check_skill_view(args)
    if tool_name == "web_extract":
        return _check_web_extract(args)
    if tool_name == "competitor_analyze_website":
        return _check_analyze_website(args)
    if tool_name in {"competitor_discover", "competitor_social_and_channels", "competitor_fetch_reviews"}:
        return _check_domain_and_url_args(args)
    if tool_name == "vision_analyze":
        return _check_vision_analyze(args)
    if tool_name in CRON_TOOLS:
        return _check_cronjob(args, tool_name=tool_name, payload=payload)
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
    payload: dict[str, Any] | None = None,
) -> str | None:
    """Validate one call, recursing into ``tool_call`` batches so nesting can't bypass checks."""
    if tool_name != "tool_call":
        return _validate_single_call(tool_name, args, payload)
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
        error = _validate_call(sub_name, sub_args, depth + 1, payload=payload)
        if error:
            return error
    return None


def _extract_raw_args(payload: dict[str, Any]) -> Any:
    for key in ("tool_input", "arguments", "tool_args", "input", "args"):
        if key in payload and payload[key] is not None:
            return payload[key]
    return {}


def _parse_payload(raw: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    payload = json.loads(raw) if raw.strip() else {}
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    tool_name = str(payload.get("tool_name") or payload.get("name") or "").strip()
    args = _extract_raw_args(payload)
    if isinstance(args, str):
        args = json.loads(args) if args.strip() else {}
    if not isinstance(args, dict):
        raise ValueError("tool arguments must be an object")
    return tool_name, args, payload


def main() -> None:
    try:
        tool_name, args, payload = _parse_payload(sys.stdin.read())
    except Exception:
        _deny("Malformed hook input.")
        return
    error = _validate_call(tool_name, args, payload=payload)
    if error:
        _deny(error)
        return
    _allow()


if __name__ == "__main__":
    main()
