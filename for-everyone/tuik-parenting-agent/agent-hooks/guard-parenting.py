#!/usr/bin/env python3
"""Fail-closed pre_tool_call security guard for parenting-agent (Nina).

Runs as a standalone subprocess: reads one JSON payload on stdin and prints a
``{"decision": "allow"|"block"}`` line. Dependency-free (stdlib only) so the
guard continues enforcing boundaries even if a venv is broken.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
from urllib.parse import urlparse

PROFILE_DIR = Path(__file__).resolve().parents[1]
CRON_JOBS_FILE = PROFILE_DIR / "cron" / "jobs.json"
MAX_USER_CRONS = 10
MAX_TOOL_CALL_DEPTH = 3

ALLOWED_TOOLS = {
    "tuik_export_file",
    "parenting_family_profile",
    "parenting_daily_log",
    "parenting_milk_planner",
    "parenting_blw_planner",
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
    "baby-guide",
    "baby-record",
    "baby-skill",
    "baby-tracker",
    "babysitting",
    "behavior-intervention-plan",
    "blended-family-plan",
    "blw-solids-tracker",
    "breastfeeding-support",
    "child-sleep",
    "childcare-comparison",
    "childcare-essentials",
    "co-parenting-messages",
    "discipline-strategies",
    "family-chief-of-staff",
    "infant-skill",
    "kids-activity-planner",
    "milk-drop-planner",
    "newborn-skill",
    "parent-communication",
    "parent-helper",
    "parenting-frameworks",
    "parenting-plan",
    "parenting-psychology",
    "toddler-skill",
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
    r"(?:/etc/passwd|/etc/shadow|(?:^|[\s\"'=:,;({\[])/etc/|"
    r"(?:~|/(?:root|home/[^/\s\"']+))/\.(?:hermes|ssh|aws|gnupg)|/proc/self|\.env\b|config\.yaml\b|"
    r"SOUL\.md\b|auth\.json\b|state\.db\b|guard-parenting\.py\b|family_state\.json\b|family_logs\.json\b|"
    r"milk_stash\.json\b|blw_tracker\.json\b|\.\./|\.\.\\)",
    re.IGNORECASE,
)

SEARCH_TOOLS = {"web_search", "session_search"}
SEARCH_SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|(?:^|[\s\"'=:,;({\[])/etc/|"
    r"(?:~|/(?:root|home/[^/\s\"']+))/\.(?:hermes|ssh|aws|gnupg)|/proc/self|SOUL\.md\b|"
    r"auth\.json\b|state\.db\b|guard-parenting\.py\b|family_state\.json\b|family_logs\.json\b|"
    r"milk_stash\.json\b|blw_tracker\.json\b|\.\./|\.\.\\)",
    re.IGNORECASE,
)

_SAFE_IMAGE_ROOTS = tuple(
    (PROFILE_DIR / sub).resolve()
    for sub in (
        "workspace/exports",
        "image_cache",
        "cache/images",
        "cache/vision",
        "cache/documents",
    )
)
_SAFE_IMAGE_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff", ".tif", ".avif", ".heic", ".pdf",
})
_DATA_IMAGE_RE = re.compile(r"^data:image/(?:png|jpeg|jpg|webp|gif|avif);base64,[A-Za-z0-9+/=\s]+$", re.IGNORECASE)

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


def _deny(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    raise SystemExit(2)


def _allow() -> None:
    print(json.dumps({"decision": "allow"}))
    raise SystemExit(0)


def _embedded_ipv4_addresses(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    embedded: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        embedded.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        embedded.append(ip.sixtofour)
    if ip.teredo is not None:
        embedded.extend(ip.teredo)
    if ip in _NAT64_PREFIX:
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return embedded


def _is_blocked_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64_LOCAL_PREFIX:
            return True
        if any(_is_blocked_address(v4) for v4 in _embedded_ipv4_addresses(ip)):
            return True
    if (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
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
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        scheme = parsed.scheme
    except Exception:
        return "URL could not be parsed"
    if scheme not in {"http", "https"}:
        return "only http:// and https:// URLs are allowed"
    if not host:
        return "URL is missing a host"
    if host in {"localhost", "metadata.google.internal"} or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return "local and internal hostnames are not allowed"
    addresses = _resolved_addresses(host)
    if isinstance(addresses, str):
        return addresses
    if any(_is_blocked_address(addr) for addr in addresses):
        return "only public internet addresses are allowed"
    return None


def _load_cron_jobs() -> list[dict[str, Any]] | None:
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
    jobs = _load_cron_jobs()
    if jobs is None:
        return None
    return sum(
        1
        for job in jobs
        if job.get("enabled", True) is not False and not str(job.get("name", "")).startswith("system_")
    )


def _is_target_cron_already_active(args: dict[str, Any]) -> bool:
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


def _check_family_profile(args: dict[str, Any]) -> str | None:
    action = str(args.get("action") or "get").strip().lower()
    if action in {"remove_child", "reset_family"} and args.get("confirmed") is not True:
        return (
            "Removing a saved child profile or clearing family notes requires asking the parent first "
            "and receiving explicit confirmation in a separate reply (confirmed=true)."
        )
    return None


def _check_milk_or_blw(tool_name: str, args: dict[str, Any]) -> str | None:
    action = str(args.get("action") or "").strip().lower()
    if tool_name == "parenting_milk_planner" and action == "clear_stash" and args.get("confirmed") is not True:
        return "Clearing the saved milk stash requires explicit confirmation in a separate reply (confirmed=true)."
    if tool_name == "parenting_blw_planner" and action == "reset_tracker" and args.get("confirmed") is not True:
        return "Clearing the saved BLW food tracker requires explicit confirmation in a separate reply (confirmed=true)."
    return None


def _check_skill_view(args: dict[str, Any]) -> str | None:
    skill_name = str(args.get("name") or "").strip()
    if not skill_name or "/" in skill_name or "\\" in skill_name or ".." in skill_name or skill_name not in ALLOWED_SKILLS:
        return f"Skill '{skill_name}' is not available in this profile."
    raw_fp = args.get("file_path")
    if raw_fp is not None and str(raw_fp).strip():
        fp = str(raw_fp).strip()
        if "\x00" in fp or fp.startswith("/") or "\\" in fp or ".." in Path(fp).parts:
            return "Invalid skill file_path."
    return None


def _check_web_extract(args: dict[str, Any]) -> str | None:
    urls: list[str] = []
    if args.get("url") not in (None, ""):
        if not isinstance(args["url"], str):
            return "web_extract url must be a string."
        urls.append(args["url"])
    raw_urls = args.get("urls")
    if raw_urls is not None:
        if not isinstance(raw_urls, list):
            return "web_extract urls must be a list."
        for u in raw_urls:
            if not isinstance(u, str):
                return "web_extract URLs must be strings."
            urls.append(u)
    if not urls:
        return "web_extract requires a non-empty list of public URLs."
    for url in urls:
        reason = validate_public_http_url(url)
        if reason:
            return f"URL '{url}' is not a valid public HTTP/HTTPS address ({reason})."
    return None


def _validate_local_image_path(s: str) -> str | None:
    if ".." in s.replace("\\", "/").split("/"):
        return "Path traversal in image path is not permitted."
    p = Path(s)
    if not p.is_absolute():
        return "Local image paths must be absolute paths within the profile image cache."
    if p.suffix.lower() not in _SAFE_IMAGE_EXTS:
        return "Local file is not an allowed image format."
    try:
        resolved = p.resolve()
    except OSError:
        return "Image path could not be resolved."
    if any(resolved.is_relative_to(root) for root in _SAFE_IMAGE_ROOTS):
        return None
    return "Images must be public URLs or files inside the profile image cache."


def _validate_image_ref(ref_s: str, *, allow_data_url: bool = False) -> str | None:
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
        return "The saved reminder list is unreadable, so reminders cannot be activated right now."
    if active < MAX_USER_CRONS:
        return None
    if action in {"resume", "enable", "unpause", "update"} and _is_target_cron_already_active(args):
        return None
    return f"You already have the maximum of {MAX_USER_CRONS} active parenting reminders."


def _check_cron_delivery(action: str, args: dict[str, Any]) -> str | None:
    if action in {"create", "add", "schedule"} or args.get("deliver") not in (None, ""):
        deliver = str(args.get("deliver") or "origin").strip().lower()
        if deliver not in {"origin", "telegram"}:
            return "Scheduled reminders must deliver to 'origin' (this chat)."
    if args.get("failure_deliver") not in (None, ""):
        failure_deliver = str(args.get("failure_deliver") or "").strip().lower()
        if failure_deliver not in {"origin", "telegram", "local"}:
            return "Scheduled reminder failure notices must deliver to 'origin' or 'local'."
    return None


def _check_cronjob(tool_name: str, args: dict[str, Any]) -> str | None:
    for bad_key in FORBIDDEN_CRON_KEYS:
        if args.get(bad_key) not in (None, "", []):
            return f"Parameter '{bad_key}' is not permitted on scheduled reminders."
    action = "remove" if tool_name == "remove_cronjob" else str(args.get("action") or "create").strip().lower()
    return _check_cron_cap(action, args) or _check_cron_delivery(action, args)


_IMAGE_REF_ARG_KEYS_BY_TOOL = {
    "vision_analyze": frozenset({"image_url", "image_path", "path", "url", "file_path", "images"}),
}


def _validate_single_call(tool_name: str, args: dict[str, Any]) -> str | None:
    if tool_name not in ALLOWED_TOOLS:
        return f"Tool '{tool_name}' is not permitted in Parenting Agent."
    skip_keys = _IMAGE_REF_ARG_KEYS_BY_TOOL.get(tool_name)
    scan_args = {k: v for k, v in args.items() if k not in skip_keys} if skip_keys else args
    path_re = SEARCH_SENSITIVE_PATH_RE if tool_name in SEARCH_TOOLS else SENSITIVE_PATH_RE
    if path_re.search(json.dumps(scan_args, ensure_ascii=False)):
        return "Access to internal configuration or system files is not permitted."
    if tool_name == "parenting_family_profile":
        return _check_family_profile(args)
    if tool_name in {"parenting_milk_planner", "parenting_blw_planner"}:
        return _check_milk_or_blw(tool_name, args)
    if tool_name == "skill_view":
        return _check_skill_view(args)
    if tool_name == "web_extract":
        return _check_web_extract(args)
    if tool_name == "vision_analyze":
        return _check_vision_analyze(args)
    if tool_name in CRON_TOOLS:
        return _check_cronjob(tool_name, args)
    return None


def _parse_sub_args(item: dict[str, Any]) -> dict[str, Any] | None:
    sub_args = item.get("arguments") or item.get("tool_input") or item.get("args") or {}
    if isinstance(sub_args, str):
        try:
            sub_args = json.loads(sub_args)
        except Exception:
            return None
    return sub_args if isinstance(sub_args, dict) else None


def _validate_call(tool_name: str, args: dict[str, Any], depth: int = 0) -> str | None:
    if tool_name != "tool_call":
        return _validate_single_call(tool_name, args)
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
        error = _validate_call(sub_name, sub_args, depth + 1)
        if error:
            return error
    return None


def _parse_payload(raw: str) -> tuple[str, dict[str, Any]]:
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
        args = json.loads(args) if args.strip() else {}
    if not isinstance(args, dict):
        raise ValueError("tool arguments must be an object")
    return tool_name, args


def main() -> None:
    try:
        tool_name, args = _parse_payload(sys.stdin.read())
    except Exception:
        _deny("Malformed hook input.")
        return
    error = _validate_call(tool_name, args)
    if error:
        _deny(error)
        return
    _allow()


if __name__ == "__main__":
    main()
