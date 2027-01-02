#!/usr/bin/env python3
"""Fail-closed pre_tool_call security guard for tuik-seo-agent.

Runs as a standalone subprocess: reads one JSON payload on stdin and prints a
``{"decision": "allow"|"block"}`` line. Strictly stdlib-only so it never breaks
even if third-party packages are unavailable.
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
from typing import Any
from urllib.parse import urlparse

PROFILE_DIR = Path(__file__).resolve().parents[1]
CRON_JOBS_FILE = PROFILE_DIR / "cron" / "jobs.json"
MAX_USER_CRONS = 10
MAX_TOOL_CALL_DEPTH = 3

SEO_TOOLS = frozenset({
    "seo_manage_project",
    "seo_get_project_state",
    "seo_checkup_url",
    "seo_site_crawl_and_links",
    "seo_check_serp_and_keywords",
    "seo_check_ai_visibility",
    "seo_scan_buyer_threads",
    "seo_analyze_competitor",
    "seo_check_backlinks_and_mentions",
    "seo_manage_missions",
    "seo_verify_shipped_live",
    "seo_compute_growth_score",
    "seo_connect_google_oauth",
    "seo_pull_google_telemetry",
    "seo_lint_draft",
    "seo_render_card",
})

CRON_TOOLS = frozenset({
    "cronjob",
    "schedule_cronjob",
    "remove_cronjob",
    "cronjob_manage",
})

ALLOWED_TOOLS = SEO_TOOLS | CRON_TOOLS | frozenset({
    "tuik_export_file",
    "memory",
    "skill_view",
    "web_search",
    "web_extract",
    "skills_list",
    "vision_analyze",
    "tool_call",
})

ALLOWED_SKILLS = frozenset({
    "seo-onboarding-and-checkup",
    "on-page-and-tech-health",
    "title-and-ctr-rewrites",
    "unslop-and-answer-ready",
    "ai-search-visibility",
    "buyer-thread-radar",
    "internal-linking-and-money-pages",
    "competitor-and-vs-pages",
    "content-decay-and-cannibalization",
    "weekly-momentum-and-directories",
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

# Tools that actively fetch or crawl a target URL/domain: enforce full DNS-resolved SSRF checks.
ACTIVE_FETCH_TOOLS = frozenset({
    "seo_checkup_url",
    "seo_site_crawl_and_links",
    "seo_verify_shipped_live",
    "seo_analyze_competitor",
    "seo_check_backlinks_and_mentions",
})

# Parameter names that hold URLs or website domains.
URL_OR_DOMAIN_KEYS = frozenset({
    "url",
    "urls",
    "target_url",
    "page_url",
    "source_url",
    "base_url",
    "homepage_url",
    "sitemap_url",
    "canonical_url",
    "listing_url",
    "submit_url",
    "seed_urls",
    "domain",
    "domains",
    "site_domain",
    "competitor_domain",
    "competitor_domains",
    "competitor_url",
    "competitor_urls",
    "website",
})

SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|(?:^|[\s\"'=:,;({\[])/(?:etc|proc|sys|var/run|root)/|"
    r"/(?:root|home/[^/\s]+)/\.(?:hermes|ssh|aws|gnupg|tuikbrain-relay)|"
    r"/home/[^/\s\"']+/\.hermes|/proc/self|(?<![A-Za-z0-9_])\.env\b|"
    r"\bconfig\.yaml\b|\bSOUL\.md\b|\bauth\.json\b|\bstate\.db\b|\bseo\.db\b|"
    r"\bjobs\.json\b|\bguard-seo\.py\b|\bshell-hooks-allowlist\.json\b|"
    r"\.\./|\.\.\\)",
    re.IGNORECASE,
)

# Draft-linting or search inputs can legitimately mention web config topics (like "config.yaml")
# in prose, while host paths, .env, /etc/, /proc/, profile files, and traversal stay blocked.
PROSE_TOOLS = frozenset({
    "seo_lint_draft",
    "seo_scan_buyer_threads",
    "seo_check_serp_and_keywords",
    "seo_check_ai_visibility",
    "memory",
})
PROSE_SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|(?:^|[\s\"'=:,;({\[])/(?:etc|proc|sys|root)/|"
    r"/(?:root|home/[^/\s]+)/\.(?:hermes|ssh|aws|gnupg|tuikbrain-relay)|"
    r"/proc/self|(?<![A-Za-z0-9_])\.env\b|\bSOUL\.md\b|\bauth\.json\b|"
    r"\bguard-seo\.py\b|\bshell-hooks-allowlist\.json\b|\.\./|\.\.\\)",
    re.IGNORECASE,
)

_EMBEDDED_URL_RE = re.compile(r"(?:https?|file|ftp|gopher|dict|ldap|sftp)://[^\s\"'<>)\]]+", re.IGNORECASE)

_IMAGE_CACHE_SUBDIRS = (
    "cache",
    "cache/images",
    "cache/generated",
    "cache/generated/images",
    "cache/vision",
    "image_cache",
)
_RASTER_IMAGE_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff", ".avif", ".heic",
})
_DATA_IMAGE_RE = re.compile(
    r"^data:image/(?:png|jpeg|jpg|webp|gif|avif|bmp);base64,[A-Za-z0-9+/=\s]+$",
    re.IGNORECASE,
)

_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.ip_network("64:ff9b:1::/48")

_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",  # Tailscale / CGNAT
        "127.0.0.0/8",
        "169.254.0.0/16",  # AWS / GCP / cloud metadata + link-local
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "fd7a:115c:a1e0::/48",  # Tailscale IPv6 ULA range
    )
)
_BLOCKED_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".home.arpa",
    ".svc",
    ".cluster.local",
    ".ts.net",
    ".tailscale.net",
    ".localdomain",
)
_BLOCKED_EXACT_HOSTS = frozenset({
    "localhost",
    "metadata.google.internal",
    "metadata",
    "instance-data",
})

_VISION_PATH_KEYS = frozenset({"image_url", "image_path", "path", "url", "file_path", "images"})


def _deny(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    raise SystemExit(2)


def _allow() -> None:
    print(json.dumps({"decision": "allow"}))
    raise SystemExit(0)


def _safe_cache_roots() -> tuple[Path, ...]:
    candidates: list[Path] = [*(PROFILE_DIR / sub for sub in _IMAGE_CACHE_SUBDIRS)]
    hermes_home = os.environ.get("HERMES_HOME", "").strip()
    if hermes_home:
        hh = Path(hermes_home)
        candidates.extend(hh / sub for sub in _IMAGE_CACHE_SUBDIRS)
    roots: list[Path] = []
    for root in candidates:
        with contextlib.suppress(OSError):
            resolved = root.resolve()
            if resolved not in roots:
                roots.append(resolved)
    return tuple(roots)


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


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    bare = host.split("%", 1)[0].strip("[]")
    with contextlib.suppress(ValueError):
        return ipaddress.ip_address(bare)
    # Catch integer / octal / hex IPv4 literals (e.g., 2130706433 or 0x7f000001).
    if bare.isdigit():
        with contextlib.suppress(ValueError):
            return ipaddress.IPv4Address(int(bare))
    if bare.lower().startswith("0x"):
        with contextlib.suppress(ValueError):
            return ipaddress.IPv4Address(int(bare, 16))
    return None


def _resolved_addresses(host: str) -> set[Any] | str:
    literal = _parse_ip_literal(host)
    if literal is not None:
        return {literal}
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return "host could not be resolved"
    addresses: set[Any] = set()
    for info in infos:
        raw = str(info[4][0]).split("%", 1)[0]
        try:
            addresses.add(ipaddress.ip_address(raw))
        except ValueError:
            return "host resolved to an invalid address"
    return addresses or "host could not be resolved"


def _check_static_host_safety(raw_value: str, *, require_http_scheme: bool = False) -> str | None:
    s = (raw_value or "").strip()
    if not s:
        return None
    if "\x00" in s or any(ch.isspace() for ch in s):
        return "URL or domain contains invalid whitespace or control characters"
    has_scheme = "://" in s
    if require_http_scheme and not has_scheme:
        return "URL must start with http:// or https://"
    target = s if has_scheme else f"https://{s}"
    try:
        parsed = urlparse(target)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    except Exception:
        return "URL could not be parsed"
    if scheme not in {"http", "https"}:
        return "only http:// and https:// URLs are allowed"
    if not host:
        return "URL is missing a host"
    if host in _BLOCKED_EXACT_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return "local, internal, and Tailscale hostnames are not allowed"
    literal = _parse_ip_literal(host)
    if literal is not None and _is_blocked_address(literal):
        return "only public internet addresses are allowed"
    return None


def validate_public_http_url(raw_value: str, *, require_http_scheme: bool = False) -> str | None:
    static_err = _check_static_host_safety(raw_value, require_http_scheme=require_http_scheme)
    if static_err:
        return static_err
    s = (raw_value or "").strip()
    if not s:
        return None
    target = s if "://" in s else f"https://{s}"
    parsed = urlparse(target)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    addresses = _resolved_addresses(host)
    if isinstance(addresses, str):
        return addresses
    if any(_is_blocked_address(addr) for addr in addresses):
        return "only public internet addresses are allowed"
    return None


def _iter_strings(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_iter_strings(item))
    elif isinstance(obj, dict):
        for val in obj.values():
            found.extend(_iter_strings(val))
    return found


def _check_url_and_domain_args(tool_name: str, args: dict[str, Any]) -> str | None:
    resolve_dns = tool_name in ACTIVE_FETCH_TOOLS
    for key, val in args.items():
        if key not in URL_OR_DOMAIN_KEYS:
            continue
        items = val if isinstance(val, list) else [val]
        for item in items:
            if not isinstance(item, str) or not item.strip():
                continue
            raw = item.strip()
            err = (
                validate_public_http_url(raw)
                if resolve_dns
                else _check_static_host_safety(raw)
            )
            if err:
                return f"Parameter '{key}' is not a safe public website ({err})."

    # Catch embedded SSRF URLs anywhere else in tool arguments.
    for text in _iter_strings(args):
        for match in _EMBEDDED_URL_RE.findall(text):
            err = _check_static_host_safety(match, require_http_scheme=True)
            if err:
                return f"Blocked unsafe URL in tool input ({err})."
    return None


def _check_skill_view(args: dict[str, Any]) -> str | None:
    skill_name = str(args.get("name") or args.get("skill") or "").strip()
    if skill_name not in ALLOWED_SKILLS:
        return f"Skill '{skill_name}' is not permitted in Tuik SEO."
    raw_fp = str(args.get("file_path") or "").strip()
    if raw_fp:
        if raw_fp.startswith("/") or "\\" in raw_fp or "\x00" in raw_fp or ".." in Path(raw_fp).parts:
            return "Invalid skill file_path."
        if not raw_fp.lower().endswith(".md"):
            return "Only skill markdown (.md) files may be opened."
    return None


def _validate_cache_raster_image(ref: str) -> str | None:
    s = (ref or "").strip()
    if not s or "\x00" in s:
        return "Image reference is empty or invalid."
    if s.lower().startswith("data:"):
        return None if _DATA_IMAGE_RE.match(s) else "Only base64 raster image data URLs are allowed."
    if "://" in s:
        return "vision_analyze only permits local raster images inside the profile cache directory."
    if ".." in s.replace("\\", "/").split("/"):
        return "Path traversal in image path is not permitted."
    p = Path(s)
    if not p.is_absolute():
        return "Local image paths must be absolute paths under the profile cache directory."
    if p.suffix.lower() not in _RASTER_IMAGE_EXTS:
        return "Only raster images (.png, .jpg, .jpeg, .webp, .gif, .bmp, .tif, .tiff, .avif, .heic) are allowed."
    try:
        resolved = p.resolve()
    except OSError:
        return "Image path could not be resolved."
    if any(resolved.is_relative_to(root) for root in _safe_cache_roots()):
        return None
    return "vision_analyze only permits raster images inside the profile cache/ directory."


def _check_vision_analyze(args: dict[str, Any]) -> str | None:
    targets: list[str] = []
    for key in ("image_url", "image_path", "path", "url", "file_path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            targets.append(val.strip())
    images = args.get("images")
    if isinstance(images, list):
        for item in images:
            if isinstance(item, str) and item.strip():
                targets.append(item.strip())
            else:
                return "vision_analyze image entries must be non-empty strings."
    if not targets:
        return "vision_analyze requires a cached raster image path."
    for target in targets:
        err = _validate_cache_raster_image(target)
        if err:
            return err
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


def _count_active_user_crons(jobs: list[dict[str, Any]]) -> int:
    return sum(
        1
        for job in jobs
        if job.get("enabled", True) is not False and not str(job.get("name", "")).startswith("system_")
    )


def _check_cronjob(args: dict[str, Any], *, tool_name: str = "") -> str | None:
    for bad_key in FORBIDDEN_CRON_KEYS:
        if bad_key in args and args.get(bad_key) not in (None, "", [], False):
            return f"Parameter '{bad_key}' is not permitted on scheduled check-ins."
        if bad_key == "no_agent" and bad_key in args and args.get(bad_key) is True:
            return "Parameter 'no_agent' is not permitted on user schedules."

    name_arg = str(args.get("name") or "").strip().lower()
    if name_arg.startswith("system_"):
        return "Built-in system schedules cannot be created or modified."

    action = str(args.get("action") or "").strip().lower()
    if not action:
        action = "remove" if tool_name == "remove_cronjob" else "create"

    target_id = str(args.get("job_id") or args.get("id") or "").strip()
    if target_id:
        jobs = _load_cron_jobs()
        if jobs is None:
            return "Saved schedule file is unreadable; refusing schedule change."
        target = next((j for j in jobs if str(j.get("id") or "").strip() == target_id), None)
        if target is not None and str(target.get("name") or "").startswith("system_"):
            return "Built-in system schedules cannot be modified or removed."

    needs_cap = (
        action in {"create", "add", "schedule", "resume", "enable", "unpause"}
        or (action == "update" and args.get("enabled") is True)
    )
    if needs_cap:
        jobs = _load_cron_jobs()
        if jobs is None:
            return "Saved schedule file is unreadable; refusing schedule creation."
        if _count_active_user_crons(jobs) >= MAX_USER_CRONS:
            already_active = False
            if target_id:
                already_active = any(
                    str(j.get("id") or "").strip() == target_id and j.get("enabled", True) is not False
                    for j in jobs
                )
            if not already_active:
                return f"You already have the maximum of {MAX_USER_CRONS} active scheduled check-ins."

    if "deliver" in args and args.get("deliver") not in (None, ""):
        deliver = str(args.get("deliver") or "").strip().lower()
        if deliver not in {"origin", "telegram", "slack"}:
            return "Scheduled check-ins must deliver to 'origin' (this chat)."
    if "failure_deliver" in args and args.get("failure_deliver") not in (None, ""):
        fdel = str(args.get("failure_deliver") or "").strip().lower()
        if fdel not in {"origin", "telegram", "slack", "local"}:
            return "Failure notices must deliver to 'origin' or 'local'."
    return None


def _validate_single_call(tool_name: str, args: dict[str, Any]) -> str | None:
    if tool_name not in ALLOWED_TOOLS:
        return f"Tool '{tool_name}' is not permitted in Tuik SEO."

    if tool_name == "vision_analyze":
        err = _check_vision_analyze(args)
        if err:
            return err
        scan_args = {k: v for k, v in args.items() if k not in _VISION_PATH_KEYS}
    else:
        scan_args = args

    path_re = PROSE_SENSITIVE_PATH_RE if tool_name in PROSE_TOOLS else SENSITIVE_PATH_RE
    if path_re.search(json.dumps(scan_args, ensure_ascii=False)):
        return "Access to internal configuration or system files is not permitted."

    if tool_name == "skill_view":
        return _check_skill_view(args)
    if tool_name in CRON_TOOLS:
        return _check_cronjob(args, tool_name=tool_name)
    if tool_name in SEO_TOOLS:
        return _check_url_and_domain_args(tool_name, args)
    return None


def _parse_sub_args(item: dict[str, Any]) -> dict[str, Any] | None:
    sub_args: Any = None
    for key in ("tool_input", "arguments", "tool_args", "input", "args"):
        if key in item and item[key] is not None:
            sub_args = item[key]
            break
    if sub_args is None:
        return {}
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
        return "Nested tool_call batches exceed maximum allowed depth."
    calls = args.get("calls")
    if not isinstance(calls, list) or not calls:
        return "tool_call requires a non-empty calls list."
    for item in calls:
        if not isinstance(item, dict):
            return "Invalid entry in tool_call.calls."
        sub_name = str(item.get("name") or item.get("tool_name") or "").strip()
        if not sub_name:
            return "Every tool_call entry must specify a tool name."
        sub_args = _parse_sub_args(item)
        if sub_args is None:
            return f"Malformed arguments for nested tool '{sub_name}'."
        err = _validate_call(sub_name, sub_args, depth + 1)
        if err:
            return err
    return None


def _extract_raw_args(payload: dict[str, Any]) -> Any:
    for key in ("tool_input", "arguments", "tool_args", "input", "args"):
        if key in payload and payload[key] is not None:
            return payload[key]
    return {}


def _parse_payload(raw: str) -> tuple[str, dict[str, Any]]:
    payload = json.loads(raw) if raw.strip() else {}
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    tool_name = str(payload.get("tool_name") or payload.get("name") or "").strip()
    args = _extract_raw_args(payload)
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
