"""Telegram inline button selector, URL button extractor, and cards for Upwork Agent.

Strictly enforces <= 4 inline buttons per message and defaults to `none` whenever buttons
do not add clear value. Recognizes HITL approval previews, live DMC report links
(`https://*.(serveousercontent.com|serveo.net|lhr.life|trycloudflare.com)/r/...`), Composio 1-click connect links, credit top-up links,
and `/start` starter buttons.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any
from urllib.parse import urlparse

PROFILE_DIR = Path(__file__).resolve().parents[2]
CRON_JOBS_FILE = PROFILE_DIR / "cron" / "jobs.json"
MAX_INLINE_BUTTONS = 4
MAX_USER_CRONS = 10


def _load_sibling(name: str) -> Any:
    if __package__ and __package__ in sys.modules:
        with contextlib.suppress(Exception):
            return importlib.import_module(f".{name}", package=__package__)
    parent = Path(__file__).resolve().parent
    tag = hashlib.sha256(str(parent).encode("utf-8")).hexdigest()[:12]
    mod_name = f"upwork_guard_{tag}_{name}"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, parent / f"{name}.py")
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_i18n = _load_sibling("_i18n")
_decision = _load_sibling("decision_api")

_MD_LINK_RE = re.compile(r"\[([^\]\n]{1,120})\]\((https?://[^)\s]+)\)")
_BARE_URL_RE = re.compile(r"(?<![(\w])(https?://[^\s<>)\]]+)")
_STANDALONE_PREFIX_RE = re.compile(
    r"^(?:[\s>*_•\-→👉🔗💳🔑📊]+|(?:->)\s*|"
    r"(?:link|url|report|live\s+report|open|connect|sign\s+in|top\s*up|billing)\s*:\s*)*$",
    re.IGNORECASE,
)

_REPORT_URL_RE = re.compile(
    r"^https://[a-z0-9.-]+\.(?:serveousercontent\.com|serveo\.net|lhr\.life|trycloudflare\.com)/r/[A-Za-z0-9_-]+",
    re.IGNORECASE,
)
_COMPOSIO_CONNECT_RE = re.compile(r"^https://connect\.composio\.dev/", re.IGNORECASE)
_UPWORK_OAUTH_RE = re.compile(
    r"^https://www\.upwork\.com/ab/account-security/oauth2/authorize(?:\?|$)",
    re.IGNORECASE,
)

_KNOWN_APP_NAMES: tuple[tuple[str, str], ...] = (
    ("googlecalendar", "Google Calendar"),
    ("google calendar", "Google Calendar"),
    ("googlesheets", "Google Sheets"),
    ("google sheets", "Google Sheets"),
    ("googledocs", "Google Docs"),
    ("google docs", "Google Docs"),
    ("hubspot", "HubSpot"),
    ("pipedrive", "Pipedrive"),
    ("salesforce", "Salesforce"),
    ("airtable", "Airtable"),
    ("fireflies", "Fireflies"),
    ("calendly", "Calendly"),
    ("outlook", "Outlook"),
    ("granola", "Granola"),
    ("fathom", "Fathom"),
    ("notion", "Notion"),
    ("attio", "Attio"),
    ("gmail", "Gmail"),
    ("otter", "Otter"),
    ("zoho", "Zoho"),
    ("gong", "Gong"),
    ("zoom", "Zoom"),
    ("cal.com", "Cal.com"),
)


def _t(key: str, lang: str = "", **kwargs: Any) -> str:
    if _i18n is not None:
        return str(_i18n.t(key, lang=lang, **kwargs))
    return key


def cap_rows(
    rows: list[list[dict[str, str]]] | None,
    limit: int = MAX_INLINE_BUTTONS,
) -> list[list[dict[str, str]]]:
    """Deduplicate and strictly cap inline keyboard rows at <= 4 total buttons."""
    cap = max(0, min(int(limit), MAX_INLINE_BUTTONS))
    if not rows or cap == 0:
        return []
    out: list[list[dict[str, str]]] = []
    seen: set[tuple[str, str]] = set()
    total = 0
    for row in rows:
        if not isinstance(row, list) or total >= cap:
            break
        kept: list[dict[str, str]] = []
        for btn in row:
            if not isinstance(btn, dict) or total >= cap:
                break
            label = str(btn.get("text") or "").strip()
            if not label:
                continue
            if btn.get("url"):
                target = str(btn["url"]).strip()
                key = ("url", target)
                spec = {"text": label, "url": target}
            elif btn.get("callback_data"):
                target = str(btn["callback_data"]).strip()
                key = ("cb", target)
                spec = {"text": label, "callback_data": target}
            else:
                continue
            if not target or key in seen:
                continue
            seen.add(key)
            kept.append(spec)
            total += 1
        if kept:
            out.append(kept)
    return out


def _clean_url(raw_url: str) -> str:
    url = raw_url.strip()
    while url and url[-1] in ".,;:!?*_`>\"'":
        url = url[:-1]
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1]
    while url.endswith("]") and url.count("]") > url.count("["):
        url = url[:-1]
    return url


def _is_valid_telegram_url(url: str) -> bool:
    if not url or any(ch.isspace() for ch in url):
        return False
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    if not host or "." not in host or host in {"localhost", "127.0.0.1"}:
        return False
    with contextlib.suppress(ValueError):
        ip = ipaddress.ip_address(host.strip("[]"))
        if ip.is_unspecified or ip.is_loopback or ip.is_private:
            return False
    return True


def _detect_app_name(raw_label: str, line_ctx: str) -> str:
    hay = f"{raw_label} {line_ctx}".lower()
    for token, display in _KNOWN_APP_NAMES:
        if token in hay:
            return display
    return ""


def _button_label_for_url(url: str, raw_label: str = "", line_ctx: str = "", lang: str = "") -> str | None:
    """Return a clean Telegram URL button label if this URL should become a button, else None."""
    low = url.lower()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().removeprefix("www.")
    path = (parsed.path or "").lower()

    if _REPORT_URL_RE.match(url):
        return _t("btn_open_report", lang)

    if _UPWORK_OAUTH_RE.match(url):
        return _t("btn_signin_upwork", lang)

    if _COMPOSIO_CONNECT_RE.match(url):
        app = _detect_app_name(raw_label, line_ctx)
        if app:
            return _t("btn_connect_named_app", lang, app=app)
        return _t("btn_connect_app", lang)

    if "openrouter.ai" in host and "credits" in path:
        return _t("btn_topup_openrouter", lang)
    if "go.treg.to" in host:
        return _t("btn_setup_treg", lang)
    if host == "treg.to" and ("billing" in path or "dashboard" in path):
        return _t("btn_topup_treg", lang)
    if "composio.dev" in host and "billing" in path:
        return _t("btn_topup_composio", lang)
    if "upwork.com" in host and any(
        k in low or k in (raw_label or "").lower()
        for k in ("finalize", "boost", "offer", "ab/account-security", "proposals", "jobs/~")
    ):
        return _t("btn_open_upwork", lang)

    return None


def extract_url_buttons(
    text: str,
    *,
    lang: str = "",
    max_buttons: int = 3,
) -> tuple[str, list[list[dict[str, str]]]]:
    """Extract live report, Composio connect, credit top-up, and Upwork action URLs into buttons."""
    if not text or ("http://" not in text and "https://" not in text):
        return text, []

    url_rows: list[list[dict[str, str]]] = []
    seen_urls: set[str] = set()
    out_lines: list[str] = []
    in_fence = False

    def _register(raw_url: str, raw_label: str, line_ctx: str) -> str | None:
        cleaned = _clean_url(raw_url)
        if not _is_valid_telegram_url(cleaned):
            return None
        btn_label = _button_label_for_url(cleaned, raw_label=raw_label, line_ctx=line_ctx, lang=lang)
        if not btn_label:
            return None
        if cleaned not in seen_urls and len(seen_urls) < max_buttons:
            seen_urls.add(cleaned)
            url_rows.append([{"text": btn_label, "url": cleaned}])
        return cleaned

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            out_lines.append(line)
            continue
        if in_fence or stripped.startswith((">", "MEDIA:")) or ("http://" not in line and "https://" not in line):
            out_lines.append(line)
            continue

        orig_line = line
        md_matches = list(_MD_LINK_RE.finditer(line))
        if len(md_matches) == 1:
            m = md_matches[0]
            if (
                _STANDALONE_PREFIX_RE.match(line[: m.start()])
                and re.match(r"^[\s*_`.)!]*$", line[m.end() :])
                and _register(m.group(2), m.group(1), orig_line)
            ):
                continue

        def _md_sub(match: re.Match[str], _orig: str = orig_line) -> str:
            if not _register(match.group(2), match.group(1), _orig):
                return match.group(0)
            clean_lbl = re.sub(r"[*_`]+", "", match.group(1)).strip()
            if not clean_lbl or clean_lbl.lower() in {"here", "link", "open", "click here", "tap here"}:
                return _t("link_button_below", lang)
            return clean_lbl

        line = _MD_LINK_RE.sub(_md_sub, line)

        if "http://" in line or "https://" in line:
            bare_matches = list(_BARE_URL_RE.finditer(line))
            if len(bare_matches) == 1:
                bm = bare_matches[0]
                if (
                    _STANDALONE_PREFIX_RE.match(line[: bm.start()])
                    and re.match(r"^[\s*_`.,;:!?)>]*$", line[bm.end() :])
                    and _register(bm.group(1), "", orig_line)
                ):
                    continue

            def _bare_sub(match: re.Match[str], _orig: str = orig_line) -> str:
                raw_u = match.group(1)
                cleaned = _clean_url(raw_u)
                trailing = raw_u[len(cleaned) :]
                if _register(cleaned, "", _orig):
                    return trailing
                return match.group(0)

            line = re.sub(
                r"\s*\(\s*(https?://[^\s<>)\]]+)\s*\)",
                lambda m, _orig=orig_line: "" if _register(m.group(1), "", _orig) else m.group(0),
                line,
            )
            line = _BARE_URL_RE.sub(_bare_sub, line)

        cleaned_line = re.sub(r"[ \t]{2,}", " ", line).rstrip()
        if cleaned_line.strip() and not _STANDALONE_PREFIX_RE.match(cleaned_line):
            out_lines.append(cleaned_line)

    final_text = re.sub(r"\n{3,}", "\n\n", "\n".join(out_lines)).strip()
    if not final_text and url_rows:
        final_text = _t("link_tap_below", lang)
    return final_text, cap_rows(url_rows, MAX_INLINE_BUTTONS)


# ── Static cards (<= 4 buttons) ──────────────────────────────────────────────────────────────


def format_welcome_card(lang: str = "") -> tuple[str, list[list[dict[str, str]]]]:
    """Warm plain-English /start welcome card with 4 simple starter buttons and ZERO slash-command dumps."""
    text = _t("welcome_fresh", lang)
    rows = cap_rows([
        [
            {"text": _t("btn_improve_page", lang), "callback_data": "up:profile"},
            {"text": _t("btn_invoices_earnings", lang), "callback_data": "up:invoices"},
        ],
        [
            {"text": _t("btn_create_report", lang), "callback_data": "up:stats"},
            {"text": _t("btn_find_jobs", lang), "callback_data": "up:jobs"},
        ],
    ])
    return text, rows


def format_help_card(lang: str = "") -> tuple[str, list[list[dict[str, str]]]]:
    text = _t("help", lang)
    rows = cap_rows([
        [
            {"text": _t("btn_improve_page", lang), "callback_data": "up:profile"},
            {"text": _t("btn_invoices_earnings", lang), "callback_data": "up:invoices"},
        ],
        [
            {"text": _t("btn_create_report", lang), "callback_data": "up:stats"},
            {"text": _t("btn_reminders", lang), "callback_data": "up:reminders"},
        ],
    ])
    return text, rows


def capability_starter_rows(lang: str = "") -> list[list[dict[str, str]]]:
    """Up to 4 crisp plain-English starter buttons when introducing capabilities."""
    return cap_rows([
        [
            {"text": _t("btn_audit_page", lang), "callback_data": "up:profile"},
            {"text": _t("btn_invoices_earnings", lang), "callback_data": "up:invoices"},
        ],
        [
            {"text": _t("btn_create_report", lang), "callback_data": "up:stats"},
            {"text": _t("btn_top_freelancers", lang), "callback_data": "up:competitors"},
        ],
    ], MAX_INLINE_BUTTONS)


def competitor_filter_rows(lang: str = "") -> list[list[dict[str, str]]]:
    """4 crisp plain-English preset and custom filter buttons for competitor benchmarking."""
    return cap_rows([
        [{"text": _t("btn_comp_trp_50k", lang), "callback_data": "up:comp:trp_50k"}],
        [{"text": _t("btn_comp_100k_20jobs", lang), "callback_data": "up:comp:100k_20jobs"}],
        [{"text": _t("btn_comp_rising_10k", lang), "callback_data": "up:comp:rising_10k"}],
        [{"text": _t("btn_comp_custom", lang), "callback_data": "up:comp:custom"}],
    ], MAX_INLINE_BUTTONS)


def hitl_approval_rows(lang: str = "") -> list[list[dict[str, str]]]:
    """Crisp Approve / Cancel buttons for HITL confirm-first write previews."""
    return cap_rows([
        [
            {"text": _t("btn_approve", lang), "callback_data": "up:hitl:approve"},
            {"text": _t("btn_cancel", lang), "callback_data": "up:hitl:cancel"},
        ]
    ])


def pending_confirmation_rows(
    pending_items: list[dict[str, Any]],
    *,
    lang: str = "",
) -> list[list[dict[str, str]]]:
    rows: list[list[dict[str, str]]] = []
    for item in (pending_items or [])[:2]:
        tok = str(item.get("token") or "").strip()
        if not tok:
            continue
        rows.append([
            {"text": _t("btn_cancel", lang), "callback_data": f"up:cf:no:{tok}"},
            {"text": _t("btn_confirm", lang), "callback_data": f"up:cf:ok:{tok}"},
        ])
    return cap_rows(rows, MAX_INLINE_BUTTONS)


# ── Reminders management cards (<= 4 buttons) ────────────────────────────────────────────────


def _is_system_cron(job: dict[str, Any]) -> bool:
    name = str(job.get("name") or "").strip().lower()
    return bool(job.get("no_agent")) or bool(job.get("script")) or name.startswith(("system_", "upwork-sys-"))


def read_user_reminders() -> list[dict[str, Any]]:
    if not CRON_JOBS_FILE.is_file():
        return []
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
        jobs = data.get("jobs", []) if isinstance(data, dict) else []
        return [j for j in jobs if isinstance(j, dict) and not _is_system_cron(j)]
    except Exception:
        return []


def find_user_reminder(job_id: str) -> dict[str, Any] | None:
    jid = str(job_id or "").strip()
    for job in read_user_reminders():
        if str(job.get("id") or "").strip() == jid:
            return job
    return None


def mutate_user_reminder(op: str, job_id: str, lang: str = "") -> tuple[bool, str]:
    if not CRON_JOBS_FILE.is_file():
        return False, _t("rem_none_found", lang)
    try:
        data = json.loads(CRON_JOBS_FILE.read_text(encoding="utf-8"))
        jobs = data.get("jobs", []) if isinstance(data, dict) else []
    except Exception:
        return False, _t("rem_read_err", lang)

    changed = False
    new_jobs: list[dict[str, Any]] = []
    for job in jobs:
        if isinstance(job, dict) and str(job.get("id") or "") == job_id and not _is_system_cron(job):
            if op == "remove":
                changed = True
                continue
            if op == "pause":
                job["enabled"] = False
                job["state"] = "paused"
                changed = True
            elif op == "resume":
                active_count = sum(
                    1 for j in jobs
                    if isinstance(j, dict) and not _is_system_cron(j) and j.get("enabled", True) is not False
                )
                if job.get("enabled", True) is False and active_count >= MAX_USER_CRONS:
                    return False, _t("rem_max_active", lang, max_crons=MAX_USER_CRONS)
                job["enabled"] = True
                job["state"] = "scheduled"
                changed = True
        new_jobs.append(job)

    if not changed:
        return False, _t("rem_not_found", lang)
    try:
        data["jobs"] = new_jobs
        fd, tmp_name = tempfile.mkstemp(dir=str(CRON_JOBS_FILE.parent), prefix=".jobs.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
            os.replace(tmp_name, CRON_JOBS_FILE)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise
    except OSError:
        return False, _t("rem_save_err", lang)
    key_map = {"pause": "rem_paused", "resume": "rem_resumed", "remove": "rem_deleted"}
    return True, _t(key_map.get(op, "cb_done"), lang)


def format_reminders_card(lang: str = "", page: int = 0) -> tuple[str, list[list[dict[str, str]]]]:
    jobs = read_user_reminders()
    if not jobs:
        text = _t("reminders_empty", lang)
        rows = cap_rows([
            [
                {"text": _t("btn_rem_job_digest", lang), "callback_data": "up:rem_jobs"},
                {"text": _t("btn_rem_followup", lang), "callback_data": "up:rem_followup"},
            ]
        ])
        return text, rows

    visible = jobs[:10]
    selected = max(0, min(int(page), len(visible) - 1))
    lines = [_t("reminders_title", lang)]
    for idx, j in enumerate(visible):
        num = idx + 1
        name = str(j.get("name") or "Upwork reminder")
        sched = str(j.get("schedule_display") or j.get("schedule") or "")
        active = j.get("enabled", True) is not False
        badge = _t("active_badge", lang) if active else _t("paused_badge", lang)
        prefix = "▶ " if len(visible) > 1 and idx == selected else ""
        lines.append(f"{prefix}{num}. **{name}** ({badge}){' · ' + sched if sched else ''}")

    sel = visible[selected]
    sel_id = str(sel.get("id") or "")
    sel_num = selected + 1
    sel_active = sel.get("enabled", True) is not False
    rows: list[list[dict[str, str]]] = []
    if sel_id:
        toggle_btn = (
            {"text": f"{_t('btn_pause', lang)} #{sel_num}", "callback_data": f"rem_pause:{sel_id}:{selected}"}
            if sel_active
            else {"text": f"{_t('btn_resume', lang)} #{sel_num}", "callback_data": f"rem_resume:{sel_id}:{selected}"}
        )
        rows.append([
            toggle_btn,
            {"text": f"{_t('btn_delete', lang)} #{sel_num}", "callback_data": f"rem_del:{sel_id}:{selected}"},
        ])

    if len(visible) > 1:
        lines.append(_t("rem_footer_hint", lang))
        prev_idx = (selected - 1) % len(visible)
        next_idx = (selected + 1) % len(visible)
        if len(visible) == 2:
            other = 1 - selected
            key = "rem_next_btn" if other > selected else "rem_prev_btn"
            rows.append([{"text": _t(key, lang, idx=other + 1), "callback_data": f"rem_page:{other}"}])
        else:
            rows.append([
                {"text": _t("rem_prev_btn", lang, idx=prev_idx + 1), "callback_data": f"rem_page:{prev_idx}"},
                {"text": _t("rem_next_btn", lang, idx=next_idx + 1), "callback_data": f"rem_page:{next_idx}"},
            ])
    return "\n".join(lines), cap_rows(rows, MAX_INLINE_BUTTONS)


def format_reminder_delete_confirm(
    job_id: str,
    page: int = 0,
    lang: str = "",
) -> tuple[str, list[list[dict[str, str]]]]:
    job = find_user_reminder(job_id)
    if job is None:
        return _t("rem_not_found", lang), []
    name = str(job.get("name") or "Upwork reminder")
    text = f"{_t('rem_confirm_title', lang)}\n\n{_t('rem_confirm_body', lang, name=name)}"
    rows = cap_rows([
        [
            {"text": _t("rem_confirm_yes", lang), "callback_data": f"rem_del_ok:{job_id}:{page}"},
            {"text": _t("rem_confirm_cancel", lang), "callback_data": f"rem_del_cancel:{page}"},
        ]
    ])
    return text, rows


# ── Decision API contextual UI selector (defaults strictly to `none`) ────────────────────────


_COMPETITOR_DONE_TOOLS = frozenset({
    "upwork__find_freelancers",
    "up_competitor_analyze",
})


def _canonical_tool_name(name: str) -> str:
    raw = str(name or "").strip().lower()
    for prefix in ("mcp__upwork__upwork__", "mcp_upwork_upwork__", "mcp__upwork__"):
        if raw.startswith(prefix):
            return "upwork__" + raw[len(prefix):]
    return raw


def _has_completed_competitor_tools(tools_called: list[str] | tuple[str, ...]) -> bool:
    return any(_canonical_tool_name(t) in _COMPETITOR_DONE_TOOLS for t in (tools_called or ()))


def _is_custom_filter_request(user_message: str) -> bool:
    msg = (user_message or "").strip()
    if not msg:
        return False
    low = msg.lower()
    if "pick custom competitor filters" in low:
        return True
    if _i18n is not None:
        with contextlib.suppress(Exception):
            for variant in _i18n.all_variants("comp_prompt_custom"):
                if msg == variant.strip():
                    return True
    return False


_UI_MODE_CRITERIA: dict[str, str] = {
    "confirmation": (
        "ONLY if the assistant is showing a concrete preview right now (e.g. a draft Upwork proposal, "
        "message, profile edit, portfolio edit, email to send, CRM sync, calendar booking, or paid "
        "contact lookup with estimated cost) and explicitly asking the user to approve or confirm before executing."
    ),
    "competitor_filters": (
        "ONLY if the assistant is asking the user which competitor or top-freelancer filters to use "
        "BEFORE running a freelancer comparison search (for example asking about total earnings, badge "
        "such as Top Rated Plus / Top Rated / Rising Talent, number of completed jobs, hourly rate range, "
        "Job Success Score, location, or solo vs agency). Do NOT pick this if the assistant already "
        "delivered competitor comparison results or is discussing job posts instead of freelancers."
    ),
    "capability_overview": (
        "ONLY if the assistant is introducing what it can do or giving a general overview of its main "
        "Upwork capabilities (for example answering 'What can you do?' or 'How can you help?' and asking "
        "what the user wants to start with), with no concrete task already underway."
    ),
    "after_stats_no_link": (
        "ONLY if the assistant just summarized the user's Upwork earnings, transactions, invoices, or proposal "
        "stats WITHOUT already giving a live report link, and creating the visual report is an obvious next tap."
    ),
    "none": (
        "DEFAULT whenever no inline buttons add real value: normal mid-conversation Q&A, specific job listings, "
        "already-completed competitor summaries, profile tips, already-completed actions, errors, refusals, or "
        "narrow follow-up questions."
    ),
}

_PREVIEW_KIND_CRITERIA: dict[str, str] = {
    "upwork_write": "Submitting/editing an Upwork proposal, message, profile, portfolio, contract, offer, or milestone.",
    "email_send": "Sending an email via Gmail or Outlook.",
    "crm_sync": "Saving/syncing contacts to a CRM, Notion, Airtable, Sheets, or Docs.",
    "calendar_write": "Creating, updating, or cancelling a calendar meeting or event.",
    "paid_enrich": "Running a paid contact lookup (email/phone/company enrichment).",
    "none": "Not a confirmation preview.",
}


def _has_signin_url_button(rows: list[list[dict[str, str]]]) -> bool:
    for row in rows:
        if not isinstance(row, list):
            continue
        for btn in row:
            url = btn.get("url") if isinstance(btn, dict) else None
            if isinstance(url, str) and (_UPWORK_OAUTH_RE.match(url) or _COMPOSIO_CONNECT_RE.match(url)):
                return True
    return False


def _classify_reply_ui_mode(
    text: str,
    *,
    user_message: str,
    tools_called: list[str] | tuple[str, ...],
    gate_blocked: bool,
    extracted_urls: list[list[dict[str, str]]],
) -> tuple[str, str, str]:
    api_key = _decision.resolve_openrouter_key(PROFILE_DIR) if _decision is not None else ""
    if api_key and _decision is not None and _decision.decisions_enabled():
        answers = _decision.call_decision_api(
            api_key,
            {
                "latest_user_message": (user_message or "")[:400],
                "tools_called": list(tools_called)[:10],
                "write_gate_prompted": bool(gate_blocked),
                "assistant_reply": text[:2400],
            },
            {
                "ui_mode": {
                    "type": "choice",
                    "criteria": _UI_MODE_CRITERIA,
                    "instructions": (
                        "Choose 'none' by default for normal mid-conversation replies. Choose 'confirmation' ONLY when "
                        "ALL required fields (including recipient email/target) are finalized and ready to execute on one tap. "
                        "NEVER choose 'confirmation' if any required field is missing/unconfirmed (e.g. 'email address still to confirm') "
                        "or if the reply ends with an either-or clarifying question. Choose 'competitor_filters' ONLY when asking the "
                        "user which competitor/freelancer comparison filters to apply before searching. Choose "
                        "'capability_overview' ONLY when giving a general overview of what Upwork Agent can do and "
                        "inviting the user to pick where to start."
                    ),
                },
                "preview_kind": {
                    "type": "choice",
                    "criteria": _PREVIEW_KIND_CRITERIA,
                    "instructions": "If ui_mode is 'confirmation', classify the pending action; otherwise 'none'.",
                },
                "reply_language": {
                    "type": "choice",
                    "criteria": {
                        "en-US": "Reply is written in English.",
                        "pt-PT": "Reply is written in European Portuguese.",
                        "pt-BR": "Reply is written in Brazilian Portuguese.",
                        "es-ES": "Reply is written in Spanish.",
                        "fr-FR": "Reply is written in French.",
                        "de-DE": "Reply is written in German.",
                        "it-IT": "Reply is written in Italian.",
                        "other": "Reply is written in another language.",
                    },
                    "instructions": "Detect the actual language of assistant_reply so inline button labels match the conversation language.",
                },
            },
            timeout=3.2,
            title="Upwork Agent UI Selector",
        )
        if answers is not None:
            mode = _decision.choice_value(answers, "ui_mode", min_confidence=0.62, default="none")
            pkind = _decision.choice_value(answers, "preview_kind", default="generic_write") if mode == "confirmation" else "none"
            detected_lang = _decision.choice_value(answers, "reply_language", min_confidence=0.55, default="")
            return mode, pkind, ("" if detected_lang == "other" else detected_lang)

    if gate_blocked:
        return "confirmation", "generic_write", ""
    return "none", "none", ""


def _rows_for_ui_mode(
    mode: str,
    preview_kind: str,
    *,
    user_message: str,
    tools_called: list[str] | tuple[str, ...],
    extracted_urls: list[list[dict[str, str]]],
    lang: str,
) -> tuple[list[list[dict[str, str]]], str | None]:
    if mode == "confirmation":
        pkind = preview_kind if preview_kind and preview_kind != "none" else "generic_write"
        return cap_rows(extracted_urls + hitl_approval_rows(lang), MAX_INLINE_BUTTONS), pkind
    if (
        mode == "competitor_filters"
        and not extracted_urls
        and not _has_completed_competitor_tools(tools_called)
        and not _is_custom_filter_request(user_message)
    ):
        return competitor_filter_rows(lang), None
    if mode == "capability_overview" and not extracted_urls:
        return capability_starter_rows(lang), None
    if mode == "after_stats_no_link" and not extracted_urls:
        return cap_rows([[{"text": _t("btn_create_report", lang), "callback_data": "up:stats"}]], MAX_INLINE_BUTTONS), None
    return cap_rows(extracted_urls, MAX_INLINE_BUTTONS), None


def select_buttons_for_reply(
    reply_text: str,
    *,
    user_message: str = "",
    tools_called: list[str] | tuple[str, ...] = (),
    gate_blocked: bool = False,
    url_rows: list[list[dict[str, str]]] | None = None,
    pending_confirmations: list[dict[str, Any]] | None = None,
    lang: str = "",
) -> tuple[list[list[dict[str, str]]], str | None]:
    """Select <= 4 inline buttons (defaulting to none) and detect HITL approval previews.

    Returns ``(rows, preview_kind_or_none)``.
    """
    extracted_urls = list(url_rows or [])
    if pending_confirmations:
        return cap_rows(pending_confirmation_rows(pending_confirmations, lang=lang), MAX_INLINE_BUTTONS), None

    text = (reply_text or "").strip()
    if not text or len(text) < 20:
        return cap_rows(extracted_urls, MAX_INLINE_BUTTONS), None

    if _has_signin_url_button(extracted_urls) and not gate_blocked:
        return cap_rows(extracted_urls, MAX_INLINE_BUTTONS), None

    mode, preview_kind, detected_lang = _classify_reply_ui_mode(
        text,
        user_message=user_message,
        tools_called=tools_called,
        gate_blocked=gate_blocked,
        extracted_urls=extracted_urls,
    )
    eff_lang = detected_lang or lang
    return _rows_for_ui_mode(
        mode,
        preview_kind,
        user_message=user_message,
        tools_called=tools_called,
        extracted_urls=extracted_urls,
        lang=eff_lang,
    )


def to_ptb_markup(rows: list[list[dict[str, str]]] | None) -> Any:
    capped = cap_rows(rows, MAX_INLINE_BUTTONS)
    if not capped:
        return None
    try:
        from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    except Exception:
        return None
    keyboard = []
    for row in capped:
        built_row = []
        for btn in row:
            if btn.get("url"):
                built_row.append(InlineKeyboardButton(btn["text"], url=btn["url"]))
            elif btn.get("callback_data"):
                built_row.append(InlineKeyboardButton(btn["text"], callback_data=btn["callback_data"]))
        if built_row:
            keyboard.append(built_row)
    return InlineKeyboardMarkup(keyboard) if keyboard else None
