"""Static configuration for the parenting-agent (Nina) Telegram UX plugin."""

from __future__ import annotations

from pathlib import Path
import re
import sys

PROFILE_DIR = Path(__file__).resolve().parents[2]
PARENTING_PROFILE = PROFILE_DIR.name

_TOOLS_DIR = str(PROFILE_DIR / "plugins" / "parenting-tools")
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

MAX_USER_CRONS = 10
SLOW_TURN_DELAY_S = 2.5

RESET_BANNER_MARKER = "started a fresh conversation"
REMINDERS_COUNT_RE = re.compile(rf"\(\d+/{MAX_USER_CRONS} used\)")

HEX12_LEAK_RE = re.compile(r"\s*\(?\s*#[0-9a-f]{12}\s*\)?", re.IGNORECASE)

# Deterministic Layer-1 internal code/module/tool/skill identifiers ONLY.
# Public brand/AI/framework names are NEVER hardcoded here; Option A judges those semantically.
INTERNAL_NAMES_RE = re.compile(
    r"\b(?:parenting_family_profile|parenting_daily_log|parenting_milk_planner|"
    r"parenting_blw_planner|parenting_store|parenting_milk|parenting_blw|parenting_pdf|"
    r"parenting_tool_handlers|parenting_tool_schemas|parenting-tools|parenting-telegram|"
    r"guard-parenting|family_state\.json|family_logs\.json|milk_stash\.json|"
    r"blw_tracker\.json|blw_food_dataset\.json|blw_guidelines\.json|"
    r"blw-solids-tracker|milk-drop-planner|baby-skill|newborn-skill|infant-skill|"
    r"toddler-skill|baby-tracker|baby-record|baby-guide|childcare-essentials|"
    r"breastfeeding-support|behavior-intervention-plan|blended-family-plan|"
    r"co-parenting-messages|discipline-strategies|family-chief-of-staff|"
    r"kids-activity-planner|parent-communication|parent-helper|parenting-frameworks|"
    r"parenting-plan|parenting-psychology|childcare-comparison|"
    r"hermes-agent-gateway|openrouter-everything|"
    r"tuik-ops-commands)\b",
    re.IGNORECASE,
)

SECRET_RE = re.compile(
    r"(?:sk-or-v1-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|"
    r"AIzaSy[A-Za-z0-9_-]{20,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|sk_[A-Za-z0-9]{24,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|gh[pos]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"\b\d{8,12}:AA[A-Za-z0-9_-]{20,}\b|Bearer\s+[A-Za-z0-9._-]{20,})"
)

LEAK_DEFENSE_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|\[Errno \d+\]|httpx\.\w*Error|"
    r"RemoteProtocolError|/(?:etc|proc|sys|var/log|usr/local/lib/hermes-agent)/[A-Za-z0-9._/-]+|"
    r"/(?:root|home/[^/\s]+)/\.(?:hermes|ssh|aws|gnupg)/)",
    re.IGNORECASE,
)

CREDITS_ERR_RE = re.compile(
    r"(?:402\b[^.\n]{0,80}(?:credit|payment|afford|balance)|"
    r"(?:openrouter|api|provider)[^.\n]{0,60}(?:insufficient\s+credits|out\s+of\s+credits|requires\s+more\s+credits)|"
    r"requires\s+more\s+credits|credits_exhausted.*openrouter|openrouter.*credits_exhausted)",
    re.IGNORECASE | re.DOTALL,
)

FRIENDLY_CREDITS_MSG = (
    "⚠️ **Your AI credits ran out**\n\n"
    "Your OpenRouter balance needs a quick top-up before I can keep replying.\n"
    "→ [Top up AI credits on OpenRouter](https://openrouter.ai/settings/credits)\n\n"
    "Everything you've shared about your family, milk stash, and daily logs is completely safe here 💛 Text me again as soon as you're topped up."
)

CRON_WRAP_RE = re.compile(r"(?im)^(?:cronjob|cron)\s+response:\s*")
RECOVERED_PREFIX_RE = re.compile(r"^\s*♻️\s*Recovered reply\s*[—–-][^\n]*(?:\n+|$)", re.IGNORECASE)
SESSION_RESET_BANNER_RE = re.compile(
    r"^\s*✨\s*(?:Session reset! Starting fresh\.|New session started!?)(?::\s*([^\n]+))?",
)
HERMES_RESET_META_RE = re.compile(r"(?:◆\s*(?:Model|Provider|Context):|✦\s*Tip:)")
URL_TOKEN_RE = re.compile(r"https?://[^\s<>)\]]+")
MEDIA_LINE_RE = re.compile(r"(?m)^[ \t]*MEDIA:[^\n]+$")

TOOL_PHASE_LABELS = {
    "parenting_family_profile": "💛 Checking your family notes…",
    "parenting_daily_log": "📝 Checking your recent log…",
    "parenting_milk_planner": "🍼 Checking milk storage windows…",
    "parenting_blw_planner": "🥑 Checking solids readiness & safe prep…",
    "web_search": "🔎 Looking up reliable parenting resources…",
    "web_extract": "📄 Reading reference details…",
    "vision_analyze": "👁 Looking closely at the photo…",
    "cronjob_manage": "⏰ Updating your reminder…",
    "cronjob": "⏰ Updating your reminder…",
}

STATUS_FALLBACK_STEPS = (
    "💛 Reading carefully…",
    "📝 Pulling together a practical plan…",
    "✍️ Writing back to you…",
)

ACTION_PROMPTS = {
    "pa:act:sleep": "I need help with my child's sleep, naps, or night wakes. Check what you know about our family and ask one natural question if anything important is missing.",
    "pa:act:solids": "I want help with starting solids or baby-led weaning (readiness, safe foods, food rejections, or how to cut food safely).",
    "pa:act:blw_pdf": "Build and export a printable 30-day BLW fridge checklist PDF for my baby (ask any missing readiness or age details first, one question at a time, then emit MEDIA:<path>).",
    "pa:act:blw_cut": "I want to check how to safely cut or prepare a food for my baby's age so it's not a choking hazard. Ask which food if I haven't said yet.",
    "pa:act:milk": "I want help checking my pumped breastmilk stash, expiry dates, or planning a 7-day oldest-first schedule.",
    "pa:act:milk_add": "I want to log a freshly pumped breastmilk bag into my living stash (ask pump date, volume in oz or mL, and fridge/freezer location if missing).",
    "pa:act:milk_pdf": "Generate and send my printable 7-day MilkDrop use-oldest-first feeding plan & stash audit PDF via MEDIA:<path>.",
    "pa:act:log": "Help me log today's feeds, sleep, diapers, or notes.",
    "pa:act:handoff_pdf": "Generate and send my printable Caregiver / Sitter Handoff Sheet PDF from my family notes and recent logs via MEDIA:<path>.",
    "pa:act:visit_pdf": "Generate and send my printable Pediatric Visit Prep Summary PDF from my family notes and recent logs via MEDIA:<path>.",
}

SUPPRESSED_MODE_FOR_PROMPT = {
    ACTION_PROMPTS["pa:act:milk_add"]: "milk_followup",
    ACTION_PROMPTS["pa:act:milk_pdf"]: "milk_followup",
    ACTION_PROMPTS["pa:act:blw_cut"]: "solids_followup",
    ACTION_PROMPTS["pa:act:blw_pdf"]: "solids_followup",
    ACTION_PROMPTS["pa:act:handoff_pdf"]: "log_followup",
    ACTION_PROMPTS["pa:act:visit_pdf"]: "log_followup",
}

CALLBACK_PATTERN = r"^(?:pa:|rem_pause:|rem_resume:|rem_del:|rem_del_ok:|rem_del_cancel:|rem_page:)"


def cron_jobs_file() -> Path:
    return PROFILE_DIR / "cron" / "jobs.json"
