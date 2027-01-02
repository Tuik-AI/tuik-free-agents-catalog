"""Static constants, command catalog, prompts, and regex patterns for seo-telegram."""

from __future__ import annotations

from pathlib import Path
import re
import sys

PROFILE_DIR = Path(__file__).resolve().parents[2]
SEO_PROFILE = "tuik-seo-agent"
SEO_DB_PATH = PROFILE_DIR / "runtime" / "seo.db"
CRON_JOBS_FILE = PROFILE_DIR / "cron" / "jobs.json"

_TOOLS_DIR = str(PROFILE_DIR / "plugins" / "seo-tools")
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

MAX_USER_CRONS = 10
MAX_INLINE_BUTTONS = 4

# 10 friendly plain-English commands for Telegram's command menu (priority_mode: replace).
TELEGRAM_MENU_COMMANDS: tuple[tuple[str, str], ...] = (
    ("new", "Start a fresh conversation"),
    ("start", "Welcome menu and quick start"),
    ("checkup", "60-second website checkup with top 3 fixes"),
    ("mission", "This week's 1 high-impact copy-paste task"),
    ("ai", "How ChatGPT & Google AI see your brand"),
    ("threads", "Live buyer questions on Reddit, X & YouTube"),
    ("competitor", "Compare a rival's top searches & gaps"),
    ("scorecard", "Your 0-100 Growth Score & completed wins"),
    ("connect_google", "Connect free Google Search & traffic data"),
    ("sites", "Add or switch your tracked websites"),
    ("mode", "Switch Plain English vs Pro technical mode"),
)

# Non-builtin custom commands registered via ctx.register_command (NEVER start/help/new/reset/stop).
REGISTER_PLUGIN_COMMANDS: tuple[tuple[str, str], ...] = (
    ("checkup", "60-second website checkup with top 3 fixes"),
    ("roast", "60-second website checkup (alias for /checkup)"),
    ("mission", "This week's 1 high-impact copy-paste task"),
    ("ai", "How ChatGPT & Google AI see your brand"),
    ("aeo", "AI search visibility check (alias for /ai)"),
    ("threads", "Live buyer questions on Reddit, X & YouTube"),
    ("competitor", "Compare a rival's top searches & gaps"),
    ("rival", "Compare a competitor (alias for /competitor)"),
    ("scorecard", "Your 0-100 Growth Score & completed wins"),
    ("connect_google", "Connect free Google Search & traffic data"),
    ("sites", "Add or switch your tracked websites"),
    ("mode", "Switch Plain English vs Pro technical mode"),
    ("reminders", "Pause, resume, or set up weekly check-ins"),
    ("budget", "View transparent usage or set an optional cap"),
)

# Commands handled natively in PTB group=-1 (strictly scoped to _owner_profile == "tuik-seo-agent").
PTB_GROUP_MINUS1_COMMANDS: tuple[str, ...] = (
    "start",
    "help",
    "checkup",
    "roast",
    "mission",
    "ai",
    "aeo",
    "threads",
    "competitor",
    "rival",
    "scorecard",
    "score",
    "connect_google",
    "sites",
    "mode",
    "reminders",
    "budget",
)

CALLBACK_PATTERN = r"^(?:seo:|rem_pause:|rem_resume:|rem_del:)"

ACTION_PROMPTS: dict[str, str] = {
    "seo:checkup": (
        "Run a 60-second Website Checkup on my active site (or ask me for my website URL if none is saved yet). "
        "Give me the top 3 issues costing me visitors or customers with clear copy-paste fixes, matching my current mode."
    ),
    "seo:mission": (
        "Show my active Weekly Mission for my active site, or generate this week's single highest-impact copy-paste task "
        "based on my latest findings. Keep it crisp and ready to ship in under 15 minutes."
    ),
    "seo:ai": (
        "Check how ChatGPT, Google AI, Gemini, and Perplexity talk about and link to my active site versus competitors, "
        "and render the visual AI visibility comparison card."
    ),
    "seo:threads": (
        "Scan Reddit, X, Hacker News, and YouTube for fresh high-intent buyer questions relevant to my active site "
        "and draft helpful, non-spammy replies I can post myself."
    ),
    "seo:competitor": (
        "Ask which competitor domain I want to inspect (or analyze my top tracked rival for my active site) and show "
        "their winning topics, pricing positioning, and best comparison page opportunity."
    ),
    "seo:scorecard": (
        "Compute my active site's 0-100 Growth Score, render the visual Growth Scorecard PNG, and summarize my "
        "Completed Work Vault and streak."
    ),
    "seo:connect_google": (
        "Generate my 1-tap free Google Search Console and Google Analytics read-only connection link via "
        "seo_connect_google_oauth and show my current connection status."
    ),
    "seo:pull_google": (
        "Pull my free Google Search Console and Google Analytics traffic insights for my active site via "
        "seo_pull_google_telemetry and summarize the top clicks, queries, and quick headline opportunities "
        "in my current display mode."
    ),
    "seo:pro_details": (
        "Expand your most recent finding with full Pro / Developer technical details: exact HTML or code snippets, "
        "raw page metrics, structured labels, and technical checks."
    ),
    "seo:add_site": (
        "I want to add a website to track. Ask me for the website URL and one short sentence on what I offer "
        "so we can save it and run a 60-second Website Checkup."
    ),
    "seo:setup_rhythm": (
        "Set up my optional Mon / Wed / Fri weekly growth check-ins for my active site (Monday morning weekly mission, "
        "Wednesday buyer questions radar, Friday Growth Score recap) delivering straight to this chat."
    ),
    "seo:budget": (
        "Show my transparent recent data usage for my active site. Remind me there is no default spending cap unless "
        "I ask to set one."
    ),
}

# Deterministic Layer-1 secret scrubbing.
SECRET_RE = re.compile(
    r"(?:sk-or-v1-[A-Za-z0-9_-]{16,}|sk-(?:ant|proj|live|test)-[A-Za-z0-9_-]{16,}|"
    r"treg_[A-Za-z0-9_-]{10,}|ctxt_(?:secret_)?[A-Za-z0-9_-]{10,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|gh[pos]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|"
    r"\b\d{8,12}:AA[A-Za-z0-9_-]{20,}\b|Bearer\s+[A-Za-z0-9._-]{20,})"
)

# Internal tool, module, DB table, plugin, and profile identifiers — NEVER exposed to end users.
INTERNAL_NAMES_RE = re.compile(
    r"\b(?:seo_manage_project|seo_get_project_state|seo_checkup_url|seo_site_crawl_and_links|"
    r"seo_check_serp_and_keywords|seo_check_ai_visibility|seo_scan_buyer_threads|"
    r"seo_analyze_competitor|seo_check_backlinks_and_mentions|seo_manage_missions|"
    r"seo_verify_shipped_live|seo_compute_growth_score|seo_connect_google_oauth|"
    r"seo_pull_google_telemetry|seo_lint_draft|seo_render_card|"
    r"seo_store|seo_treg_client|seo_http_utils|seo_analyzers|seo_card_renderer|"
    r"seo_tool_handlers|seo_tool_schemas|seo_constants|"
    r"seo-tools|seo-telegram|tuik-seo-agent|tuik-ops-commands|openrouter-everything|"
    r"guard-seo(?:\.py)?|hermes-agent-gateway|hermes-gateway|"
    r"treg_spend_ledger|telegram_chat_state|missions_and_assets|ai_visibility_runs|"
    r"buyer_opportunities|api_cache|shell-hooks-allowlist\.json|seo\.db|state\.db|jobs\.json)\b",
    re.IGNORECASE,
)

# Internal stack vendor leaks (host paths, tracebacks, raw runtime files).
LEAK_DEFENSE_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|\[Errno \d+\]|httpx\.\w*Error|"
    r"RemoteProtocolError|/(?:etc|proc|sys|usr/local/lib/hermes-agent)/[A-Za-z0-9._/-]+|"
    r"/(?:root|home/[^/\s]+)/\.(?:hermes|ssh|aws|gnupg|tuikbrain-relay)/)",
    re.IGNORECASE,
)

HEX12_LEAK_RE = re.compile(r"\s*\(?\s*#[0-9a-f]{12}\s*\)?", re.IGNORECASE)
CRON_WRAP_RE = re.compile(r"(?im)^(?:cronjob|cron)\s+response:\s*")
RECOVERED_PREFIX_RE = re.compile(r"^\s*♻️\s*Recovered reply\s*[—–-][^\n]*(?:\n+|$)", re.IGNORECASE)
MEDIA_LINE_RE = re.compile(r"(?m)^[ \t]*MEDIA:[^\n]+$")
URL_TOKEN_RE = re.compile(r"https?://[^\s<>)\]]+")
HTML_ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]{1,12});")

WHITE_LABEL_DEFLECTION = (
    "I'm Tuik SEO, your website growth partner. Share your website link or pick a command "
    "and I'll help you win more customers from Google and AI assistants."
)
SNAG_MSG = (
    "I hit a quick snag finishing that check. Try once more in a moment, "
    "all of your saved sites and wins are safe."
)
