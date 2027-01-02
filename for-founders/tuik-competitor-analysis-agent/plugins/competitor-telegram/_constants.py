"""Static configuration for the competitor Telegram UX plugin."""

from __future__ import annotations

import contextlib
import importlib
from pathlib import Path
import re
import sys

PROFILE_DIR = Path(__file__).resolve().parents[2]
COMPETITOR_PROFILE = PROFILE_DIR.name

# Sibling modules import the shared competitor-tools package; make it importable no matter
# which loader (Hermes plugin host, importlib spec, plain python -c) brings this package in.
_TOOLS_DIR = str(PROFILE_DIR / "plugins" / "competitor-tools")
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

for _shared_name in ("comp_http_utils", "comp_button_selector"):
    if _shared_name in sys.modules:
        with contextlib.suppress(Exception):
            importlib.reload(sys.modules[_shared_name])
MAX_USER_CRONS = 10
MAX_INLINE_BUTTONS = 4
SLOW_TURN_DELAY_S = 5.0

# Markers that identify messages rendered from our own curated cards.
BRANDS_CARD_MARKER = "your brands & active conversation focus"
WELCOME_MARKER = "competitor analysis agent!"
REMINDERS_CARD_MARKER = "your competitor watch briefings"
COMPETITORS_CARD_MARKER = "competitors for "
PICK_FOCUS_MARKER = "please pick which of your brands"
RESET_BANNER_MARKER = "started a fresh conversation"
REMINDERS_COUNT_RE = re.compile(rf"\(\d+/{MAX_USER_CRONS} used\)")

HELP_TEXT = (
    "🧭 **How to Use Your Competitor Analysis Assistant**\n\n"
    "**0. Start Fresh Any Time (`/new`)**\n"
    "Sends your assistant back to a clean conversation. Your saved brands, competitors and "
    "briefings stay exactly as they are.\n\n"
    "**1. Add Up to 3 of Your Brands & Pick Your Focus (`/brands` or `/brand`)**\n"
    "Save up to 3 brands/companies you own or want to benchmark (e.g. *1. Acme*, *2. Northstar*, *3. Brand 3*). "
    "Always pick which one is the **Active Focus** so every comparison is tailored to that brand.\n\n"
    "**2. Discover or Add Competitors (`/competitors`)**\n"
    'Ask *"Find competitors for my active brand"* or *"Add Lindy (lindy.ai) as a competitor"*.\n\n'
    "**3. Run Any Competitor Deep-Dive:**\n"
    "• `/teardown`: Customer problems solved, desires fulfilled, benefits, proof, pricing & website tools\n"
    "• `/reviews`: Good (4-5★) vs. Bad (1-3★) reviews across G2, ProductHunt, Trustpilot, Google Maps & Reddit\n"
    "• `/marketing`: Reverse-engineer their best LinkedIn & X posts, paid ads, marketing channels & brand journey\n"
    "• `/swot`: Full SWOT analysis, differentiation playbook & 2×2 Positioning Chart\n"
    "• `/reminders`: Schedule up to 10 recurring competitor watch briefings\n"
    "• `/credits`: View daily, weekly, or monthly spend & OpenRouter billing\n"
    "• `/keys`: View, add, or update your provider API keys"
)

REPLY_KEYBOARD_ROWS = [
    ["🎯 My Brands & Focus", "🔍 Competitors & Pricing"],
    ["⭐ Reviews & Complaints", "⚔️ Marketing, Posts & SWOT"],
]

REPLY_KB_MAP = {
    "🎯 My Brands & Focus": "Show my saved brands and active focus.",
    "🔍 Competitors & Pricing": (
        "Show the tracked competitors for my active brand and let's analyze their value proposition and pricing."
    ),
    "⭐ Reviews & Complaints": "Find good and bad customer reviews for the competitors of my active brand.",
    "⚔️ Marketing, Posts & SWOT": (
        "Reverse-engineer my competitors' LinkedIn and X posts, marketing channels, "
        "and build a SWOT analysis for my active brand."
    ),
}

HEX12_LEAK_RE = re.compile(r"\s*\(?\s*#[0-9a-f]{12}\s*\)?", re.IGNORECASE)

# Deterministic Layer-1 internal code/module/tool identifiers ONLY —
# never public brand, product, AI model, or framework names (those are judged semantically by Option A).
INTERNAL_NAMES_RE = re.compile(
    r"\b(?:competitor_brand_focus|competitor_discover|competitor_analyze_website|"
    r"competitor_social_and_channels|competitor_fetch_reviews|competitor_render_matrix|"
    r"brand-setup-and-discovery|competitor-product-pricing-tech|competitor-marketing-social-brand|"
    r"competitor-reviews-sentiment|competitor-swot-positioning|comp_store|comp_button_selector|"
    r"comp_matrix_plotter|comp_context_dev_client|comp_treg_client|comp_http_utils|"
    r"comp_competitors|comp_site_analyzer|comp_tool_handlers|comp_tool_schemas|"
    r"comp_treg_reviews|comp_treg_social|competitor-tools|competitor-telegram|"
    r"tuik-ops-commands|competitor-commands|keys_manager|decision_api|remove_approval|"
    r"hermes-agent-gateway|openrouter-everything|"
    r"guard-competitor|brands_state\.json|pending_removals\.json)\b",
    re.IGNORECASE,
)

SECRET_RE = re.compile(
    r"(?:sk-or-v1-[A-Za-z0-9_-]{16,}|sk-(?:ant|proj|live|test)-[A-Za-z0-9_-]{16,}|"
    r"treg_[A-Za-z0-9_-]{12,}|ctxt_(?:secret_)?[A-Za-z0-9_-]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|gh[pos]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|"
    r"\b\d{8,12}:AA[A-Za-z0-9_-]{20,}\b|Bearer\s+[A-Za-z0-9._-]{20,})"
)

LEAK_DEFENSE_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|\[Errno \d+\]|httpx\.\w*Error|"
    r"RemoteProtocolError|/(?:etc|proc|sys|usr/local/lib/hermes-agent)/[A-Za-z0-9._/-]+|"
    r"/(?:root|home/[^/\s]+)/\.(?:hermes|ssh|aws|gnupg)/|"
    r"/(?:root|home/[^/\s]+)/[^/\s]*agents-catalog/)",
    re.IGNORECASE,
)

# Strictly OpenRouter AI-credit API error signals — never wipe competitor pricing teardowns or treg.to/Context.dev notices.
CREDITS_ERR_RE = re.compile(
    r"(?:402\b[^.\n]{0,80}(?:credit|payment|afford|balance)|"
    r"(?:openrouter|api|provider)[^.\n]{0,60}(?:insufficient\s+credits|out\s+of\s+credits|requires\s+more\s+credits)|"
    r"requires\s+more\s+credits|credits_exhausted.*openrouter|openrouter.*credits_exhausted)",
    re.IGNORECASE | re.DOTALL,
)

FRIENDLY_CREDITS_MSG = (
    "⚠️ **Your AI credits ran out**\n\n"
    "Your OpenRouter balance needs a quick top-up before I can finish that research.\n"
    "→ [Top up AI credits on OpenRouter](https://openrouter.ai/settings/credits)\n\n"
    "Your saved brands and tracked competitors are completely safe, just message me again once topped up!"
)

CRON_WRAP_RE = re.compile(r"(?im)^(?:cronjob|cron)\s+response:\s*")
RECOVERED_PREFIX_RE = re.compile(r"^\s*♻️\s*Recovered reply\s*[—–-][^\n]*(?:\n+|$)", re.IGNORECASE)
SESSION_RESET_BANNER_RE = re.compile(
    r"^\s*✨\s*(?:Session reset! Starting fresh\.|New session started!?)(?::\s*([^\n]+))?",
)
HERMES_RESET_META_RE = re.compile(r"(?:◆\s*(?:Model|Provider|Context):|✦\s*Tip:)")
MD_LINK_RE = re.compile(r"\[([^\]\n]{1,120})\]\((https?://[^)\s]+)\)")
BARE_URL_RE = re.compile(r"(?<![(\w])(https?://[^\s<>)\]]+)")
URL_TOKEN_RE = re.compile(r"https?://[^\s<>)\]]+")
MEDIA_LINE_RE = re.compile(r"(?m)^[ \t]*MEDIA:[^\n]+$")

TOOL_PHASE_LABELS = {
    "competitor_brand_focus": "🎯 Loading your active brand context…",
    "competitor_discover": "🔍 Discovering direct & indirect competitors…",
    "competitor_analyze_website": "💰 Checking pricing, positioning & website tools…",
    "competitor_fetch_reviews": "⭐ Pulling real customer reviews & complaints…",
    "competitor_social_and_channels": "📣 Auditing LinkedIn, X & marketing channels…",
    "competitor_render_matrix": "📊 Building SWOT & 2×2 positioning chart…",
    "web_search": "🔎 Searching live competitor & review sources…",
    "web_extract": "📄 Reading competitor site & pricing pages…",
    "vision_analyze": "👁 Inspecting screenshot or visual asset…",
    "cronjob_manage": "⏰ Updating your briefing schedule…",
    "cronjob": "⏰ Updating your briefing schedule…",
}

ACTION_LABELS = {
    "discover_competitors": ("🔍 Find Competitors", "ca:act:discover"),
    "teardown_pricing_tech": ("💰 Pricing & Site Tools", "ca:act:teardown"),
    "fetch_reviews": ("⭐ Good & Bad Reviews", "ca:act:reviews"),
    "marketing_and_posts": ("📱 Posts & Channels", "ca:act:marketing"),
    "swot_and_matrix": ("⚔️ SWOT & 2×2 Chart", "ca:act:swot"),
    "switch_brand_focus": ("🎯 Switch Brand Focus", "ca:act:brands"),
}

ACTION_PROMPTS = {
    "ca:act:brands": "Show my saved brands and active focus.",
    "ca:act:discover": (
        "Find the top direct and indirect competitors for my active focus brand and summarize their business structure."
    ),
    "ca:act:teardown": (
        "Analyze the value proposition, problems solved, desires fulfilled, benefits, cited proof data, "
        "pricing structure, and website tools for my active brand's competitors."
    ),
    "ca:act:reviews": (
        "Find good (4-5 star) and bad (1-3 star) customer reviews on G2, ProductHunt, Trustpilot, "
        "Google Maps, and Reddit for my active brand's competitors."
    ),
    "ca:act:marketing": (
        "Pull and reverse-engineer the best LinkedIn and X posts for my active brand's competitors, "
        "and examine their marketing channels, paid ads, brand identity, and customer journey."
    ),
    "ca:act:swot": (
        "Conduct a SWOT analysis, differentiation playbook, and render a 2x2 positioning chart "
        "comparing my active focus brand against its competitors."
    ),
    "ca:prompt:add_brand": (
        "I want to add one of my brands (up to 3 total) for competitor analysis. "
        "Ask me for the brand name, website domain, and what it does."
    ),
}

CALLBACK_PATTERN = r"^(?:ca:|rem_pause:|rem_resume:|rem_del:)"


def profile_dir() -> Path:
    return PROFILE_DIR


def cron_jobs_file() -> Path:
    return PROFILE_DIR / "cron" / "jobs.json"
