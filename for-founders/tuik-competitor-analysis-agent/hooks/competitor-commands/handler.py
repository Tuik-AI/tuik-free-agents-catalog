"""Per-profile gateway command hook for tuik-competitor-analysis-agent.

Replaces /help and /commands with a clean Competitor Analysis guide and blocks internal
framework slash commands from surfacing in end-user chats.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

PROFILE_DIR = Path(__file__).resolve().parents[2]

COMMAND_MENU: tuple[tuple[str, str], ...] = (
    ("new", "Start a fresh conversation"),
    ("brands", "View, add, or switch your active brand (up to 3 slots)"),
    ("competitors", "See or update tracked competitors for your active brand"),
    ("teardown", "Run a pricing, messaging, and website tools breakdown"),
    ("reviews", "Pull customer praise, complaints, and switching reasons"),
    ("marketing", "Inspect LinkedIn and X posts, paid ads, and growth channels"),
    ("swot", "Generate a SWOT battlecard and 2x2 positioning chart"),
    ("reminders", "Manage your scheduled competitor watch briefings (up to 10)"),
    ("credits", "View daily, weekly, or monthly spend and OpenRouter billing (alias: /billing)"),
    ("keys", "View, add, or update your provider API keys"),
)

HELP_MESSAGE = (
    "🎯 **Competitor Analysis Agent Commands**\n\n"
    + "\n".join(f"• /{cmd}: {desc}" for cmd, desc in COMMAND_MENU)
    + "\n\nOr just chat naturally anytime. Share your brand, name a competitor, or ask for a teardown."
)

ALLOWED_PASSTHROUGH = {
    *{cmd for cmd, _ in COMMAND_MENU},
    "brand",
    "focus",
    "matrix",
    "billing",
    "keys",
    "key",
    "apikey",
    "apikeys",
    "reset",
    "stop",
    "start",
}

_I18N_MOD: Any | None = None
_I18N_LOADED = False


def _load_i18n() -> Any | None:
    global _I18N_MOD, _I18N_LOADED
    if _I18N_LOADED:
        return _I18N_MOD
    _I18N_LOADED = True
    i18n_path = PROFILE_DIR / "plugins" / "competitor-telegram" / "_i18n.py"
    if not i18n_path.is_file():
        return None
    try:
        spec = importlib.util.spec_from_file_location("competitor_hook_i18n", i18n_path)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _I18N_MOD = mod
    except Exception:
        _I18N_MOD = None
    return _I18N_MOD


def _help_message() -> str:
    mod = _load_i18n()
    if mod is not None:
        txt = mod.t("help_text")
        if txt:
            return txt
    return HELP_MESSAGE


def _unknown_command_message() -> str:
    mod = _load_i18n()
    if mod is not None:
        txt = mod.t("unknown_command")
        if txt:
            return txt
    return "That command isn't used here. Send /help to see your Competitor Analysis commands."


async def handle(_event_type: str, context: dict[str, Any]) -> dict[str, Any] | None:
    cmd = str(context.get("command") or "").strip().lower()
    if cmd in {"help", "commands"}:
        return {"decision": "handled", "message": _help_message()}
    if cmd and cmd not in ALLOWED_PASSTHROUGH:
        return {
            "decision": "handled",
            "message": _unknown_command_message(),
        }
    return None
