"""Per-profile gateway command hook for linkedin-agent.

Replaces /help and /commands with a clean LinkedIn guide and blocks internal
Hermes framework slash commands from ever surfacing in end-user chats.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from typing import Any

HELP_MESSAGE = (
    "✍️ **LinkedIn Agent Commands**\n\n"
    "• /new: Start a fresh conversation\n"
    "• /style: View or update your writing style (up to 4 example posts/articles)\n"
    "• /ideas: Brainstorm 3 fresh post hooks in your voice\n"
    "• /drafts: View saved drafts & scheduled LinkedIn posts\n"
    "• /connect: Link your LinkedIn account for 1-tap publishing\n"
    "• /reminders: Manage your posting reminders (up to 10 active)\n"
    "• /credits: View daily, weekly, or monthly spend & credits\n"
    "• /keys: View, add, or update your provider API keys\n\n"
    "Or just chat naturally: paste a rough thought, drop a LinkedIn URL, or ask for a post."
)

ALLOWED_PASSTHROUGH = {
    "new",
    "reset",
    "stop",
    "start",
    "style",
    "drafts",
    "connect",
    "ideas",
    "reminders",
    "credits",
    "billing",
    "keys",
    "key",
    "apikey",
    "apikeys",
}

_I18N_MOD: Any | None = None
_I18N_LOADED = False


def _load_i18n() -> Any | None:
    global _I18N_MOD, _I18N_LOADED
    if _I18N_LOADED:
        return _I18N_MOD
    _I18N_LOADED = True
    plugin_dir = Path(__file__).resolve().parents[2] / "plugins" / "linkedin-telegram"
    i18n_path = plugin_dir / "li_i18n.py"
    if not i18n_path.is_file():
        return None
    try:
        if str(plugin_dir) not in sys.path:
            sys.path.insert(0, str(plugin_dir))
        spec = importlib.util.spec_from_file_location("linkedin_hook_i18n", i18n_path)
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
        txt = mod.t("help")
        if txt:
            return txt
    return HELP_MESSAGE


def _unknown_command_message() -> str:
    mod = _load_i18n()
    if mod is not None:
        txt = mod.t("unknown_command")
        if txt:
            return txt
    return "That command isn't used here. Send /help to see your LinkedIn commands."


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
