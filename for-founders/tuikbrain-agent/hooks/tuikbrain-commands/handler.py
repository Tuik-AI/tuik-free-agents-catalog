"""Per-profile gateway command hook for tuikbrain-agent."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

COMMAND_MENU: tuple[tuple[str, str], ...] = (
    ("new", "Start a fresh conversation"),
    ("summary", "Daily summary of synced notes, meetings & follow-ups"),
    ("search", "Search notes, meetings, contacts & images"),
    ("loops", "View your open follow-ups and commitments"),
    ("reminders", "View, pause, or remove your personal scheduled reminders (up to 10)"),
    ("revert", "Undo your last save, edit, archive, or follow-up update (alias: /undo)"),
    ("sync", "Sync your connected apps and notes right now"),
    ("customize", "View or customize your brain categories"),
    ("connect", "Connect Granola, Notion, Fireflies, Google, Outlook, Slack & more"),
    ("labels", "View or rename labels on your connected apps & accounts"),
    ("credits", "View daily, weekly, or monthly spend & OpenRouter billing (alias: /billing)"),
    ("keys", "View, add, or update your provider API keys"),
)

HELP_MESSAGE = (
    "🧠 *Tuik Brain Commands*\n\n"
    + "\n".join(f"• /{cmd}: {desc}" for cmd, desc in COMMAND_MENU)
    + "\n\nYou can also message naturally anytime. Send a note, photo, voice note, reminder request, or question."
)

ALLOWED_PASSTHROUGH = {
    *{cmd for cmd, _ in COMMAND_MENU},
    "undo",
    "billing",
    "key",
    "keys",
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
    i18n_path = Path(__file__).resolve().parents[2] / "plugins" / "tuikbrain-telegram" / "_i18n.py"
    if not i18n_path.is_file():
        return None
    try:
        spec = importlib.util.spec_from_file_location("tuikbrain_hook_i18n", i18n_path)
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
    return "That command isn't used here. Send /help to see your Tuik Brain shortcuts."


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
