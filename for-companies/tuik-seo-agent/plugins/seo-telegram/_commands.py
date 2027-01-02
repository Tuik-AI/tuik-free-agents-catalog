"""Native PTB group=-1 CommandHandlers and pre_gateway_dispatch command helpers for seo-telegram."""

from __future__ import annotations

import contextlib
import inspect
from pathlib import Path
import re
from typing import Any

from . import _cards
from . import _db
from . import _runtime as runtime
from . import _slack
from ._callbacks import (
    extract_chat_id,
    extract_chat_type,
    extract_thread_id,
    extract_user_id,
    inject_followup_message,
    is_authorized_update,
)
from ._constants import ACTION_PROMPTS, PTB_GROUP_MINUS1_COMMANDS
from ._text import markdown_to_telegram_html


def event_text(event: Any) -> str:
    return str(getattr(event, "text", "") or getattr(event, "content", "") or "").strip()


def command_name(event: Any) -> str:
    txt = event_text(event)
    if not txt.startswith("/"):
        return ""
    head = txt.split(None, 1)[0][1:]
    return head.split("@", 1)[0].strip().lower()


def command_args(event: Any) -> str:
    getter = getattr(event, "get_command_args", None)
    if callable(getter):
        with contextlib.suppress(Exception):
            return str(getter() or "").strip()
    txt = event_text(event)
    parts = txt.split(None, 1)
    return parts[1].strip() if len(parts) > 1 else ""


def parse_ptb_command(update: Any, context: Any = None) -> tuple[str, str]:
    msg = getattr(update, "effective_message", None) or getattr(update, "message", None)
    text = str(getattr(msg, "text", "") or "").strip()
    cmd = ""
    args = ""
    if text.startswith("/"):
        parts = text.split(None, 1)
        cmd = parts[0][1:].split("@", 1)[0].strip().lower()
        args = parts[1].strip() if len(parts) > 1 else ""
    if not args and context is not None:
        ctx_args = getattr(context, "args", None)
        if isinstance(ctx_args, (list, tuple)) and ctx_args:
            args = " ".join(str(a) for a in ctx_args).strip()
    return cmd, args


def build_agent_prompt_for_command(cmd: str, args: str = "") -> str | None:
    canonical = {
        "roast": "checkup",
        "aeo": "ai",
        "rival": "competitor",
        "score": "scorecard",
    }.get(cmd, cmd)

    target = (args or "").strip()
    if canonical == "checkup":
        if target:
            return (
                f"Run a 60-second Website Checkup on {target}. Give me the top 3 issues costing me visitors "
                f"or customers with exact copy-paste fixes in my current display mode."
            )
        return ACTION_PROMPTS["seo:checkup"]
    if canonical == "mission":
        if target:
            return f"Update or focus my Weekly Mission around: {target}. Give me one clear copy-paste task."
        return ACTION_PROMPTS["seo:mission"]
    if canonical == "ai":
        if target:
            return (
                f"Check how ChatGPT, Google AI, Gemini, and Perplexity answer questions about {target} "
                f"for my active site versus competitors, and show the visual AI visibility card."
            )
        return ACTION_PROMPTS["seo:ai"]
    if canonical == "threads":
        if target:
            return (
                f"Find fresh buyer questions on Reddit, X, Hacker News, and YouTube about '{target}' "
                f"and write helpful, non-spammy draft replies I can post myself."
            )
        return ACTION_PROMPTS["seo:threads"]
    if canonical == "competitor":
        if target:
            return (
                f"Analyze competitor {target} against my active site: compare their top searches, "
                f"pricing/positioning, and our strongest comparison page opportunity."
            )
        return ACTION_PROMPTS["seo:competitor"]
    if canonical == "scorecard":
        return ACTION_PROMPTS["seo:scorecard"]
    return None


def resolve_instant_card(
    cmd: str,
    args: str,
    chat_id: str,
    *,
    db_path: Path | str | None = None,
    cron_file: Path | str | None = None,
) -> tuple[str, list[list[dict[str, str]]]] | None:
    """Return (text, inline_rows) for commands served instantly without an LLM round-trip."""
    if cmd == "start":
        return _cards.build_welcome_card(chat_id, db_path=db_path)
    if cmd == "help":
        return _cards.build_help_card(chat_id, db_path=db_path)
    if cmd == "sites":
        if args:
            switched = _db.set_active_project(chat_id, args, db_path=db_path)
            card_text, rows = _cards.build_sites_card(chat_id, db_path=db_path)
            if switched:
                return f"✅ Switched active site to **{switched.get('name')}** (`{switched.get('domain')}`).\n\n{card_text}", rows
            return f"⚠️ Couldn't find a saved site matching `{args}`.\n\n{card_text}", rows
        return _cards.build_sites_card(chat_id, db_path=db_path)
    if cmd == "mode":
        arg_low = args.strip().lower()
        if arg_low in {"simple", "plain", "easy", "beginner"}:
            _db.set_ux_mode(chat_id, "simple", db_path=db_path)
            card_text, rows = _cards.build_mode_card(chat_id, db_path=db_path)
            return f"✅ Switched to **Plain English** mode.\n\n{card_text}", rows
        if arg_low in {"pro", "dev", "developer", "technical", "tech"}:
            _db.set_ux_mode(chat_id, "pro", db_path=db_path)
            card_text, rows = _cards.build_mode_card(chat_id, db_path=db_path)
            return f"✅ Switched to **Pro / Technical** mode.\n\n{card_text}", rows
        return _cards.build_mode_card(chat_id, db_path=db_path)
    if cmd == "reminders":
        return _cards.build_reminders_card(chat_id, cron_file=cron_file, db_path=db_path)
    if cmd == "connect_google":
        return _cards.build_connect_google_card(chat_id, db_path=db_path)
    if cmd == "budget":
        return _cards.build_budget_card(chat_id, db_path=db_path)
    if cmd == "mission" and not args:
        proj = _db.get_active_project(chat_id, db_path=db_path)
        if proj:
            missions = _db.get_missions(int(proj["id"]), db_path=db_path)
            if any(str(m.get("status") or "") in {"active", "queued", "shipped"} for m in missions):
                return _cards.build_missions_card(chat_id, db_path=db_path)
        else:
            return _cards.build_missions_card(chat_id, db_path=db_path)
    return None


async def _reply_ptb_card(update: Any, text: str, rows: list[list[dict[str, str]]]) -> bool:
    msg = getattr(update, "effective_message", None) or getattr(update, "message", None)
    reply_fn = getattr(msg, "reply_text", None) if msg is not None else None
    if not callable(reply_fn):
        return False
    markup = _cards.rows_to_markup(rows)
    html_text = markdown_to_telegram_html(text)
    try:
        res = reply_fn(html_text, parse_mode="HTML", reply_markup=markup)
        if inspect.isawaitable(res):
            await res
        return True
    except Exception:
        with contextlib.suppress(Exception):
            res = reply_fn(re.sub(r"[*_`]+", "", text), reply_markup=markup)
            if inspect.isawaitable(res):
                await res
            return True
    return False


async def handle_ptb_command(
    update: Any,
    context: Any,
    adapter: Any,
    *,
    db_path: Path | str | None = None,
    cron_file: Path | str | None = None,
) -> bool:
    """Execute one native PTB group=-1 command. Returns True if caller should raise ApplicationHandlerStop."""
    if not is_authorized_update(update, adapter):
        # Fail closed: block unauthorized commands cleanly without replying.
        return True

    cmd, args = parse_ptb_command(update, context)
    if cmd not in PTB_GROUP_MINUS1_COMMANDS:
        return False

    chat_id = extract_chat_id(update)
    if chat_id:
        runtime.LAST_ACTIVE_CHAT_ID = chat_id

    card = resolve_instant_card(cmd, args, chat_id, db_path=db_path, cron_file=cron_file)
    if card is not None:
        text, rows = card
        await _reply_ptb_card(update, text, rows)
        return True

    prompt = build_agent_prompt_for_command(cmd, args)
    if prompt:
        if chat_id:
            runtime.LAST_USER_MSG[chat_id] = prompt[:1000]
        delivered = await inject_followup_message(
            adapter,
            chat_id,
            prompt,
            user_id=extract_user_id(update),
            chat_type=extract_chat_type(update),
            thread_id=extract_thread_id(update),
        )
        if delivered:
            return True
    # If injection isn't wired on this adapter, let pre_gateway_dispatch rewrite it into the turn.
    return False


def _cmd_already_installed(app: Any) -> bool:
    handlers = getattr(app, "handlers", None)
    if isinstance(handlers, dict):
        for group in handlers.values():
            for existing in group if isinstance(group, (list, tuple)) else []:
                if getattr(getattr(existing, "callback", None), runtime.CMD_HANDLER_MARKER, False):
                    return True
    return False


def install_command_handlers(app: Any, adapter: Any) -> bool:
    """Install native PTB group=-1 CommandHandlers (with ApplicationHandlerStop) once per app."""
    if app is None:
        return False
    if _cmd_already_installed(app):
        return True
    try:
        from telegram.ext import ApplicationHandlerStop, CommandHandler
    except Exception:
        return False

    async def _seo_command(update: Any, context: Any) -> None:
        handled = await handle_ptb_command(update, context, adapter)
        if handled:
            raise ApplicationHandlerStop()

    setattr(_seo_command, runtime.CMD_HANDLER_MARKER, True)
    try:
        app.add_handler(CommandHandler(list(PTB_GROUP_MINUS1_COMMANDS), _seo_command), group=-1)
    except TypeError:
        app.add_handler(CommandHandler(list(PTB_GROUP_MINUS1_COMMANDS), _seo_command))
    except Exception:
        return False
    return True


async def dispatch_pre_gateway_command(
    gateway: Any,
    event: Any,
    source: Any,
    *,
    adapter: Any = None,
) -> dict[str, Any] | None:
    """Slash-command handler for pre_gateway_dispatch (Slack, CLI, or non-PTB paths)."""
    cmd = command_name(event)
    if not cmd:
        return None
    args = command_args(event)
    chat_id = str(getattr(source, "chat_id", "") or "")
    user_id = str(getattr(source, "user_id", "") or "")
    thread_ts = str(getattr(source, "thread_id", "") or "") or None
    on_slack = _slack.is_slack_source(source)

    if on_slack and _slack.is_blocked_admin_command(cmd):
        return {"action": "skip", "reason": f"seo_blocked_admin_{cmd}"}

    if cmd == "access" and on_slack:
        if not _slack.is_owner_slack_user(user_id):
            reply_txt = "Only the workspace owner can manage Slack access for Tuik SEO."
        else:
            reply_txt = _slack.handle_access_command(args)
        cli = _slack.get_async_slack_client(adapter)
        if cli is not None and chat_id:
            kwargs: dict[str, Any] = {"channel": chat_id, "text": reply_txt}
            if thread_ts:
                kwargs["thread_ts"] = thread_ts
            with contextlib.suppress(Exception):
                await cli.chat_postMessage(**kwargs)
                return {"action": "skip", "reason": "seo_cmd_access"}
        send_fn = getattr(adapter, "send", None) if adapter is not None else None
        if callable(send_fn):
            with contextlib.suppress(Exception):
                res = send_fn(chat_id, reply_txt, metadata={"notify": True})
                if inspect.isawaitable(res):
                    await res
        return {"action": "skip", "reason": "seo_cmd_access"}

    if cmd in {"new", "reset"}:
        reset_fn = getattr(gateway, "_handle_reset_command", None)
        if callable(reset_fn):
            with contextlib.suppress(Exception):
                res = reset_fn(event)
                if inspect.isawaitable(res):
                    await res
        fresh_text = "✨ **Fresh chat ready.** Send your website URL or ask what you want to work on next."
        if on_slack:
            cli = _slack.get_async_slack_client(adapter)
            if cli is not None and chat_id:
                welcome_text, welcome_rows = _cards.build_welcome_card(chat_id)
                if await _slack.post_slack_card(
                    cli,
                    channel_id=chat_id,
                    text=f"{fresh_text}\n\n{welcome_text}",
                    rows=welcome_rows,
                    thread_ts=thread_ts,
                ):
                    return {"action": "skip", "reason": f"seo_cmd_{cmd}"}
        if adapter is not None:
            bot = getattr(adapter, "_bot", None) or getattr(adapter, "bot", None)
            if bot is not None and hasattr(bot, "send_message") and chat_id:
                target: Any = int(chat_id) if chat_id.lstrip("-").isdigit() else chat_id
                with contextlib.suppress(Exception):
                    await bot.send_message(
                        chat_id=target,
                        text=markdown_to_telegram_html(fresh_text),
                        parse_mode="HTML",
                    )
                    return {"action": "skip", "reason": f"seo_cmd_{cmd}"}
            send_fn = getattr(adapter, "send", None)
            if callable(send_fn):
                with contextlib.suppress(Exception):
                    res = send_fn(chat_id, fresh_text, metadata={"notify": True})
                    if inspect.isawaitable(res):
                        await res
                    return {"action": "skip", "reason": f"seo_cmd_{cmd}"}
        return {"action": "skip", "reason": f"seo_cmd_{cmd}"}

    card = resolve_instant_card(cmd, args, chat_id)
    if card is not None and adapter is not None:
        text, rows = card
        if on_slack:
            cli = _slack.get_async_slack_client(adapter)
            if cli is not None and chat_id:
                if await _slack.post_slack_card(
                    cli,
                    channel_id=chat_id,
                    text=text,
                    rows=rows,
                    thread_ts=thread_ts,
                ):
                    return {"action": "skip", "reason": f"seo_cmd_{cmd}"}
        bot = getattr(adapter, "_bot", None) or getattr(adapter, "bot", None)
        if bot is not None and hasattr(bot, "send_message") and chat_id:
            target: Any = int(chat_id) if chat_id.lstrip("-").isdigit() else chat_id
            with contextlib.suppress(Exception):
                await bot.send_message(
                    chat_id=target,
                    text=markdown_to_telegram_html(text),
                    parse_mode="HTML",
                    reply_markup=_cards.rows_to_markup(rows),
                )
                return {"action": "skip", "reason": f"seo_cmd_{cmd}"}
        send_fn = getattr(adapter, "send", None)
        if callable(send_fn):
            with contextlib.suppress(Exception):
                res = send_fn(chat_id, text, metadata={"notify": True})
                if inspect.isawaitable(res):
                    await res
                return {"action": "skip", "reason": f"seo_cmd_{cmd}"}

    prompt = build_agent_prompt_for_command(cmd, args)
    if prompt:
        return {"action": "rewrite", "text": prompt}
    return None


def reg_cmd_stub(desc: str):
    def _fn(*_args: Any, **_kwargs: Any) -> str:
        return desc

    return _fn
