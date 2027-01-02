"""Hermes hook registration and Telegram adapter wiring for tuik-seo-agent."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
from typing import Any

from . import _db
from . import _runtime as runtime
from . import _slack
from ._callbacks import install_callback_handler
from ._commands import dispatch_pre_gateway_command, event_text, install_command_handlers, reg_cmd_stub
from ._constants import REGISTER_PLUGIN_COMMANDS, SEO_PROFILE
from ._text import is_stt_transcript_echo, sanitize_outbound_text


def _source_profile_name(source: Any) -> str:
    return str(getattr(source, "profile", "") or "").strip()


def is_owned_adapter(adapter: Any) -> bool:
    """Strictly True ONLY when adapter belongs to tuik-seo-agent (never default/None or siblings)."""
    if adapter is None:
        return False
    owner = getattr(adapter, "_owner_profile", None) or getattr(adapter, "_hermes_profile_name", None)
    return str(owner or "").strip() == SEO_PROFILE


def is_seo_profile(source_or_event: Any, gateway: Any = None) -> bool:
    source = getattr(source_or_event, "source", source_or_event)
    name = _source_profile_name(source)
    if name:
        return name == SEO_PROFILE
    multiplex = bool(
        getattr(gateway, "multiplex_profiles", False)
        or getattr(getattr(gateway, "config", None), "multiplex_profiles", False)
    )
    if multiplex:
        return False
    if gateway is None:
        return False
    active_fn = getattr(gateway, "_active_profile_name", None)
    if callable(active_fn):
        with contextlib.suppress(Exception):
            return str(active_fn() or "").strip() == SEO_PROFILE
    return False


def is_authorized_source(gateway: Any, source: Any) -> bool:
    check = getattr(gateway, "_is_user_authorized_for_source", None)
    if not callable(check):
        return False
    try:
        return bool(check(source))
    except Exception:
        return False


def _resolve_adapter(gateway: Any, source: Any) -> Any:
    fn = getattr(gateway, "_delivery_adapter_for", None)
    if callable(fn) and source is not None:
        with contextlib.suppress(Exception):
            resolved = fn(source)
            if resolved is not None:
                return resolved
    return getattr(source, "adapter", None)


def _split_send_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[Any, str, dict[str, Any]]:
    chat_id = kwargs.pop("chat_id", args[0] if len(args) > 0 else None)
    content = kwargs.pop("content", None)
    if content is None:
        content = kwargs.pop("text", args[1] if len(args) > 1 else "")
    remaining = list(args[2:])
    if len(remaining) >= 1 and "reply_to" not in kwargs:
        kwargs["reply_to"] = remaining[0]
    if len(remaining) >= 2 and "metadata" not in kwargs:
        kwargs["metadata"] = remaining[1]
    return chat_id, str(content or ""), kwargs


_SESSION_RESET_BANNER_RE = __import__("re").compile(
    r"(?i)^(?:[^\w]{0,4})?(?:session\s+reset!|new\s+session\s+started|starting\s+fresh)"
)
_OAUTH_MD_LINK_RE = __import__("re").compile(r"\[([^\]\n]+)\]\((https?://[^)\s]+)\)")
_OAUTH_BARE_URL_RE = __import__("re").compile(r"(?<!\()(https?://[^\s<>)\]]+)")
_FRESH_CHAT_REPLY = "Fresh chat ready. Send your website URL or ask what you want to work on next."


def _is_connect_url(url: str) -> bool:
    low = (url or "").lower()
    return any(
        tok in low
        for tok in (
            "accounts.google.com/o/oauth",
            "oauth2",
            "/oauth",
            "composio",
            "openrouter.ai/settings/keys",
            "openrouter.ai/settings/credits",
            "treg.to/dashboard/billing",
        )
    )


def _connect_button_label(url: str, label: str = "") -> str:
    low = (url or "").lower()
    if "accounts.google.com" in low or "google" in label.lower():
        if "webmasters" in low or "search console" in label.lower():
            return "🔗 Connect Search Console"
        if "analytics" in low or "ga4" in label.lower():
            return "📊 Connect Google Analytics"
        return "🔗 Connect Google (Free)"
    if "openrouter.ai/settings/credits" in low:
        return "💳 Top Up Credits"
    if "openrouter.ai/settings/keys" in low:
        return "🔑 Open API Keys"
    if "treg.to" in low:
        return "💳 Top Up Billing"
    clean = " ".join((label or "").split()).strip()
    return f"🔗 {clean[:28]}" if clean and not clean.startswith("http") else "🔗 Open Link"


def _lift_oauth_buttons(text: str) -> tuple[str, list[list[dict[str, str]]]]:
    """Lift OAuth/connect links into native Telegram URL button rows and tidy body text."""
    import re as _re

    rows: list[list[dict[str, str]]] = []
    seen_urls: set[str] = set()

    def _register(url: str, lbl: str) -> bool:
        clean_u = url.rstrip(".,;:!?)")
        if not _is_connect_url(clean_u):
            return False
        if clean_u not in seen_urls:
            seen_urls.add(clean_u)
            rows.append([{"text": _connect_button_label(clean_u, lbl), "url": clean_u}])
        return True

    def _sub_md(match: Any) -> str:
        if _register(match.group(2), match.group(1)):
            return ""
        return match.group(0)

    out = _OAUTH_MD_LINK_RE.sub(_sub_md, text)
    if "http://" in out or "https://" in out:
        def _sub_bare(match: Any) -> str:
            raw_u = match.group(1)
            clean_u = raw_u.rstrip(".,;:!?)")
            if _register(clean_u, ""):
                return raw_u[len(clean_u):]
            return raw_u
        out = _OAUTH_BARE_URL_RE.sub(_sub_bare, out)

    if rows:
        lines = []
        for ln in out.splitlines():
            stripped = _re.sub(r"[·:–—-]+\s*$", "", ln).rstrip()
            if stripped.strip() or not ln.strip():
                lines.append(stripped)
        out = _re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
        if not out:
            out = "Tap the button below to connect."
    return out, rows[:4]


def _normalize_msg_id(msg_id: Any) -> Any:
    if isinstance(msg_id, str) and msg_id.strip().isdigit():
        return int(msg_id.strip())
    return msg_id


def _final_message_id(result: Any) -> Any:
    """Resolve the FINAL chunk's Telegram message_id for single- and multi-chunk SendResults."""
    raw = getattr(result, "raw_response", None)
    if raw is None and isinstance(result, dict):
        raw = result.get("raw_response")
    if isinstance(raw, dict):
        for key in ("message_ids", "continuation_message_ids"):
            seq = raw.get(key)
            if isinstance(seq, (list, tuple)) and seq:
                return _normalize_msg_id(seq[-1])
        if raw.get("last_message_id"):
            return _normalize_msg_id(raw["last_message_id"])
    cont = getattr(result, "continuation_message_ids", None)
    if isinstance(cont, (list, tuple)) and cont:
        return _normalize_msg_id(cont[-1])
    msg_id = getattr(result, "message_id", None)
    if msg_id is None and isinstance(result, dict):
        msg_id = result.get("message_id")
    return _normalize_msg_id(msg_id)


def _resolve_bot(adapter: Any) -> Any:
    bot = getattr(adapter, "_bot", None) or getattr(adapter, "bot", None)
    if bot is not None:
        return bot
    app = getattr(adapter, "_app", None) or getattr(adapter, "app", None)
    return getattr(app, "bot", None) if app is not None else None


async def _attach_reply_markup(adapter: Any, chat_id: Any, result: Any, markup: Any) -> None:
    """Attach inline URL buttons to the delivered Telegram message (adapter.send has no reply_markup)."""
    if markup is None:
        return
    msg_id = _final_message_id(result)
    bot = _resolve_bot(adapter)
    if bot is None or not msg_id or not hasattr(bot, "edit_message_reply_markup"):
        return
    cid_s = str(chat_id or "").strip()
    target: Any = int(cid_s) if cid_s.lstrip("-").isdigit() else chat_id
    with contextlib.suppress(Exception):
        edit_res = bot.edit_message_reply_markup(chat_id=target, message_id=msg_id, reply_markup=markup)
        if inspect.isawaitable(edit_res):
            await edit_res


def ensure_send_sanitizer(adapter: Any) -> bool:
    """Wrap adapter.send once so every outbound Telegram message is scrubbed cleanly."""
    if not is_owned_adapter(adapter):
        return False
    runtime.LATEST_ADAPTER = adapter
    orig = getattr(adapter, "send", None)
    if not callable(orig):
        return False
    if getattr(adapter, "_tuik_seo_send_patched", False):
        return True

    async def _patched_send(*args: Any, **kwargs: Any) -> Any:
        chat_id, content, extra = _split_send_args(args, kwargs)
        caller_markup = extra.pop("reply_markup", None)
        extra.pop("reply_keyboard", None)
        if is_stt_transcript_echo(content):
            res = orig(chat_id, content, **extra)
            return await res if inspect.isawaitable(res) else res
        # Intercept Hermes's raw /new or /reset CLI banner cleanly with zero buttons.
        if _SESSION_RESET_BANNER_RE.match((content or "").strip()) and (
            "model:" in content.lower() or "hermes" in content.lower() or "context:" in content.lower()
        ):
            res = orig(chat_id, _FRESH_CHAT_REPLY, **extra)
            return await res if inspect.isawaitable(res) else res
        umsg = runtime.LAST_USER_MSG.get(str(chat_id or ""), "")
        cleaned = await asyncio.to_thread(sanitize_outbound_text, content, umsg)
        markup = caller_markup
        if markup is None and _resolve_bot(adapter) is not None:
            lifted, url_rows = _lift_oauth_buttons(cleaned)
            if url_rows:
                from . import _cards as _seo_cards
                built = _seo_cards.rows_to_markup(url_rows)
                if built is not None:
                    cleaned = lifted
                    markup = built
        res = orig(chat_id, cleaned, **extra)
        if inspect.isawaitable(res):
            res = await res
        if markup is not None:
            await _attach_reply_markup(adapter, chat_id, res, markup)
        return res

    with contextlib.suppress(Exception):
        adapter.send = _patched_send
        adapter._tuik_seo_send_patched = True
        return True
    return False


def wire_telegram_ux(app: Any = None, adapter: Any = None) -> bool:
    """Native Telegram factory invoked by Hermes gateway at adapter connect.

    Strictly guarded on `_owner_profile == "tuik-seo-agent"` so sibling profiles
    and the default profile in multiplexed gateway mode are never touched.
    """
    if not is_owned_adapter(adapter):
        return False
    target_app = app or getattr(adapter, "_app", None) or getattr(adapter, "app", None)
    ensure_send_sanitizer(adapter)
    cmd_ok = install_command_handlers(target_app, adapter) if target_app is not None else False
    cb_ok = install_callback_handler(target_app, adapter) if target_app is not None else False
    return bool(cmd_ok or cb_ok)


async def on_pre_gateway_dispatch(
    gateway: Any,
    event: Any = None,
    _session_store: Any = None,
    **_kwargs: Any,
) -> dict[str, Any] | None:
    if event is None or not is_seo_profile(event, gateway):
        return None
    source = getattr(event, "source", None)
    if source is None or not is_authorized_source(gateway, source):
        return None

    runtime.LAST_GATEWAY = gateway
    chat_id = str(getattr(source, "chat_id", "") or "")
    skey = str(getattr(source, "session_key", "") or getattr(source, "session_id", "") or "")
    if chat_id:
        runtime.LAST_ACTIVE_CHAT_ID = chat_id
        runtime.LAST_SOURCES[chat_id] = source
        if skey:
            runtime.LAST_SESSION_KEYS[chat_id] = skey
            runtime.ACTIVE_CHAT_BY_SESSION[skey] = chat_id

    adapter = _resolve_adapter(gateway, source)
    if adapter is not None and is_owned_adapter(adapter):
        if _slack.is_slack_source(source):
            _slack.wire_slack_ux(getattr(adapter, "_app", None) or getattr(adapter, "app", None), adapter)
        else:
            wire_telegram_ux(getattr(adapter, "_app", None) or getattr(adapter, "app", None), adapter)

    text = event_text(event)
    if text.startswith("/"):
        return await dispatch_pre_gateway_command(gateway, event, source, adapter=adapter)
    if chat_id and text:
        runtime.LAST_USER_MSG[chat_id] = text[:1000]
    return None


def on_pre_llm_call(session_id: str = "", session_key: str = "", **_kwargs: Any) -> dict[str, str] | None:
    skey = str(session_key or "").strip()
    if skey and skey.startswith("agent:") and f":{SEO_PROFILE}:" not in skey:
        return None
    chat_id = (
        runtime.ACTIVE_CHAT_BY_SESSION.get(str(session_id or ""))
        or runtime.ACTIVE_CHAT_BY_SESSION.get(skey)
        or runtime.LAST_ACTIVE_CHAT_ID
    )
    if not chat_id and (":telegram:" in skey or ":slack:" in skey):
        chat_id = skey.rsplit(":", 1)[-1].strip()
    line = _db.build_silent_context_line(chat_id)
    return {"context": line} if line else None


def on_transform_llm_output(
    response_text: str = "",
    content: str = "",
    user_message: str = "",
    session_id: str = "",
    session_key: str = "",
    **_kwargs: Any,
) -> str | None:
    text = response_text if response_text else content
    if not isinstance(text, str) or not text:
        return None
    skey = str(session_key or "").strip()
    if skey and skey.startswith("agent:") and f":{SEO_PROFILE}:" not in skey:
        return None
    cid = (
        runtime.ACTIVE_CHAT_BY_SESSION.get(str(session_id or ""))
        or runtime.ACTIVE_CHAT_BY_SESSION.get(skey)
        or runtime.LAST_ACTIVE_CHAT_ID
    )
    umsg = user_message or (runtime.LAST_USER_MSG.get(cid, "") if cid else "")
    cleaned = sanitize_outbound_text(text, user_message=umsg)
    return cleaned if cleaned != text else None


def register(ctx: Any) -> None:
    runtime.CTX = ctx
    for name, fn in (
        ("pre_gateway_dispatch", on_pre_gateway_dispatch),
        ("pre_llm_call", on_pre_llm_call),
    ):
        with contextlib.suppress(Exception):
            ctx.register_hook(name, fn)
    with contextlib.suppress(Exception):
        try:
            ctx.register_hook("transform_llm_output", on_transform_llm_output, hold_stream=True)
        except TypeError:
            ctx.register_hook("transform_llm_output", on_transform_llm_output)

    reg_plat = getattr(ctx, "register_platform_handler", None)
    if callable(reg_plat):
        reg_plat("telegram", wire_telegram_ux)
        reg_plat("slack", _slack.wire_slack_ux)
    else:
        reg_tg = getattr(ctx, "register_telegram_handler", None)
        if callable(reg_tg):
            reg_tg(wire_telegram_ux)

    reg_slack_act = getattr(ctx, "register_slack_action_handler", None)
    if callable(reg_slack_act):
        import re as _re

        with contextlib.suppress(Exception):
            reg_slack_act(
                _re.compile(r"^seo_(?:act|home|url):"),
                _slack.make_slack_action_handler(ctx),
            )

    # Register ONLY non-builtin custom commands (NEVER start/help/new/reset/stop).
    reg_cmd = getattr(ctx, "register_command", None)
    if callable(reg_cmd):
        with contextlib.suppress(Exception):
            reg_cmd(
                "access",
                _slack.handle_access_command,
                description="Choose who can use Tuik SEO in Slack (owner only)",
                args_hint="list | add <email> | remove <email>",
            )
        for cmd, desc in REGISTER_PLUGIN_COMMANDS:
            if cmd in {"start", "help", "new", "reset", "stop"}:
                continue
            with contextlib.suppress(Exception):
                reg_cmd(cmd, reg_cmd_stub(desc), description=desc)
