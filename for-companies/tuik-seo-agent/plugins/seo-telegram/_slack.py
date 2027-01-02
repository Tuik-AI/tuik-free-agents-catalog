"""Native Slack UX for Tuik SEO (Socket Mode App Home, shortcuts, Block Kit cards, and /access)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from . import _cards
from . import _db
from . import _runtime as runtime
from ._constants import ACTION_PROMPTS, PROFILE_DIR

ENV_FILE = PROFILE_DIR / ".env"
_SLACK_ADAPTER_REF: Any = None

_MEMBER_ID_RE = re.compile(r"\b[UW][A-Z0-9]{8,}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_MD_LINK_RE = re.compile(r"\[([^\]\n]+)\]\((https?://[^)\s]+)\)")
_MD_BOLD_RE = re.compile(r"\*\*([^*\n]+)\*\*")

_GLOBAL_SHORTCUT_MAP: dict[str, str] = {
    "seo_shortcut_new": "new_chat",
    "seo_shortcut_checkup": "seo:checkup",
    "seo_shortcut_mission": "seo:mission",
    "seo_shortcut_ai": "seo:ai",
    "seo_shortcut_threads": "seo:threads",
    "seo_shortcut_scorecard": "seo:scorecard",
}

_MESSAGE_SHORTCUT_PROMPTS: dict[str, str] = {
    "seo_msg_checkup": (
        "Run a 60-second Website Checkup on the website or page link in this Slack message. "
        "Give the top 3 issues costing visitors or customers with exact copy-paste fixes."
    ),
    "seo_msg_competitor": (
        "Analyze the competitor mentioned in this Slack message against my active site: "
        "compare their top searches, pricing/positioning, and our strongest comparison page opportunity."
    ),
    "seo_msg_reply": (
        "Draft a helpful, genuine, non-spammy community reply for the buyer question or thread shared "
        "in this Slack message (draft only, never claim to auto-post)."
    ),
}

_BLOCKED_ADMIN_COMMANDS = frozenset({
    "model", "status", "version", "v", "skills", "tools", "toolsets", "config", "usage", "insights",
    "debug", "yolo", "restart", "personality", "provider", "cron", "update", "doctor",
    "memory", "sessions", "session", "resume", "switch", "gateway", "mcp", "plugins", "hooks",
    "prompt", "compose", "export", "import", "compact", "compress", "reload", "reload-mcp",
    "reload-skills", "env", "openrouter-everything", "delegation", "profile", "context", "ctx",
    "whoami", "voice", "reasoning", "fast", "verbose", "footer", "approvals", "approve", "deny",
    "agents", "bg", "btw", "queue", "q", "steer", "s", "goal", "subgoal", "refine", "review",
    "loop", "plan", "moa", "heartbeat", "hb", "proactive", "branch", "fork", "retry", "undo",
    "rewind", "discard", "pause", "mute", "title", "save", "sethome", "set-home", "topic",
    "rollback", "diff", "backup", "snapshot", "snap", "worktree", "handoff", "bundles", "pet",
    "hatch", "generate-pet", "learn", "init", "suggestions", "suggest", "blueprint", "bp",
    "curator", "kanban", "browser", "skin", "statusbar", "sb", "timestamps", "ts", "wake", "busy",
    "autoprune", "platforms", "platform", "login", "topup", "subscription", "upgrade", "palette",
    "copy", "paste", "image", "clear", "redraw", "history", "journey", "learning", "memory-graph",
    "quit", "exit", "codex-runtime", "egress", "focus", "battery", "indicator", "commands",
})


def _env_value(key: str, *, env_file: Path | None = None) -> str:
    path = env_file or ENV_FILE
    if path.is_file():
        with contextlib.suppress(OSError):
            for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                if k.strip() == key:
                    return v.strip().strip("'\"")
    return os.environ.get(key, "").strip()


def _csv(value: str) -> list[str]:
    return [p.strip() for p in (value or "").split(",") if p.strip()]


def is_authorized_slack_user(user_id: str, *, env_file: Path | None = None) -> bool:
    uid = (user_id or "").strip()
    if not uid:
        return False
    allowed = set(_csv(_env_value("SLACK_ALLOWED_USERS", env_file=env_file))) | set(
        _csv(_env_value("SEO_OWNER_IDS", env_file=env_file))
    )
    return uid in allowed


def is_owner_slack_user(user_id: str, *, env_file: Path | None = None) -> bool:
    uid = (user_id or "").strip()
    return bool(uid and uid in set(_csv(_env_value("SEO_OWNER_IDS", env_file=env_file))))


def is_slack_source(source: Any) -> bool:
    if source is None:
        return False
    plat = getattr(source, "platform", "")
    plat_name = str(getattr(plat, "value", plat) or "").strip().lower()
    if plat_name == "slack":
        return True
    skey = str(getattr(source, "session_key", "") or "").lower()
    return ":slack:" in skey


def is_blocked_admin_command(cmd: str) -> bool:
    return (cmd or "").strip().lower() in _BLOCKED_ADMIN_COMMANDS


def markdown_to_slack_mrkdwn(text: str) -> str:
    """Convert Tuik SEO card Markdown (**bold**, [label](url)) into clean Slack mrkdwn."""
    out = _MD_LINK_RE.sub(r"<\2|\1>", text or "")
    out = _MD_BOLD_RE.sub(r"*\1*", out)
    return out


def mrkdwn_section_blocks(text: str, *, chunk_size: int = 2900) -> list[dict[str, Any]]:
    """Split text into valid Slack mrkdwn section blocks under Slack's 3000-char limit."""
    s = markdown_to_slack_mrkdwn(text).strip()
    if not s:
        return []
    blocks: list[dict[str, Any]] = []
    pos = 0
    n = len(s)
    while pos < n and len(blocks) < 40:
        end = min(pos + chunk_size, n)
        if end < n:
            split_at = s.rfind("\n\n", pos, end)
            if split_at <= pos:
                split_at = s.rfind("\n", pos, end)
            if split_at > pos:
                end = split_at
        chunk = s[pos:end].strip()
        if chunk:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
        pos = end
        while pos < n and s[pos] in "\r\n":
            pos += 1
    return blocks


def card_to_slack_blocks(text: str, rows: list[list[dict[str, str]]]) -> list[dict[str, Any]]:
    """Convert a shared (text, inline_rows) SEO card into Slack Block Kit blocks."""
    blocks = mrkdwn_section_blocks(text)
    for row_idx, row in enumerate(rows):
        elements: list[dict[str, Any]] = []
        for btn_idx, btn in enumerate(row[:5]):
            label = str(btn.get("text") or "").strip()[:75]
            cb = str(btn.get("callback_data") or "").strip()
            url = str(btn.get("url") or "").strip()
            if not label:
                continue
            if url:
                elements.append({
                    "type": "button",
                    "text": {"type": "plain_text", "text": label, "emoji": True},
                    "url": url,
                    "action_id": f"seo_url:{row_idx}:{btn_idx}",
                })
            elif cb:
                elements.append({
                    "type": "button",
                    "text": {"type": "plain_text", "text": label, "emoji": True},
                    "action_id": f"seo_act:{cb}",
                    "value": cb,
                })
        if elements:
            blocks.append({"type": "actions", "elements": elements})
    return blocks[:50]


def _write_allowed_users(ids: list[str], *, env_file: Path | None = None) -> None:
    target_env = env_file or ENV_FILE
    joined = ",".join(dict.fromkeys(ids))
    target_env.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target_env.parent / ".env.lock"
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        if fcntl is not None:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            lines = target_env.read_text(encoding="utf-8").splitlines() if target_env.exists() else []
            replaced = False
            new_lines: list[str] = []
            for line in lines:
                if line.lstrip().startswith("SLACK_ALLOWED_USERS="):
                    new_lines.append(f"SLACK_ALLOWED_USERS={joined}")
                    replaced = True
                else:
                    new_lines.append(line)
            if not replaced:
                new_lines.append(f"SLACK_ALLOWED_USERS={joined}")
            fd, tmp_name = tempfile.mkstemp(dir=str(target_env.parent), prefix=".env.", suffix=".tmp")
            tmp_path = Path(tmp_name)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(new_lines) + "\n")
                    fh.flush()
                    with contextlib.suppress(OSError):
                        os.fsync(fh.fileno())
                os.replace(tmp_path, target_env)
            except Exception:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
                raise
        finally:
            if fcntl is not None:
                with contextlib.suppress(OSError):
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    with contextlib.suppress(Exception):
        from hermes_cli.profile_env import invalidate_env_file_cache

        invalidate_env_file_cache(target_env)
    if target_env == ENV_FILE:
        os.environ["SLACK_ALLOWED_USERS"] = joined
        if _SLACK_ADAPTER_REF is not None:
            allow_set = {u.strip() for u in ids if u.strip()}
            for attr in ("allowed_users", "_allowed_users", "allowed_user_ids"):
                if hasattr(_SLACK_ADAPTER_REF, attr):
                    with contextlib.suppress(Exception):
                        setattr(_SLACK_ADAPTER_REF, attr, set(allow_set))
            cfg = getattr(_SLACK_ADAPTER_REF, "config", None) or getattr(_SLACK_ADAPTER_REF, "_config", None)
            extra = getattr(cfg, "extra", None) if cfg is not None else None
            if isinstance(extra, dict):
                extra["allowed_users"] = joined


def _slack_user_id_for_email(email: str, *, env_file: Path | None = None) -> str:
    token = _env_value("SLACK_BOT_TOKEN", env_file=env_file)
    if not token:
        return ""
    url = "https://slack.com/api/users.lookupByEmail?" + urllib.parse.urlencode({"email": email})
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})  # noqa: S310  # nosec B310
    try:
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310  # nosec B310
            data = json.loads(r.read().decode("utf-8"))
        return str((data.get("user") or {}).get("id") or "") if data.get("ok") else ""
    except (urllib.error.URLError, json.JSONDecodeError, OSError):
        return ""


def _parse_targets(raw: str, *, env_file: Path | None = None) -> tuple[list[tuple[str, str]], list[str]]:
    resolved: list[tuple[str, str]] = []
    missing: list[str] = []
    tokens = _MEMBER_ID_RE.findall(raw) + _EMAIL_RE.findall(raw)
    if not tokens:
        return resolved, [raw] if raw.strip() else []
    for tok in dict.fromkeys(tokens):
        if _MEMBER_ID_RE.fullmatch(tok):
            resolved.append((tok, tok))
        else:
            uid = _slack_user_id_for_email(tok, env_file=env_file)
            (resolved.append((uid, tok)) if uid else missing.append(tok))
    return resolved, missing


def handle_access_command(args: str = "", *, env_file: Path | None = None, **_kw: Any) -> str:
    """Owner-only Slack teammate access manager (/access list | add <email> | remove <email>)."""
    parts = (args or "").strip().split(None, 1)
    sub = parts[0].lower() if parts else "list"
    rest = parts[1].strip() if len(parts) > 1 else ""
    owners = set(_csv(_env_value("SEO_OWNER_IDS", env_file=env_file)))
    allowed = _csv(_env_value("SLACK_ALLOWED_USERS", env_file=env_file)) or list(owners)

    if sub in ("list", "who", ""):
        if not allowed:
            return "No Slack teammates are authorized yet. Add your own Slack member ID to allow access."
        lines = [f"• <@{u}>" + (" (owner)" if u in owners else "") for u in allowed]
        return "*People who can use Tuik SEO in Slack:*\n\n" + "\n".join(lines)

    if sub not in ("add", "remove") or not rest:
        return (
            "*Manage Slack access (owner only):*\n\n"
            "• `/access list` View everyone allowed to use Tuik SEO\n"
            "• `/access add name@company.com` Allow a teammate by email or Slack ID\n"
            "• `/access remove name@company.com` Remove a teammate's access"
        )

    found, missing = _parse_targets(rest, env_file=env_file)
    notes: list[str] = []
    if sub == "add":
        added: list[str] = []
        for uid, label in found:
            if uid not in allowed:
                allowed.append(uid)
                added.append(f"<@{uid}>" if uid == label else f"{label} (<@{uid}>)")
        if added:
            _write_allowed_users(allowed, env_file=env_file)
            notes.append(f"✅ Added {', '.join(added)} to Tuik SEO.")
        elif found:
            notes.append("They already have access to Tuik SEO.")
    else:
        removed: list[str] = []
        protected: list[str] = []
        for uid, _ in found:
            if uid in owners:
                protected.append(f"<@{uid}>")
            elif uid in allowed:
                allowed.remove(uid)
                removed.append(f"<@{uid}>")
        if removed:
            _write_allowed_users(allowed, env_file=env_file)
            notes.append(f"🗑 Removed {', '.join(removed)} from Tuik SEO.")
        if protected:
            notes.append(f"Owners ({', '.join(protected)}) cannot be removed.")
        if found and not removed and not protected:
            notes.append("They didn't have access.")

    if missing:
        notes.append(f"⚠️ Couldn't find Slack member(s) for: {', '.join(missing)}.")
    return " ".join(notes)


def get_async_slack_client(adapter: Any = None) -> Any:
    target = adapter or _SLACK_ADAPTER_REF
    if target is not None:
        get_client = getattr(target, "_get_client", None)
        if callable(get_client):
            with contextlib.suppress(Exception):
                return get_client()
        for attr in ("client", "_client"):
            cli = getattr(target, attr, None)
            if cli is not None:
                return cli
    token = _env_value("SLACK_BOT_TOKEN")
    if not token:
        return None
    try:
        from slack_sdk.web.async_client import AsyncWebClient

        return AsyncWebClient(token=token)
    except Exception:
        return None


def build_app_home_view(user_id: str, *, db_path: Path | str | None = None, env_file: Path | None = None) -> dict[str, Any]:
    """Build Tuik SEO's Slack App Home dashboard view."""
    if not is_authorized_slack_user(user_id, env_file=env_file):
        return {
            "type": "home",
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": "🔎 Tuik SEO", "emoji": True}},
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            "Ask your workspace owner to grant you access with `/access add your@email.com` "
                            "to use Tuik SEO in Slack."
                        ),
                    },
                },
            ],
        }

    proj = _db.get_active_project(user_id, db_path=db_path)
    mode = _db.get_ux_mode(user_id, db_path=db_path)
    mode_lbl = "🛠️ Pro / Technical" if mode == "pro" else "🗣️ Plain English"

    if proj:
        score = _db.get_latest_score(int(proj["id"]), db_path=db_path)
        streak = int(proj.get("streak_weeks") or 0)
        score_txt = f" · Score *{int(score['total_score'])}/100*" if score and score.get("total_score") is not None else ""
        streak_txt = f" · 🔥 {streak}w streak" if streak > 0 else ""
        status_line = f"🌐 *Active site:* *{proj.get('name')}* (`{proj.get('domain')}`){score_txt}{streak_txt}\n🗣️ *Style:* {mode_lbl}"
    else:
        status_line = (
            f"🌐 *Active site:* None tracked yet\n🗣️ *Style:* {mode_lbl}\n\n"
            "Send your website link in *Messages* to run your first 60-second Website Checkup."
        )

    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": "🔎 Tuik SEO: Website Growth Partner", "emoji": True}},
        {"type": "section", "text": {"type": "mrkdwn", "text": status_line}},
        {"type": "divider"},
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "🔎 60s Checkup", "emoji": True},
                    "style": "primary",
                    "action_id": "seo_home:seo:checkup",
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "🎯 Weekly Mission", "emoji": True},
                    "action_id": "seo_home:seo:mission",
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "🤖 AI Search Check", "emoji": True},
                    "action_id": "seo_home:seo:ai",
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "💬 Buyer Threads", "emoji": True},
                    "action_id": "seo_home:seo:threads",
                },
            ],
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "📊 Growth Scorecard", "emoji": True},
                    "action_id": "seo_home:seo:scorecard",
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "🔗 Free Google Data", "emoji": True},
                    "action_id": "seo_home:seo:connect_google",
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "🛠️ Pro Mode" if mode == "simple" else "🗣️ Plain English", "emoji": True},
                    "action_id": f"seo_home:mode:{'pro' if mode == 'simple' else 'simple'}",
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "🔄 Refresh", "emoji": True},
                    "action_id": "seo_home:refresh",
                },
            ],
        },
    ]

    if is_owner_slack_user(user_id, env_file=env_file):
        owners = set(_csv(_env_value("SEO_OWNER_IDS", env_file=env_file)))
        allowed = list(dict.fromkeys([*_csv(_env_value("SEO_OWNER_IDS", env_file=env_file)), *_csv(_env_value("SLACK_ALLOWED_USERS", env_file=env_file))]))
        blocks.append({"type": "divider"})
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*Team Access ({len(allowed)} member{'s' if len(allowed) != 1 else ''})*"},
            "accessory": {
                "type": "button",
                "text": {"type": "plain_text", "text": "➕ Add Teammate", "emoji": True},
                "action_id": "seo_home:add_teammate",
            },
        })
        for member_id in allowed[:10]:
            is_own = member_id in owners
            row_blk: dict[str, Any] = {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"• <@{member_id}>" + (" *(owner)*" if is_own else "")},
            }
            if not is_own:
                row_blk["accessory"] = {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Remove", "emoji": True},
                    "action_id": f"seo_home:remove:{member_id}",
                }
            blocks.append(row_blk)

    return {"type": "home", "blocks": blocks[:100]}


def build_add_teammate_modal() -> dict[str, Any]:
    return {
        "type": "modal",
        "callback_id": "seo_modal_add_teammate",
        "title": {"type": "plain_text", "text": "Add Teammate"},
        "submit": {"type": "plain_text", "text": "Add"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [
            {
                "type": "input",
                "block_id": "seo_user_pick",
                "label": {"type": "plain_text", "text": "Choose a Slack teammate"},
                "element": {
                    "type": "users_select",
                    "action_id": "selected_user",
                    "placeholder": {"type": "plain_text", "text": "Select a person"},
                },
            }
        ],
    }


def inject_slack_prompt(
    ctx: Any,
    *,
    user_id: str,
    channel_id: str,
    prompt: str,
    thread_ts: str | None = None,
    team_id: str = "",
    chat_type: str = "dm",
) -> bool:
    if not ctx or not hasattr(ctx, "inject_message") or not channel_id or not prompt:
        return False
    runtime.LAST_USER_MSG[channel_id] = prompt[:1000]
    origin: dict[str, Any] = {
        "platform": "slack",
        "chat_id": channel_id,
        "chat_type": chat_type,
        "user_id": user_id,
    }
    if thread_ts:
        origin["thread_id"] = thread_ts
    if team_id:
        origin["scope_id"] = team_id
    with contextlib.suppress(Exception):
        return bool(ctx.inject_message(prompt, role="user", origin=origin))
    return False


async def post_slack_card(
    client: Any,
    *,
    channel_id: str,
    text: str,
    rows: list[list[dict[str, str]]],
    thread_ts: str | None = None,
) -> bool:
    if not client or not channel_id:
        return False
    blocks = card_to_slack_blocks(text, rows)
    fallback = markdown_to_slack_mrkdwn(text)
    kwargs: dict[str, Any] = {"channel": channel_id, "text": fallback[:3000], "blocks": blocks}
    if thread_ts:
        kwargs["thread_ts"] = thread_ts
    with contextlib.suppress(Exception):
        await client.chat_postMessage(**kwargs)
        return True
    return False


async def _update_slack_card(
    client: Any,
    *,
    channel_id: str,
    message_ts: str,
    text: str,
    rows: list[list[dict[str, str]]],
) -> bool:
    if not client or not channel_id or not message_ts:
        return False
    blocks = card_to_slack_blocks(text, rows)
    fallback = markdown_to_slack_mrkdwn(text)
    with contextlib.suppress(Exception):
        await client.chat_update(channel=channel_id, ts=message_ts, text=fallback[:3000], blocks=blocks)
        return True
    return False


def _extract_action_context(body: dict[str, Any]) -> tuple[str, str, str | None, str, str]:
    user_id = str(((body.get("user") or {}).get("id")) or "").strip()
    channel_id = str(
        ((body.get("channel") or {}).get("id"))
        or ((body.get("container") or {}).get("channel_id"))
        or ""
    ).strip()
    msg = body.get("message") or {}
    msg_ts = str(msg.get("ts") or ((body.get("container") or {}).get("message_ts")) or "").strip()
    thread_ts = msg.get("thread_ts") or ((body.get("container") or {}).get("thread_ts")) or None
    team_id = str(((body.get("team") or {}).get("id")) or ((body.get("user") or {}).get("team_id")) or "").strip()
    return user_id, channel_id, (str(thread_ts) if thread_ts else None), team_id, msg_ts


def _prompt_for_callback_data(cb: str) -> str | None:
    if cb in ACTION_PROMPTS:
        return ACTION_PROMPTS[cb]
    if cb.startswith("seo:verify:"):
        mid = cb.split(":", 2)[2].strip()
        return (
            f"Verify mission #{mid} live on my website right now via live page verification, "
            "log the verified win if the fix is live, and show my updated Growth Score."
        )
    return None


def make_slack_action_handler(ctx: Any):
    """Build the Slack interactive button callback handler for seo_home:* and seo_act:*."""

    async def _on_seo_slack_action(ack, body, action) -> None:
        await ack()
        user_id, channel_id, thread_ts, team_id, msg_ts = _extract_action_context(body or {})
        if not is_authorized_slack_user(user_id):
            return
        action_id = str((action or {}).get("action_id") or "")
        if action_id.startswith("seo_url:"):
            return
        trigger_id = str((body or {}).get("trigger_id") or "")
        client = get_async_slack_client()

        if action_id.startswith("seo_home:"):
            sub = action_id.split(":", 1)[1]
            if sub == "refresh" and client:
                with contextlib.suppress(Exception):
                    await client.views_publish(user_id=user_id, view=build_app_home_view(user_id))
                return
            if sub.startswith("mode:"):
                new_mode = sub.split(":", 1)[1]
                _db.set_ux_mode(user_id, new_mode)
                if client:
                    with contextlib.suppress(Exception):
                        await client.views_publish(user_id=user_id, view=build_app_home_view(user_id))
                return
            if sub == "add_teammate" and is_owner_slack_user(user_id) and trigger_id and client:
                with contextlib.suppress(Exception):
                    await client.views_open(trigger_id=trigger_id, view=build_add_teammate_modal())
                return
            if sub.startswith("remove:") and is_owner_slack_user(user_id):
                target_uid = sub.split(":", 1)[1]
                if target_uid:
                    handle_access_command(f"remove {target_uid}")
                    if client:
                        with contextlib.suppress(Exception):
                            await client.views_publish(user_id=user_id, view=build_app_home_view(user_id))
                return
            prompt = _prompt_for_callback_data(sub)
            if prompt and client:
                with contextlib.suppress(Exception):
                    opened = await client.conversations_open(users=user_id)
                    dm_channel = str(((opened or {}).get("channel") or {}).get("id") or "")
                    if dm_channel:
                        inject_slack_prompt(
                            ctx,
                            user_id=user_id,
                            channel_id=dm_channel,
                            prompt=prompt,
                            team_id=team_id,
                            chat_type="dm",
                        )
            return

        if action_id.startswith("seo_act:") and channel_id:
            cb = str((action or {}).get("value") or action_id.split(":", 1)[1]).strip()
            chat_scope = channel_id

            if cb.startswith("seo:mode:"):
                new_mode = cb.split(":", 2)[2]
                _db.set_ux_mode(chat_scope, new_mode)
                _db.set_ux_mode(user_id, new_mode)
                text, rows = _cards.build_mode_card(chat_scope)
                await _update_slack_card(client, channel_id=channel_id, message_ts=msg_ts, text=text, rows=rows)
                return

            if cb.startswith("seo:site:"):
                pid_raw = cb.split(":", 2)[2]
                _db.set_active_project(chat_scope, pid_raw)
                _db.set_active_project(user_id, pid_raw)
                text, rows = _cards.build_sites_card(chat_scope)
                await _update_slack_card(client, channel_id=channel_id, message_ts=msg_ts, text=text, rows=rows)
                return

            if cb.startswith(("rem_pause:", "rem_resume:", "rem_del:")):
                verb, job_id = cb.split(":", 1)
                if verb == "rem_pause":
                    _db.mutate_user_reminder("pause", job_id)
                elif verb == "rem_resume":
                    _db.mutate_user_reminder("resume", job_id)
                else:
                    _db.mutate_user_reminder("delete", job_id)
                text, rows = _cards.build_reminders_card(chat_scope)
                await _update_slack_card(client, channel_id=channel_id, message_ts=msg_ts, text=text, rows=rows)
                return

            prompt = _prompt_for_callback_data(cb)
            if prompt:
                inject_slack_prompt(
                    ctx,
                    user_id=user_id,
                    channel_id=channel_id,
                    prompt=prompt,
                    thread_ts=thread_ts,
                    team_id=team_id,
                    chat_type="dm" if channel_id.startswith("D") else "group",
                )

    return _on_seo_slack_action


def wire_slack_ux(app: Any = None, adapter: Any = None) -> bool:
    """Wire Slack App Home, global/message shortcuts, Add Teammate modal, and outbound sanitizer."""
    global _SLACK_ADAPTER_REF
    from ._hooks import ensure_send_sanitizer, is_owned_adapter

    if adapter is not None:
        if not is_owned_adapter(adapter):
            return False
        _SLACK_ADAPTER_REF = adapter
        ensure_send_sanitizer(adapter)

    if app is None or getattr(app, "_tuik_seo_slack_wired", False):
        return bool(adapter is not None)
    app._tuik_seo_slack_wired = True

    async def _publish_home(user_id: str, client: Any = None) -> None:
        if not user_id:
            return
        cli = client or getattr(app, "client", None) or get_async_slack_client(adapter)
        if cli is None:
            return
        with contextlib.suppress(Exception):
            await cli.views_publish(user_id=user_id, view=build_app_home_view(user_id))

    if callable(getattr(app, "middleware", None)):
        @app.middleware
        async def _seo_app_home_middleware(body: dict[str, Any], next):  # noqa: A002
            ev = (body or {}).get("event") or {}
            if ev.get("type") == "app_home_opened" and ev.get("tab") == "home":
                await _publish_home(str(ev.get("user") or ev.get("user_id") or "").strip())
            return await next()

    if callable(getattr(app, "shortcut", None)):
        for sc_id, mapped in _GLOBAL_SHORTCUT_MAP.items():
            def _make_global_sc(action_key: str):
                async def _on_global_sc(ack, body, client):
                    await ack()
                    uid = str(((body or {}).get("user") or {}).get("id") or "")
                    team_id = str(((body or {}).get("team") or {}).get("id") or "")
                    if not is_authorized_slack_user(uid):
                        return
                    with contextlib.suppress(Exception):
                        opened = await client.conversations_open(users=uid)
                        dm_ch = str(((opened or {}).get("channel") or {}).get("id") or "")
                        if not dm_ch:
                            return
                        if action_key == "new_chat":
                            text, rows = _cards.build_welcome_card(dm_ch)
                            await post_slack_card(client, channel_id=dm_ch, text=text, rows=rows)
                            return
                        prompt = _prompt_for_callback_data(action_key)
                        if prompt:
                            inject_slack_prompt(
                                runtime.CTX,
                                user_id=uid,
                                channel_id=dm_ch,
                                prompt=prompt,
                                team_id=team_id,
                                chat_type="dm",
                            )
                return _on_global_sc

            app.shortcut(sc_id)(_make_global_sc(mapped))

        for msg_sc_id, instruction in _MESSAGE_SHORTCUT_PROMPTS.items():
            def _make_msg_sc(instr: str):
                async def _on_msg_sc(ack, body, client):
                    await ack()
                    uid = str(((body or {}).get("user") or {}).get("id") or "")
                    team_id = str(((body or {}).get("team") or {}).get("id") or "")
                    if not is_authorized_slack_user(uid):
                        return
                    ch_id = str(((body or {}).get("channel") or {}).get("id") or "")
                    msg_data = (body or {}).get("message") or {}
                    msg_ts = str(msg_data.get("ts") or "")
                    thread_ts = str(msg_data.get("thread_ts") or msg_ts or "") or None
                    msg_text = str(msg_data.get("text") or "").strip()
                    author_id = str(msg_data.get("user") or "")
                    who = f"from <@{author_id}>" if author_id else ""
                    quoted = msg_text[:1200] if msg_text else "(no text)"
                    full_prompt = f"{instr}\n\nSlack message {who}:\n>>> {quoted}"
                    target_ch = ch_id
                    target_thread = thread_ts
                    if not target_ch:
                        with contextlib.suppress(Exception):
                            opened = await client.conversations_open(users=uid)
                            target_ch = str(((opened or {}).get("channel") or {}).get("id") or "")
                            target_thread = None
                    if target_ch:
                        inject_slack_prompt(
                            runtime.CTX,
                            user_id=uid,
                            channel_id=target_ch,
                            prompt=full_prompt,
                            thread_ts=target_thread,
                            team_id=team_id,
                            chat_type="dm" if target_ch.startswith("D") else "group",
                        )
                return _on_msg_sc

            app.shortcut(msg_sc_id)(_make_msg_sc(instruction))

    if callable(getattr(app, "view", None)):
        @app.view("seo_modal_add_teammate")
        async def _on_modal_add_teammate(ack, body, view, client):
            await ack()
            uid = str((body.get("user") or {}).get("id") or "")
            if not is_owner_slack_user(uid):
                return
            values = (view.get("state") or {}).get("values") or {}
            selected = str(((values.get("seo_user_pick") or {}).get("selected_user") or {}).get("selected_user") or "").strip()
            if selected:
                msg = handle_access_command(f"add {selected}")
                await _publish_home(uid, client=client)
                with contextlib.suppress(Exception):
                    opened = await client.conversations_open(users=uid)
                    dm_id = str(((opened or {}).get("channel") or {}).get("id") or "")
                    if dm_id:
                        await client.chat_postMessage(channel=dm_id, text=msg)

    return True
