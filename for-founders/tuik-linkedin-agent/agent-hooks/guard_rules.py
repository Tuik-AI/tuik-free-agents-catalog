"""Publish-approval, draft-hash, mode, and cron rules shared by the guard and plugins.

``guard-linkedin.py`` runs as a standalone subprocess, so this helper stays inside
``agent-hooks/``. Plugins load the exact same file through ``linkedin-tools/li_rules.py``
so the guard, store, and Telegram layer can never drift apart on approval semantics.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import threading
import time
from typing import Any

MAX_USER_CRONS = 10
SYSTEM_CRON_PREFIX = "linkedin-sys-"
_MODE_ALIASES = {
    "": "draft",
    "draft": "draft",
    "now": "now",
    "live": "now",
    "publish": "now",
    "schedule": "schedule",
    "scheduled": "schedule",
}


def is_system_cron(job: dict[str, Any]) -> bool:
    name = str(job.get("name") or "").strip().lower()
    return bool(job.get("no_agent")) or bool(job.get("script")) or name.startswith(SYSTEM_CRON_PREFIX)


def is_active_cron(job: dict[str, Any]) -> bool:
    return bool(job.get("enabled", True)) and str(job.get("state") or "scheduled") != "paused"


def normalize_mode(mode: str) -> str:
    raw = (mode or "").strip().lower()
    return _MODE_ALIASES.get(raw, raw)


def strip_quote_block(text: str) -> str:
    raw = (text or "").strip()
    if not raw or not raw.lstrip().startswith(">"):
        return raw
    lines = raw.splitlines()
    non_empty = [ln for ln in lines if ln.strip()]
    if non_empty and all(ln.lstrip().startswith(">") for ln in non_empty):
        return "\n".join(re.sub(r"^\s*>\s?", "", ln).rstrip() for ln in lines).strip()
    return raw


def norm_draft_hash(text: str) -> str:
    clean = re.sub(r"\s+", " ", strip_quote_block(text)).strip().lower()
    if not clean:
        return ""
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()[:24]


_TELEGRAM_SESSION_CHAT_RE = re.compile(r":telegram:(?:dm|group|channel|topic|chat):(-?\d+)")


def _default_gate_record(chat_id: str = "") -> dict[str, Any]:
    rec: dict[str, Any] = {
        "current_turn_seq": 0,
        "button_approved": False,
        "source": "",
        "user_message": "",
        "turn_started_at": 0.0,
        "presented_turn_seq": 0,
        "presented_hash": "",
        "presented_at": 0.0,
    }
    if chat_id:
        rec["chat_id"] = chat_id
    return rec


def extract_chat_id(payload: dict[str, Any]) -> str:
    """Extract a Telegram chat_id from a pre_tool_call hook payload if present."""
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
    for candidate in (payload.get("chat_id"), extra.get("chat_id")):
        if candidate is not None and str(candidate).strip():
            return str(candidate).strip()
    session_id = str(payload.get("session_id") or "").strip()
    match = _TELEGRAM_SESSION_CHAT_RE.search(session_id)
    return match.group(1) if match else ""


def approval_gate_path(profile_dir: Path) -> Path:
    return profile_dir / "workspace" / "approval_gate.json"


def approval_gate_lock_path(profile_dir: Path) -> Path:
    return profile_dir / "workspace" / ".approval_gate.lock"


@contextlib.contextmanager
def approval_gate_lock(profile_dir: Path, *, exclusive: bool = True) -> Iterator[None]:
    lock_path = approval_gate_lock_path(profile_dir)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _read_raw_approval_gate(profile_dir: Path) -> dict[str, Any] | None:
    path = approval_gate_path(profile_dir)
    if not path.exists():
        return None
    try:
        gate = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return gate if isinstance(gate, dict) and gate else None


def read_approval_gate(profile_dir: Path, chat_id: str = "") -> dict[str, Any] | None:
    """Return the gate dict (scoped to chat_id when given), or None when missing/corrupt (fail closed)."""
    try:
        with approval_gate_lock(profile_dir, exclusive=False):
            raw = _read_raw_approval_gate(profile_dir)
    except OSError:
        return None
    if raw is None:
        return None
    cid = str(chat_id or "").strip()
    chats = raw.get("chats")
    if not cid:
        if isinstance(chats, dict) and len(chats) > 1:
            return None
        return raw
    if isinstance(chats, dict):
        scoped = chats.get(cid)
        if isinstance(scoped, dict) and scoped:
            return dict(scoped)
        if chats:
            return None
    existing_cid = str(raw.get("chat_id") or "").strip()
    if existing_cid and existing_cid != cid:
        return None
    return raw


def write_private_json(path: Path, payload: dict[str, Any]) -> bool:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, ensure_ascii=False))
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(path)
    except OSError:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        return False
    return True


def mutate_approval_gate(
    profile_dir: Path,
    updater: Callable[[dict[str, Any]], None],
    *,
    chat_id: str = "",
) -> dict[str, Any]:
    """Atomically read-modify-write approval_gate.json under an exclusive flock."""
    cid = str(chat_id or "").strip()
    path = approval_gate_path(profile_dir)
    with approval_gate_lock(profile_dir, exclusive=True):
        raw = _read_raw_approval_gate(profile_dir) or {}
        if cid:
            raw_chats = raw.get("chats")
            chats: dict[str, Any] = dict(raw_chats) if isinstance(raw_chats, dict) else {}
            if isinstance(chats.get(cid), dict):
                rec = {**_default_gate_record(cid), **chats[cid]}
            elif not chats and str(raw.get("chat_id") or "").strip() in ("", cid):
                base = {k: v for k, v in raw.items() if k != "chats"}
                rec = {**_default_gate_record(cid), **base}
            else:
                rec = _default_gate_record(cid)
            updater(rec)
            rec["chat_id"] = cid
            chats[cid] = dict(rec)
            merged = {**rec, "chats": chats}
            write_private_json(path, merged)
            return dict(rec)

        existing_cid = str(raw.get("chat_id") or "").strip()
        raw_chats = raw.get("chats")
        chats_opt = dict(raw_chats) if isinstance(raw_chats, dict) else None
        base = {k: v for k, v in raw.items() if k != "chats"}
        rec = {**_default_gate_record(existing_cid), **base}
        updater(rec)
        if chats_opt is not None:
            if existing_cid:
                chats_opt[existing_cid] = dict(rec)
            merged = {**rec, "chats": chats_opt}
        else:
            merged = dict(rec)
        write_private_json(path, merged)
        return dict(rec)


def _gate_seq(gate: dict[str, Any], key: str) -> int | None:
    try:
        return int(gate.get(key) or 0)
    except (TypeError, ValueError):
        return None


def evaluate_live_approval(gate: dict[str, Any] | None, content: str) -> tuple[bool, str]:
    """A live publish/schedule is allowed only for the exact draft a tapped button presented."""
    if gate is None:
        return False, "missing_approval_gate"
    if gate.get("button_approved") is not True:
        return False, "no_button_approval"
    if str(gate.get("source") or "").strip().lower() != "telegram_button":
        return False, "not_telegram_button"
    current = _gate_seq(gate, "current_turn_seq")
    presented = _gate_seq(gate, "presented_turn_seq")
    if current is None or presented is None or presented <= 0 or current <= presented:
        return False, "wrong_turn"
    presented_hash = str(gate.get("presented_hash") or "").strip()
    if not presented_hash or presented_hash != norm_draft_hash(content):
        return False, "draft_changed"
    return True, ""


def _burn_approval(rec: dict[str, Any]) -> None:
    rec["button_approved"] = False
    rec["source"] = ""
    rec["presented_hash"] = ""
    rec["presented_turn_seq"] = 0


def consume_live_approval(profile_dir: Path, chat_id: str = "") -> bool:
    """Burn the one-shot button approval so a single tap cannot authorize another post."""
    path = approval_gate_path(profile_dir)
    cid = str(chat_id or "").strip()
    try:
        with approval_gate_lock(profile_dir, exclusive=True):
            gate = _read_raw_approval_gate(profile_dir)
            if gate is None:
                return False
            chats = gate.get("chats")
            if cid:
                if isinstance(chats, dict) and isinstance(chats.get(cid), dict):
                    _burn_approval(chats[cid])
                if str(gate.get("chat_id") or "").strip() in ("", cid):
                    _burn_approval(gate)
            else:
                _burn_approval(gate)
                existing_cid = str(gate.get("chat_id") or "").strip()
                if existing_cid and isinstance(chats, dict) and isinstance(chats.get(existing_cid), dict):
                    _burn_approval(chats[existing_cid])
            return write_private_json(path, gate)
    except OSError:
        return False


CONFIRMATION_TTL_S = 600.0
MAX_PENDING_CONFIRMATIONS = 16


def pending_confirmations_path(profile_dir: Path) -> Path:
    return profile_dir / "workspace" / "pending_confirmations.json"


def _pending_confirmations_lock_path(profile_dir: Path) -> Path:
    return profile_dir / "workspace" / ".pending_confirmations.lock"


@contextlib.contextmanager
def _confirmations_lock(profile_dir: Path) -> Iterator[None]:
    lock_path = _pending_confirmations_lock_path(profile_dir)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _prune_confirmations(items: list[Any], now: float) -> list[dict[str, Any]]:
    kept: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        tok = str(item.get("token") or "").strip()
        exp = float(item.get("expires_at") or 0.0)
        if tok and exp > now:
            kept.append(item)
    return kept[-MAX_PENDING_CONFIRMATIONS:]


def _read_confirmations(profile_dir: Path) -> list[dict[str, Any]]:
    path = pending_confirmations_path(profile_dir)
    if not path.exists():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(raw, dict) or not isinstance(raw.get("items"), list):
        return []
    return _prune_confirmations(raw["items"], time.time())


def queue_pending_confirmation(
    profile_dir: Path,
    *,
    kind: str,
    summary: str,
    button_label: str = "",
    args: dict[str, Any] | None = None,
    chat_id: str = "",
    attached: bool = False,
) -> dict[str, Any]:
    """Queue a one-shot destructive action that can execute ONLY via Telegram Approve button."""
    path = pending_confirmations_path(profile_dir)
    norm_cid = str(chat_id or "").strip()
    clean_args = dict(args or {})
    norm_args = json.dumps(clean_args, sort_keys=True, ensure_ascii=False)
    with _confirmations_lock(profile_dir):
        now = time.time()
        items = _read_confirmations(profile_dir)
        for item in reversed(items):
            if (
                item.get("kind") == kind
                and str(item.get("chat_id") or "").strip() == norm_cid
                and json.dumps(item.get("args") or {}, sort_keys=True, ensure_ascii=False) == norm_args
                and (now - float(item.get("created_at") or 0.0)) <= 120.0
            ):
                item["summary"] = str(summary)[:240]
                if button_label:
                    item["button_label"] = str(button_label)[:28]
                item["attached"] = bool(attached)
                item["expires_at"] = now + CONFIRMATION_TTL_S
                write_private_json(path, {"items": items})
                return dict(item)

        entry = {
            "token": secrets.token_hex(6),
            "kind": str(kind),
            "summary": str(summary)[:240],
            "button_label": str(button_label)[:28],
            "args": clean_args,
            "chat_id": norm_cid,
            "created_at": now,
            "expires_at": now + CONFIRMATION_TTL_S,
            "attached": bool(attached),
        }
        items.append(entry)
        write_private_json(path, {"items": _prune_confirmations(items, now)})
        return dict(entry)


def consume_unattached_confirmations(
    profile_dir: Path,
    *,
    chat_id: str = "",
    max_age_s: float = 240.0,
) -> list[dict[str, Any]]:
    """Return newly queued destructive confirmations for this chat and mark them attached."""
    path = pending_confirmations_path(profile_dir)
    req_cid = str(chat_id or "").strip()
    with _confirmations_lock(profile_dir):
        now = time.time()
        items = _read_confirmations(profile_dir)
        fresh: list[dict[str, Any]] = []
        changed = False
        for item in items:
            if item.get("attached") or (now - float(item.get("created_at") or 0.0)) > max_age_s:
                continue
            item_cid = str(item.get("chat_id") or "").strip()
            if req_cid and item_cid and item_cid != req_cid:
                continue
            item["attached"] = True
            fresh.append(dict(item))
            changed = True
        if changed:
            write_private_json(path, {"items": items})
        # Max 2 pairs (2 * 2 = 4 buttons) to respect the hard <= 4 button cap.
        return fresh[-2:]


def pop_pending_confirmation(
    profile_dir: Path,
    token: str,
    *,
    chat_id: str = "",
) -> dict[str, Any] | None:
    """Atomically consume one pending confirmation by callback token."""
    tok = str(token or "").strip()
    if not tok:
        return None
    path = pending_confirmations_path(profile_dir)
    req_cid = str(chat_id or "").strip()
    with _confirmations_lock(profile_dir):
        now = time.time()
        items = _read_confirmations(profile_dir)
        matched: dict[str, Any] | None = None
        remaining: list[dict[str, Any]] = []
        for item in items:
            item_cid = str(item.get("chat_id") or "").strip()
            cid_ok = not (req_cid and item_cid and item_cid != req_cid)
            if (
                matched is None
                and cid_ok
                and str(item.get("token") or "") == tok
                and float(item.get("expires_at") or 0.0) > now
            ):
                matched = dict(item)
                continue
            remaining.append(item)
        if matched is not None:
            write_private_json(path, {"items": remaining})
        return matched
