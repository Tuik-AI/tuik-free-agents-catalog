"""Atomic JSON storage for family context, daily logs, and cron helpers (zero shell/FS exposure)."""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any
import uuid

PROFILE_DIR = Path(__file__).resolve().parents[2]
WORKSPACE_DIR = PROFILE_DIR / "workspace"
FAMILY_STATE_FILE = WORKSPACE_DIR / "family_state.json"
FAMILY_LOGS_FILE = WORKSPACE_DIR / "family_logs.json"

MAX_CHILDREN = 10
MAX_NOTES = 40
MAX_LOG_ENTRIES = 500
MAX_USER_CRONS = 10

VALID_PARENT_ROLES = frozenset({"mom", "dad", "parent", ""})
VALID_LOG_CATEGORIES = frozenset({
    "feed",
    "sleep",
    "diaper",
    "solids",
    "symptom",
    "milestone",
    "handoff",
    "visit_prep",
    "note",
})

_SECRET_SCRUB_RE = re.compile(
    r"(?:sk-or-v1-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|"
    r"\b\d{8,12}:AA[A-Za-z0-9_-]{20,}\b|Bearer\s+[A-Za-z0-9._-]{20,})"
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def get_env_var(name: str, default: str = "") -> str:
    """Resolve an env var safely in both standalone and multiplexed Hermes gateway runs."""
    multiplex = False
    try:
        from agent.secret_scope import current_secret_scope, is_multiplex_active

        multiplex = is_multiplex_active()
        scope = current_secret_scope()
        if scope:
            scoped = str(scope.get(name) or "").strip()
            if scoped:
                return scoped
    except Exception:
        multiplex = False

    env_file = PROFILE_DIR / ".env"
    with contextlib.suppress(OSError):
        if env_file.is_file():
            for raw in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                if k.strip() == name:
                    val = v.strip().strip("\"'")
                    if val:
                        return val
    if not multiplex:
        val = os.environ.get(name, "").strip()
        if val:
            return val
    return default


def scrub_payload(value: Any) -> Any:
    if isinstance(value, str):
        return _SECRET_SCRUB_RE.sub("«redacted-secret»", value)
    if isinstance(value, list):
        return [scrub_payload(item) for item in value]
    if isinstance(value, dict):
        return {k: scrub_payload(v) for k, v in value.items()}
    return value


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(scrub_payload(data), fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp_path, path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def load_cron_jobs(path: Path) -> list[dict[str, Any]] | None:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("jobs"), list):
        return None
    return [job for job in data["jobs"] if isinstance(job, dict)]


def _default_family_state() -> dict[str, Any]:
    return {
        "parent": {
            "name": "",
            "role": "",
            "language": "",
            "timezone": "UTC",
            "expecting": False,
            "due_date": "",
            "household": "",
            "goal": "",
        },
        "children": [],
        "notes": [],
        "updated_at": "",
    }


def load_family_state(path: Path | None = None) -> dict[str, Any]:
    target = path or FAMILY_STATE_FILE
    if not target.exists():
        return _default_family_state()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return _default_family_state()
    if not isinstance(raw, dict):
        return _default_family_state()
    base = _default_family_state()
    if isinstance(raw.get("parent"), dict):
        base["parent"].update({k: v for k, v in raw["parent"].items() if k in base["parent"]})
    if isinstance(raw.get("children"), list):
        base["children"] = [c for c in raw["children"] if isinstance(c, dict)]
    if isinstance(raw.get("notes"), list):
        base["notes"] = [n for n in raw["notes"] if isinstance(n, dict)]
    base["updated_at"] = str(raw.get("updated_at") or "")
    return base


def save_family_state(state: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    state["updated_at"] = _now_iso()
    atomic_write_json(path or FAMILY_STATE_FILE, state)
    return state


def _clean_str(val: Any, limit: int = 240) -> str:
    return re.sub(r"\s+", " ", str(val or "")).strip()[:limit]


def _clean_str_list(val: Any, *, max_items: int = 20, item_limit: int = 80) -> list[str]:
    if isinstance(val, str):
        items = [part.strip() for part in val.split(",") if part.strip()]
    elif isinstance(val, list):
        items = [_clean_str(item, item_limit) for item in val if _clean_str(item, item_limit)]
    else:
        return []
    deduped: list[str] = []
    seen: set[str] = set()
    for item in items:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            deduped.append(item[:item_limit])
        if len(deduped) >= max_items:
            break
    return deduped


_PARENT_STR_FIELDS: tuple[tuple[str, str, int], ...] = (
    ("parent_name", "name", 80),
    ("language", "language", 40),
    ("due_date", "due_date", 32),
    ("household", "household", 240),
    ("goal", "goal", 240),
)

_CHILD_STR_FIELDS: tuple[tuple[str, int], ...] = (
    ("age", 60),
    ("birth_date", 32),
    ("feeding_type", 40),
    ("sleep_notes", 300),
    ("soothe_notes", 300),
    ("routines", 300),
    ("notes", 360),
)


def update_parent_info(args: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    state = load_family_state(path)
    parent = state["parent"]
    if args.get("parent_role") is not None:
        role = _clean_str(args["parent_role"], 20).lower()
        if role not in VALID_PARENT_ROLES:
            return {"ok": False, "message": "parent_role must be 'mom', 'dad', or 'parent'."}
        parent["role"] = role
    for src_key, dst_key, limit in _PARENT_STR_FIELDS:
        if args.get(src_key) is not None:
            parent[dst_key] = _clean_str(args[src_key], limit)
    if args.get("timezone") is not None:
        parent["timezone"] = _clean_str(args["timezone"], 64) or "UTC"
    if args.get("expecting") is not None:
        parent["expecting"] = bool(args["expecting"])
    save_family_state(state, path)
    return {"ok": True, "family": state}


def upsert_child(args: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    state = load_family_state(path)
    name = _clean_str(args.get("child_name") or args.get("name"), 80)
    if not name:
        return {"ok": False, "message": "Provide child_name to save a child profile."}

    children: list[dict[str, Any]] = state["children"]
    existing = next((c for c in children if str(c.get("name", "")).strip().lower() == name.lower()), None)
    if existing is None:
        if len(children) >= MAX_CHILDREN:
            return {"ok": False, "message": f"Maximum of {MAX_CHILDREN} child profiles reached."}
        existing = {
            "name": name,
            "age": "",
            "birth_date": "",
            "feeding_type": "",
            "allergies": [],
            "sleep_notes": "",
            "soothe_notes": "",
            "routines": "",
            "notes": "",
            "updated_at": _now_iso(),
        }
        children.append(existing)

    for key, limit in _CHILD_STR_FIELDS:
        if args.get(key) is not None:
            existing[key] = _clean_str(args[key], limit)
    if args.get("allergies") is not None:
        existing["allergies"] = _clean_str_list(args["allergies"])
    existing["updated_at"] = _now_iso()

    save_family_state(state, path)
    return {"ok": True, "child": existing, "family": state}


def remove_child(child_name: str, *, confirmed: bool = False, path: Path | None = None) -> dict[str, Any]:
    if not confirmed:
        return {
            "ok": False,
            "message": "Ask the parent first and pass confirmed=true after they explicitly confirm.",
        }
    target = _clean_str(child_name, 80).lower()
    if not target:
        return {"ok": False, "message": "Specify which child profile to remove."}
    state = load_family_state(path)
    before = len(state["children"])
    state["children"] = [c for c in state["children"] if str(c.get("name", "")).strip().lower() != target]
    if len(state["children"]) == before:
        return {"ok": False, "message": f"No saved child profile named '{child_name}'."}
    save_family_state(state, path)
    return {"ok": True, "removed": child_name, "family": state}


def add_family_note(text: str, topic: str = "general", path: Path | None = None) -> dict[str, Any]:
    clean = _clean_str(text, 360)
    if not clean:
        return {"ok": False, "message": "Provide note text to remember."}
    state = load_family_state(path)
    entry = {
        "id": uuid.uuid4().hex[:8],
        "topic": _clean_str(topic, 40) or "general",
        "text": clean,
        "created_at": _now_iso(),
    }
    state["notes"].append(entry)
    if len(state["notes"]) > MAX_NOTES:
        state["notes"] = state["notes"][-MAX_NOTES:]
    save_family_state(state, path)
    return {"ok": True, "note": entry, "family": state}


def forget_family_note(query: str, path: Path | None = None) -> dict[str, Any]:
    needle = _clean_str(query, 120).lower()
    if not needle:
        return {"ok": False, "message": "Specify which note id or text to forget."}
    state = load_family_state(path)
    kept = []
    removed = 0
    for note in state["notes"]:
        nid = str(note.get("id", "")).lower()
        ntxt = str(note.get("text", "")).lower()
        if nid == needle or needle in ntxt:
            removed += 1
            continue
        kept.append(note)
    state["notes"] = kept
    if removed:
        save_family_state(state, path)
    return {"ok": removed > 0, "removed_count": removed, "family": state}


def reset_family(*, confirmed: bool = False, path: Path | None = None) -> dict[str, Any]:
    if not confirmed:
        return {
            "ok": False,
            "message": "Ask the parent first and pass confirmed=true after they explicitly confirm clearing family notes.",
        }
    fresh = _default_family_state()
    save_family_state(fresh, path)
    return {"ok": True, "family": fresh}


# ── Daily Baby & Family Logs ──────────────────────────────────────────────────

def load_daily_logs(path: Path | None = None) -> list[dict[str, Any]]:
    target = path or FAMILY_LOGS_FILE
    if not target.exists():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return []
    entries = data.get("entries", []) if isinstance(data, dict) else []
    return [e for e in entries if isinstance(e, dict)]


def save_daily_logs(entries: list[dict[str, Any]], path: Path | None = None) -> None:
    atomic_write_json(path or FAMILY_LOGS_FILE, {"entries": entries[-MAX_LOG_ENTRIES:]})


def add_log_entry(
    *,
    category: str,
    summary: str,
    child_name: str = "",
    happened_at: str = "",
    details: str = "",
    path: Path | None = None,
) -> dict[str, Any]:
    cat = _clean_str(category, 32).lower() or "note"
    if cat not in VALID_LOG_CATEGORIES:
        return {
            "ok": False,
            "message": f"category must be one of: {', '.join(sorted(VALID_LOG_CATEGORIES))}.",
        }
    clean_summary = _clean_str(summary, 320)
    if not clean_summary:
        return {"ok": False, "message": "Provide a short summary for the log entry."}
    entries = load_daily_logs(path)
    entry = {
        "id": uuid.uuid4().hex[:8],
        "category": cat,
        "child_name": _clean_str(child_name, 80),
        "summary": clean_summary,
        "details": _clean_str(details, 400),
        "happened_at": _clean_str(happened_at, 40) or _now_iso(),
        "logged_at": _now_iso(),
    }
    entries.append(entry)
    save_daily_logs(entries, path)
    return {"ok": True, "entry": entry, "total_entries": min(len(entries), MAX_LOG_ENTRIES)}


def query_daily_logs(
    *,
    child_name: str = "",
    category: str = "",
    limit: int = 20,
    path: Path | None = None,
) -> list[dict[str, Any]]:
    entries = load_daily_logs(path)
    child_needle = _clean_str(child_name, 80).lower()
    cat_needle = _clean_str(category, 32).lower()
    filtered = [
        e
        for e in entries
        if (not child_needle or str(e.get("child_name", "")).lower() == child_needle)
        and (not cat_needle or str(e.get("category", "")).lower() == cat_needle)
    ]
    bounded = max(1, min(int(limit or 20), 50))
    return list(reversed(filtered[-bounded:]))


def delete_log_entry(entry_id: str, path: Path | None = None) -> dict[str, Any]:
    target = _clean_str(entry_id, 32).lower()
    if not target:
        return {"ok": False, "message": "Provide entry_id to remove."}
    entries = load_daily_logs(path)
    kept = [e for e in entries if str(e.get("id", "")).lower() != target]
    if len(kept) == len(entries):
        return {"ok": False, "message": f"No log entry with id '{entry_id}'."}
    save_daily_logs(kept, path)
    return {"ok": True, "removed_id": entry_id}


# ── Silent Per-Turn Clock + Family Context Builder ────────────────────────────

def _time_of_day_band(hour: int) -> str:
    if 5 <= hour < 12:
        return "morning"
    if 12 <= hour < 18:
        return "afternoon"
    if 18 <= hour < 22:
        return "evening"
    return "night"


def _resolve_parent_timezone(parent: dict[str, Any]) -> tuple[str, Any]:
    from zoneinfo import ZoneInfo

    tz_name = str(parent.get("timezone") or "UTC").strip() or "UTC"
    try:
        return tz_name, ZoneInfo(tz_name)
    except Exception:
        return "UTC", ZoneInfo("UTC")


def _summarize_family_context(parent: dict[str, Any], kids: list[dict[str, Any]]) -> str:
    fam_bits = [
        f"{label}={parent[key]}"
        for key, label in (("role", "role"), ("name", "name"), ("language", "lang"))
        if parent.get(key)
    ]
    if parent.get("expecting"):
        due = f" due {parent['due_date']}" if parent.get("due_date") else ""
        fam_bits.append(f"expecting{due}")
    for key, label in (("household", "home"), ("goal", "goal")):
        if parent.get(key):
            fam_bits.append(f"{label}={parent[key]}")
    if kids:
        kid_strs = []
        for k in kids[:5]:
            desc = str(k.get("name") or "Child")
            if k.get("age"):
                desc += f" ({k['age']})"
            if k.get("allergies"):
                desc += f" [allergies: {', '.join(k['allergies'])}]"
            kid_strs.append(desc)
        fam_bits.append("kids=" + "; ".join(kid_strs))
    if fam_bits:
        return "Family notes: " + ", ".join(fam_bits)
    return "Family notes: empty (learn child age and context naturally, one question at a time)"


def _summarize_milk_context(ref_now: datetime, stash_path: Path | None) -> str | None:
    with contextlib.suppress(Exception):
        import parenting_milk as milk

        saved_stash = milk.load_saved_stash(stash_path)
        if not saved_stash:
            return None
        audit = milk.audit_stash(saved_stash, now=ref_now.astimezone(UTC))
        summ = audit.get("summary") or {}
        milk_line = f"Milk stash: {len(saved_stash)} bag(s), {audit.get('totalSafeOz', 0)} oz safe"
        if audit.get("expiringSoonAlert"):
            return f"{milk_line} (ALERT: {audit['expiringSoonAlert']})"
        if summ.get("expired"):
            return f"{milk_line} ({summ['expired']} expired)"
        return milk_line
    return None


def _summarize_blw_context(blw_path: Path | None) -> str | None:
    with contextlib.suppress(Exception):
        import parenting_blw as blw

        prog = blw.get_blw_progress(path=blw_path)
        if not prog.get("foodsTriedCount"):
            return None
        blw_line = (
            f"BLW tracker ({prog['childName']}): {prog['foodsTriedCount']}/{prog['totalDatasetFoods']} foods tried, "
            f"{prog['allergensClearedCount']} allergens cleared"
        )
        if prog.get("rejectionLog"):
            return f"{blw_line}, {len(prog['rejectionLog'])} to retry"
        return blw_line
    return None


def build_silent_context_line(
    *,
    now: datetime | None = None,
    state_path: Path | None = None,
    stash_path: Path | None = None,
    blw_path: Path | None = None,
) -> str:
    """Compact silent context line injected via Hermes pre_llm_call (never shown to parent)."""
    state = load_family_state(state_path)
    parent = state.get("parent") or {}
    tz_name, tz = _resolve_parent_timezone(parent)
    ref_now = (now or datetime.now(UTC)).astimezone(tz)
    band = _time_of_day_band(ref_now.hour)

    parts = [
        f"Parent local clock: {ref_now.strftime('%H:%M')} ({band}, {tz_name})",
        _summarize_family_context(parent, state.get("children") or []),
    ]
    for extra in (_summarize_milk_context(ref_now, stash_path), _summarize_blw_context(blw_path)):
        if extra:
            parts.append(extra)
    return "[Silent context - do not mention or quote this header: " + " | ".join(parts) + "]"
