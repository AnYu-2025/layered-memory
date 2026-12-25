"""Deterministic memory watchlist, saved queries, and proactive alerts.

Zero-dependency companion over a MemoryService database. Schema v4 and
``service.py`` stay untouched: watches live in ``memory_watches``, created
lazily on the first write (``add_watch`` / ``remove_watch``). Read-only
inspection (``list_watches``, ``evaluate_watches``, doctor) never creates
that table. Alerts stay Access-scoped and L1-safe: they never leak L2
field values, other-owner rows, or raw secret text.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from layered_memory.audit import AuditLog
from layered_memory.policy import evaluate_policy, scan_text
from layered_memory.service import (
    Access,
    MemoryService,
    clean,
    number,
    stamp,
)
from layered_memory.staging import list_proposals


WATCHES_TABLE = "memory_watches"
WATCHES_INDEXES = (
    "idx_memory_watches_scope",
    "idx_memory_watches_name",
)
WATCHES_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory_watches (
    watch_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    project TEXT NOT NULL,
    session TEXT NOT NULL,
    name TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    params_json TEXT NOT NULL,
    severity TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    created_at REAL NOT NULL,
    UNIQUE(owner, project, session, name)
);
CREATE INDEX IF NOT EXISTS idx_memory_watches_scope
    ON memory_watches(owner, project, session, enabled, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_watches_name
    ON memory_watches(owner, project, session, name);
"""

VALID_RULE_TYPES = frozenset({
    "query_match",
    "expiring_soon",
    "unconfirmed_ratio",
    "pending_proposals",
    "secret_hygiene",
})
VALID_SEVERITIES = frozenset({"info", "warning", "critical"})
SEVERITY_RANK = {"none": 0, "info": 1, "warning": 2, "critical": 3}
MAX_NAME_BYTES = 128
MAX_QUERY_BYTES = 4096
MAX_KIND_BYTES = 64
MAX_WATCHES = 500
MAX_SCAN_MEMORIES = 2000
MAX_ADHOC_RULES = 32
DEFAULT_SEVERITY = "warning"
SEARCH_LIMIT = 50


@dataclass(frozen=True)
class _VisibleL1:
    memory_id: str
    kind: str
    key: str
    summary: str
    confirmed: bool
    confidence: float
    expires_at: float | None


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _require_finite(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number")
    return number(value, name)


def _require_int(value: Any, name: str, *, minimum: int, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer >= {minimum}")
    if value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be an integer in [{minimum}, {maximum}]")
    return value


def _optional_text(value: Any, name: str, *, max_bytes: int, allow_empty: bool = True) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if "\x00" in value:
        raise ValueError(f"{name} contains NUL bytes")
    text = value.strip()
    if not text and not allow_empty:
        raise ValueError(f"{name} is required")
    if len(text.encode("utf-8")) > max_bytes:
        raise ValueError(f"{name} exceeds {max_bytes} UTF-8 bytes")
    return text


def _require_name(value: Any) -> str:
    return _optional_text(value, "name", max_bytes=MAX_NAME_BYTES, allow_empty=False)


def _require_rule_type(value: Any) -> str:
    if not isinstance(value, str) or value not in VALID_RULE_TYPES:
        raise ValueError(
            "rule_type must be query_match, expiring_soon, unconfirmed_ratio, "
            "pending_proposals, or secret_hygiene"
        )
    return value


def _require_severity(value: Any) -> str:
    if value is None:
        return DEFAULT_SEVERITY
    if not isinstance(value, str) or value not in VALID_SEVERITIES:
        raise ValueError("severity must be info, warning, or critical")
    return value


def _canonical_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _project_key(access: Access) -> str:
    return access.project or ""


def _as_service(service: MemoryService | str | Path, *, read_only: bool) -> MemoryService:
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("watches require a filesystem SQLite path")
        if read_only and not getattr(service, "_read_only", False):
            return MemoryService(service.path, read_only=True)
        return service
    path = Path(service)
    if read_only:
        if not path.is_file():
            raise FileNotFoundError(str(path))
        return MemoryService(path, read_only=True)
    return MemoryService(path)


def _connect(path: str | Path, *, write: bool) -> sqlite3.Connection:
    target = Path(path)
    if write:
        conn = sqlite3.connect(str(target), timeout=10.0)
    else:
        uri = target.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=10.0)
        conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.row_factory = sqlite3.Row
    return conn


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _ensure_schema(path: str | Path) -> None:
    conn = _connect(path, write=True)
    try:
        conn.executescript(WATCHES_SCHEMA)
        conn.commit()
    finally:
        conn.close()


def _scope_clause(access: Access) -> tuple[str, tuple[Any, ...]]:
    return (
        "owner = ? AND project = ? AND session = ?",
        (access.owner, _project_key(access), access.session),
    )


def _confidence_for(*, permanent: bool, confirmed_at: float | None) -> float:
    if permanent:
        return 1.0
    if confirmed_at is not None:
        return 0.9
    return 0.5


def _memory_key(row: sqlite3.Row) -> str:
    if row["canonical_key"]:
        return str(row["canonical_key"])
    if row["fact_key"]:
        return str(row["fact_key"])
    return ""


def _visible_l1(
    service: MemoryService,
    access: Access,
    now: float,
) -> list[_VisibleL1]:
    path = Path(service.path)
    if not path.is_file():
        return []
    try:
        conn = _connect(path, write=False)
    except sqlite3.Error:
        return []
    try:
        if not _table_exists(conn, "memories"):
            return []
        rows = conn.execute(
            """SELECT id, kind, scope, fact_key, canonical_key, started,
                      confirmed_at, permanent, expires
               FROM memories
               WHERE owner = ? AND forgotten = 0
               ORDER BY started ASC, id ASC
               LIMIT ?""",
            (access.owner, MAX_SCAN_MEMORIES),
        ).fetchall()
    finally:
        conn.close()
    visible: list[_VisibleL1] = []
    for row in rows:
        hit = service.get_memory(access, str(row["id"]), now=now)
        if hit is None or hit.summary is None:
            continue
        expires_raw = row["expires"]
        confirmed_raw = row["confirmed_at"]
        permanent = bool(hit.permanent) or bool(row["permanent"])
        confirmed_at = None if confirmed_raw is None else float(confirmed_raw)
        visible.append(
            _VisibleL1(
                memory_id=str(row["id"]),
                kind=str(row["kind"]),
                key=_memory_key(row),
                summary=str(hit.summary),
                confirmed=permanent,
                confidence=_confidence_for(permanent=permanent, confirmed_at=confirmed_at),
                expires_at=None if expires_raw is None else float(expires_raw),
            )
        )
    return visible


def _normalize_params(rule_type: str, raw: Any) -> dict[str, Any]:
    if raw is None:
        payload: dict[str, Any] = {}
    elif isinstance(raw, Mapping):
        payload = dict(raw)
    else:
        raise ValueError("params must be a JSON object")
    extra_ok = {
        "query_match": {"query", "min_hits", "kind", "min_confidence"},
        "expiring_soon": {"within_seconds", "min_count"},
        "unconfirmed_ratio": {"max_ratio"},
        "pending_proposals": {"min_count"},
        "secret_hygiene": {"min_count"},
    }[rule_type]
    extra = sorted(str(key) for key in payload if str(key) not in extra_ok)
    if extra:
        raise ValueError("params contains unsupported keys: " + ", ".join(extra))

    if rule_type == "query_match":
        query = payload.get("query")
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query_match requires a nonempty query")
        if "\x00" in query:
            raise ValueError("query contains NUL bytes")
        query_text = query.strip()
        if len(query_text.encode("utf-8")) > MAX_QUERY_BYTES:
            raise ValueError(f"query exceeds {MAX_QUERY_BYTES} UTF-8 bytes")
        min_hits = 1 if "min_hits" not in payload or payload["min_hits"] is None else payload["min_hits"]
        min_hits_n = _require_int(min_hits, "min_hits", minimum=1, maximum=SEARCH_LIMIT)
        cleaned: dict[str, Any] = {"query": query_text, "min_hits": min_hits_n}
        if "kind" in payload and payload["kind"] is not None:
            cleaned["kind"] = clean(str(payload["kind"]), "kind", MAX_KIND_BYTES)
        if "min_confidence" in payload and payload["min_confidence"] is not None:
            conf = _require_finite(payload["min_confidence"], "min_confidence")
            if conf < 0.0 or conf > 1.0:
                raise ValueError("min_confidence must be a finite number in [0.0, 1.0]")
            cleaned["min_confidence"] = conf
        return cleaned

    if rule_type == "expiring_soon":
        if "within_seconds" not in payload or payload["within_seconds"] is None:
            raise ValueError("expiring_soon requires within_seconds")
        within = _require_finite(payload["within_seconds"], "within_seconds")
        if within <= 0.0:
            raise ValueError("within_seconds must be a positive finite number")
        min_count = 1 if "min_count" not in payload or payload["min_count"] is None else payload["min_count"]
        return {
            "within_seconds": within,
            "min_count": _require_int(min_count, "min_count", minimum=1, maximum=MAX_SCAN_MEMORIES),
        }

    if rule_type == "unconfirmed_ratio":
        if "max_ratio" not in payload or payload["max_ratio"] is None:
            raise ValueError("unconfirmed_ratio requires max_ratio")
        ratio = _require_finite(payload["max_ratio"], "max_ratio")
        if ratio < 0.0 or ratio > 1.0:
            raise ValueError("max_ratio must be a finite number in [0.0, 1.0]")
        return {"max_ratio": ratio}

    if rule_type == "pending_proposals":
        min_count = 1 if "min_count" not in payload or payload["min_count"] is None else payload["min_count"]
        return {"min_count": _require_int(min_count, "min_count", minimum=1, maximum=MAX_SCAN_MEMORIES)}

    min_count = 1 if "min_count" not in payload or payload["min_count"] is None else payload["min_count"]
    return {"min_count": _require_int(min_count, "min_count", minimum=1, maximum=MAX_SCAN_MEMORIES)}


def _row_to_public(row: sqlite3.Row) -> dict[str, Any]:
    params = json.loads(str(row["params_json"]))
    item = {
        "watch_id": str(row["watch_id"]),
        "owner": str(row["owner"]),
        "project": str(row["project"]) or None,
        "session": str(row["session"]),
        "name": str(row["name"]),
        "rule_type": str(row["rule_type"]),
        "params": params,
        "severity": str(row["severity"]),
        "enabled": bool(row["enabled"]),
        "created_at": float(row["created_at"]),
    }
    json.dumps(item, ensure_ascii=False, allow_nan=False)
    return item


def _record_audit(
    service: MemoryService,
    access: Access,
    action: str,
    *,
    target_id: str,
    surface: str,
    actor: str,
    detail: Mapping[str, Any],
    now: float,
) -> None:
    AuditLog(service).record(
        access.owner,
        action,
        actor=actor or access.session,
        surface=surface,
        target_id=target_id,
        scope=access,
        outcome="ok",
        detail=dict(detail),
        now=now,
    )


def add_watch(
    service: MemoryService | str | Path,
    access: Access,
    name: str,
    rule_type: str,
    params: Mapping[str, Any] | None = None,
    *,
    severity: str = DEFAULT_SEVERITY,
    enabled: bool = True,
    now: float | None = None,
    surface: str = "api",
    actor: str = "",
) -> dict[str, Any]:
    """Store or upsert a named watch in the caller's scope.

    Idempotent by ``(owner, project, session, name)``: re-adding the same
    name updates rule fields in place and returns ``updated: true``.
    """
    if not isinstance(access, Access):
        raise ValueError("access must be an Access")
    if "memory:write" not in access.permissions:
        raise PermissionError("memory:write is required")
    at = stamp(now)
    watch_name = _require_name(name)
    kind = _require_rule_type(rule_type)
    sev = _require_severity(severity)
    enabled_flag = _require_bool(enabled, "enabled")
    cleaned = _normalize_params(kind, params)
    svc = _as_service(service, read_only=False)
    if getattr(svc, "_read_only", False):
        raise PermissionError("read-only service cannot write to the database")
    _ensure_schema(svc.path)
    conn = _connect(svc.path, write=True)
    updated = False
    watch_id = ""
    try:
        conn.execute("BEGIN IMMEDIATE")
        clause, scope_params = _scope_clause(access)
        existing = conn.execute(
            f"SELECT * FROM memory_watches WHERE {clause} AND name = ?",
            (*scope_params, watch_name),
        ).fetchone()
        if existing is not None:
            watch_id = str(existing["watch_id"])
            conn.execute(
                """UPDATE memory_watches
                   SET rule_type = ?, params_json = ?, severity = ?, enabled = ?
                   WHERE watch_id = ?""",
                (kind, _canonical_json(cleaned), sev, 1 if enabled_flag else 0, watch_id),
            )
            updated = True
        else:
            count_row = conn.execute(
                f"SELECT COUNT(*) AS n FROM memory_watches WHERE {clause}",
                scope_params,
            ).fetchone()
            if int(count_row["n"] if count_row is not None else 0) >= MAX_WATCHES:
                raise ValueError(f"watch limit of {MAX_WATCHES} reached for this scope")
            watch_id = "watch_" + uuid.uuid4().hex
            conn.execute(
                """INSERT INTO memory_watches (
                       watch_id, owner, project, session, name, rule_type,
                       params_json, severity, enabled, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    watch_id,
                    access.owner,
                    _project_key(access),
                    access.session,
                    watch_name,
                    kind,
                    _canonical_json(cleaned),
                    sev,
                    1 if enabled_flag else 0,
                    at,
                ),
            )
        row = conn.execute(
            "SELECT * FROM memory_watches WHERE watch_id = ?",
            (watch_id,),
        ).fetchone()
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()
    assert row is not None
    item = _row_to_public(row)
    item["updated"] = updated
    _record_audit(
        svc,
        access,
        "watch_add",
        target_id=watch_id,
        surface=surface,
        actor=actor or access.session,
        detail={
            "count": 1,
            "updated": updated,
            "status": kind,
        },
        now=at,
    )
    json.dumps(item, ensure_ascii=False, allow_nan=False)
    return item


def remove_watch(
    service: MemoryService | str | Path,
    access: Access,
    *,
    watch_id: str | None = None,
    name: str | None = None,
    now: float | None = None,
    surface: str = "api",
    actor: str = "",
) -> dict[str, Any]:
    """Delete a scoped watch by id or name. Missing/other-scope rows return deleted=false."""
    if not isinstance(access, Access):
        raise ValueError("access must be an Access")
    if "memory:write" not in access.permissions:
        raise PermissionError("memory:write is required")
    at = stamp(now)
    wid = None if watch_id in (None, "") else _optional_text(watch_id, "watch_id", max_bytes=128, allow_empty=False)
    wname = None if name in (None, "") else _require_name(name)
    if wid is None and wname is None:
        raise ValueError("remove_watch requires watch_id or name")
    empty = {"deleted": False, "watch_id": None, "name": None}
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("watches require a filesystem SQLite path")
        path = Path(service.path)
        svc = service
    else:
        path = Path(service)
        if not path.is_file():
            json.dumps(empty, ensure_ascii=False, allow_nan=False)
            return empty
        svc = MemoryService(path)
    if getattr(svc, "_read_only", False):
        raise PermissionError("read-only service cannot write to the database")
    if not path.is_file():
        json.dumps(empty, ensure_ascii=False, allow_nan=False)
        return empty
    try:
        probe = _connect(path, write=False)
    except sqlite3.Error:
        json.dumps(empty, ensure_ascii=False, allow_nan=False)
        return empty
    try:
        exists = _table_exists(probe, WATCHES_TABLE)
    finally:
        probe.close()
    if not exists:
        json.dumps(empty, ensure_ascii=False, allow_nan=False)
        return empty
    conn = _connect(path, write=True)
    deleted_id: str | None = None
    deleted_name: str | None = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        clause, scope_params = _scope_clause(access)
        if wid is not None:
            row = conn.execute(
                f"SELECT * FROM memory_watches WHERE watch_id = ? AND {clause}",
                (wid, *scope_params),
            ).fetchone()
        else:
            row = conn.execute(
                f"SELECT * FROM memory_watches WHERE name = ? AND {clause}",
                (wname, *scope_params),
            ).fetchone()
        if row is not None:
            deleted_id = str(row["watch_id"])
            deleted_name = str(row["name"])
            conn.execute(
                "DELETE FROM memory_watches WHERE watch_id = ?",
                (deleted_id,),
            )
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()
    if deleted_id is None:
        json.dumps(empty, ensure_ascii=False, allow_nan=False)
        return empty
    payload = {"deleted": True, "watch_id": deleted_id, "name": deleted_name}
    _record_audit(
        svc,
        access,
        "watch_remove",
        target_id=deleted_id,
        surface=surface,
        actor=actor or access.session,
        detail={"count": 1, "removed": 1},
        now=at,
    )
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload


def list_watches(
    service: MemoryService | str | Path,
    access: Access,
    *,
    enabled_only: bool = False,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """List scoped watches. Missing table returns [] with zero writes."""
    if not isinstance(access, Access):
        raise ValueError("access must be an Access")
    stamp(now)
    only_enabled = _require_bool(enabled_only, "enabled_only")
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("watches require a filesystem SQLite path")
        path = Path(service.path)
    else:
        path = Path(service)
        if not path.is_file():
            return []
    if not path.is_file():
        return []
    try:
        conn = _connect(path, write=False)
    except sqlite3.Error:
        return []
    try:
        if not _table_exists(conn, WATCHES_TABLE):
            return []
        clause, params = _scope_clause(access)
        sql = f"SELECT * FROM memory_watches WHERE {clause}"
        args: list[Any] = list(params)
        if only_enabled:
            sql += " AND enabled = 1"
        sql += " ORDER BY created_at ASC, watch_id ASC LIMIT ?"
        args.append(MAX_WATCHES)
        rows = conn.execute(sql, args).fetchall()
    finally:
        conn.close()
    return [_row_to_public(row) for row in rows]


def _alert(
    *,
    watch_id: str,
    name: str,
    rule_type: str,
    severity: str,
    triggered: bool,
    summary: str,
    metrics: Mapping[str, Any],
    memory_ids: Sequence[str],
) -> dict[str, Any]:
    payload = {
        "watch_id": watch_id,
        "name": name,
        "rule_type": rule_type,
        "severity": severity,
        "triggered": triggered,
        "summary": summary,
        "metrics": dict(metrics),
        "memory_ids": list(memory_ids),
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload


def _eval_query_match(
    service: MemoryService,
    access: Access,
    params: Mapping[str, Any],
    now: float,
    visible: Sequence[_VisibleL1],
) -> tuple[bool, str, dict[str, Any], list[str]]:
    query = str(params["query"])
    min_hits = int(params["min_hits"])
    kind = params.get("kind")
    min_confidence = params.get("min_confidence")
    by_id = {item.memory_id: item for item in visible}
    result = service.search(access, query, limit=SEARCH_LIMIT, now=now)
    matched: list[str] = []
    for hit in result.hits:
        live = service.get_memory(access, hit.memory_id, now=now)
        if live is None:
            continue
        item = by_id.get(hit.memory_id)
        if item is None:
            continue
        if kind is not None and item.kind != kind:
            continue
        if min_confidence is not None and item.confidence < float(min_confidence):
            continue
        matched.append(hit.memory_id)
    matched = sorted(dict.fromkeys(matched))
    triggered = len(matched) >= min_hits
    summary = (
        f"query_match found {len(matched)} L1 hit(s); threshold min_hits={min_hits}"
    )
    metrics = {
        "hit_count": len(matched),
        "min_hits": min_hits,
        "kind": kind,
        "min_confidence": min_confidence,
    }
    return triggered, summary, metrics, matched


def _eval_expiring_soon(
    params: Mapping[str, Any],
    now: float,
    visible: Sequence[_VisibleL1],
) -> tuple[bool, str, dict[str, Any], list[str]]:
    within = float(params["within_seconds"])
    min_count = int(params["min_count"])
    horizon = now + within
    matched = [
        item.memory_id
        for item in visible
        if item.expires_at is not None and now < item.expires_at <= horizon
    ]
    matched.sort()
    triggered = len(matched) >= min_count
    summary = (
        f"expiring_soon found {len(matched)} live L1 memor"
        f"{'y' if len(matched) == 1 else 'ies'} within {within:g}s; "
        f"threshold min_count={min_count}"
    )
    metrics = {
        "expiring_count": len(matched),
        "min_count": min_count,
        "within_seconds": within,
    }
    return triggered, summary, metrics, matched


def _eval_unconfirmed_ratio(
    params: Mapping[str, Any],
    visible: Sequence[_VisibleL1],
) -> tuple[bool, str, dict[str, Any], list[str]]:
    max_ratio = float(params["max_ratio"])
    total = len(visible)
    unconfirmed_ids = [item.memory_id for item in visible if not item.confirmed]
    unconfirmed_ids.sort()
    ratio = 0.0 if total == 0 else (len(unconfirmed_ids) / float(total))
    triggered = ratio > max_ratio
    summary = (
        f"unconfirmed_ratio is {ratio:.6f} across {total} live L1 memor"
        f"{'y' if total == 1 else 'ies'}; threshold max_ratio={max_ratio:.6f}"
    )
    metrics = {
        "unconfirmed_count": len(unconfirmed_ids),
        "live_count": total,
        "ratio": ratio,
        "max_ratio": max_ratio,
    }
    return triggered, summary, metrics, unconfirmed_ids if triggered else []


def _eval_pending_proposals(
    service: MemoryService,
    access: Access,
    params: Mapping[str, Any],
    now: float,
) -> tuple[bool, str, dict[str, Any], list[str]]:
    min_count = int(params["min_count"])
    pending = list_proposals(service, access, status="pending", limit=500, now=now)
    count = len(pending)
    triggered = count >= min_count
    summary = f"pending_proposals count is {count}; threshold min_count={min_count}"
    metrics = {"pending_count": count, "min_count": min_count}
    return triggered, summary, metrics, []


def _eval_secret_hygiene(
    service: MemoryService,
    access: Access,
    params: Mapping[str, Any],
    now: float,
    visible: Sequence[_VisibleL1],
) -> tuple[bool, str, dict[str, Any], list[str]]:
    min_count = int(params["min_count"])
    rule_counts: dict[str, int] = {}
    matched: list[str] = []
    finding_count = 0
    for item in visible:
        hits = 0
        for text in (item.key, item.summary):
            if not text:
                continue
            for match in scan_text(text):
                rule_counts[match.rule] = rule_counts.get(match.rule, 0) + 1
                finding_count += 1
                hits += 1
        if hits:
            matched.append(item.memory_id)
    report = evaluate_policy(service, access, {"scan_secrets": True}, now=now)
    policy_rules = sorted({
        item.rule for item in report.violations if item.rule == "secret_detected"
    })
    rule_ids = sorted(set(rule_counts) | set(policy_rules))
    matched.sort()
    triggered = finding_count >= min_count
    summary = (
        f"secret_hygiene found {finding_count} L1 finding(s) across "
        f"{len(matched)} memor{'y' if len(matched) == 1 else 'ies'}; "
        f"rule_ids={','.join(rule_ids) if rule_ids else 'none'}"
    )
    metrics = {
        "finding_count": finding_count,
        "min_count": min_count,
        "rule_ids": rule_ids,
        "memory_count": len(matched),
    }
    return triggered, summary, metrics, matched


def _evaluate_one(
    service: MemoryService,
    access: Access,
    *,
    watch_id: str,
    name: str,
    rule_type: str,
    params: Mapping[str, Any],
    severity: str,
    now: float,
    visible: Sequence[_VisibleL1],
) -> dict[str, Any]:
    if rule_type == "query_match":
        triggered, summary, metrics, memory_ids = _eval_query_match(
            service, access, params, now, visible
        )
    elif rule_type == "expiring_soon":
        triggered, summary, metrics, memory_ids = _eval_expiring_soon(params, now, visible)
    elif rule_type == "unconfirmed_ratio":
        triggered, summary, metrics, memory_ids = _eval_unconfirmed_ratio(params, visible)
    elif rule_type == "pending_proposals":
        triggered, summary, metrics, memory_ids = _eval_pending_proposals(
            service, access, params, now
        )
    else:
        triggered, summary, metrics, memory_ids = _eval_secret_hygiene(
            service, access, params, now, visible
        )
    return _alert(
        watch_id=watch_id,
        name=name,
        rule_type=rule_type,
        severity=severity,
        triggered=triggered,
        summary=summary,
        metrics=metrics,
        memory_ids=memory_ids,
    )


def _normalize_adhoc_rules(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise ValueError("rules must be a list of rule objects")
    if len(raw) > MAX_ADHOC_RULES:
        raise ValueError(f"rules exceeds {MAX_ADHOC_RULES} items")
    cleaned: list[dict[str, Any]] = []
    for index, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise ValueError("each ad-hoc rule must be a JSON object")
        rule_type = _require_rule_type(item.get("rule_type"))
        name = item.get("name")
        if name in (None, ""):
            name_text = f"adhoc_{index + 1}"
        else:
            name_text = _require_name(name)
        severity = _require_severity(item.get("severity"))
        raw_params = item.get("params")
        if raw_params is None:
            raw_params = {
                key: value
                for key, value in item.items()
                if key not in {"rule_type", "name", "severity", "params", "watch_id", "enabled"}
            }
        params = _normalize_params(rule_type, raw_params)
        cleaned.append({
            "watch_id": f"adhoc_{index + 1}",
            "name": name_text,
            "rule_type": rule_type,
            "params": params,
            "severity": severity,
        })
    return cleaned


def evaluate_watches(
    service: MemoryService | str | Path,
    access: Access,
    *,
    now: float | None = None,
    rules: Sequence[Mapping[str, Any]] | None = None,
    only_triggered: bool = False,
) -> dict[str, Any]:
    """Evaluate enabled scoped watches at ``now``. Strictly read-only."""
    if not isinstance(access, Access):
        raise ValueError("access must be an Access")
    at = stamp(now)
    triggered_only = _require_bool(only_triggered, "only_triggered")
    adhoc = _normalize_adhoc_rules(rules)
    stored = list_watches(service, access, enabled_only=True, now=at)
    path: Path | None
    reader: MemoryService | None
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("watches require a filesystem SQLite path")
        path = Path(service.path)
        reader = service if getattr(service, "_read_only", False) else MemoryService(service.path, read_only=True)
    else:
        path = Path(service)
        if not path.is_file():
            reader = None
        else:
            reader = MemoryService(path, read_only=True)
    visible: list[_VisibleL1] = []
    if reader is not None and path is not None and path.is_file():
        visible = _visible_l1(reader, access, at)
    alerts: list[dict[str, Any]] = []
    if reader is not None:
        for item in stored:
            alerts.append(
                _evaluate_one(
                    reader,
                    access,
                    watch_id=str(item["watch_id"]),
                    name=str(item["name"]),
                    rule_type=str(item["rule_type"]),
                    params=item["params"],
                    severity=str(item["severity"]),
                    now=at,
                    visible=visible,
                )
            )
        for item in adhoc:
            alerts.append(
                _evaluate_one(
                    reader,
                    access,
                    watch_id=str(item["watch_id"]),
                    name=str(item["name"]),
                    rule_type=str(item["rule_type"]),
                    params=item["params"],
                    severity=str(item["severity"]),
                    now=at,
                    visible=visible,
                )
            )
    if triggered_only:
        alerts = [item for item in alerts if item["triggered"]]
    triggered_count = sum(1 for item in alerts if item["triggered"])
    highest = "none"
    for item in alerts:
        if item["triggered"] and SEVERITY_RANK[str(item["severity"])] > SEVERITY_RANK[highest]:
            highest = str(item["severity"])
    report = {
        "now": at,
        "scope": {
            "owner": access.owner,
            "project": access.project,
            "session": access.session,
        },
        "evaluated_count": len(stored) + len(adhoc),
        "triggered_count": triggered_count if not triggered_only else len(alerts),
        "highest_severity": highest,
        "alerts": alerts,
    }
    if triggered_only:
        report["evaluated_count"] = len(stored) + len(adhoc)
        report["triggered_count"] = len(alerts)
    json.dumps(report, ensure_ascii=False, allow_nan=False)
    return report


def render_watch_report_markdown(report: Mapping[str, Any]) -> str:
    """Render an evaluate_watches report as Markdown for CLI/digest display."""
    if not isinstance(report, Mapping):
        raise ValueError("report must be a mapping")
    scope = report.get("scope") or {}
    lines = [
        "# Memory watch report",
        "",
        f"- now: `{report.get('now')}`",
        (
            f"- scope: owner=`{scope.get('owner')}` project=`{scope.get('project')}` "
            f"session=`{scope.get('session')}`"
        ),
        f"- evaluated: **{report.get('evaluated_count', 0)}**",
        f"- triggered: **{report.get('triggered_count', 0)}**",
        f"- highest_severity: **{report.get('highest_severity', 'none')}**",
        "",
    ]
    alerts = report.get("alerts") or []
    if not alerts:
        lines.append("No alerts.")
        lines.append("")
        return "\n".join(lines)
    lines.append("## Alerts")
    lines.append("")
    for item in alerts:
        flag = "TRIGGERED" if item.get("triggered") else "ok"
        lines.append(
            f"- **{item.get('name')}** (`{item.get('rule_type')}`, "
            f"{item.get('severity')}, {flag}): {item.get('summary')}"
        )
        memory_ids = item.get("memory_ids") or []
        if memory_ids:
            lines.append("  - memory_ids: " + ", ".join(f"`{mid}`" for mid in memory_ids))
        metrics = item.get("metrics") or {}
        rule_ids = metrics.get("rule_ids")
        if rule_ids:
            lines.append("  - rule_ids: " + ", ".join(str(rule) for rule in rule_ids))
    lines.append("")
    return "\n".join(lines)


def inspect_watch_counts(
    db_path: str | Path,
    *,
    owner: str | None = None,
) -> dict[str, Any]:
    """Privacy-safe watch counts. Never creates ``memory_watches``."""
    path = Path(db_path)
    empty = {
        "available": False,
        "enabled_count": 0,
        "total_count": 0,
    }
    if not path.is_file():
        return empty
    try:
        conn = _connect(path, write=False)
    except sqlite3.Error:
        return empty
    try:
        if not _table_exists(conn, WATCHES_TABLE):
            return empty
        if owner is None:
            row = conn.execute(
                """SELECT COUNT(*) AS total,
                          COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0) AS enabled
                   FROM memory_watches"""
            ).fetchone()
        else:
            row = conn.execute(
                """SELECT COUNT(*) AS total,
                          COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0) AS enabled
                   FROM memory_watches WHERE owner = ?""",
                (owner,),
            ).fetchone()
    finally:
        conn.close()
    payload = {
        "available": True,
        "enabled_count": int(row["enabled"] if row is not None else 0),
        "total_count": int(row["total"] if row is not None else 0),
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload
