"""Append-only tamper-evident audit log and compliance export.

Companion SQLite table in the same MemoryService database. Schema v4 and
``service.py`` stay untouched: events live in ``memory_audit_log``, created
idempotently on first write. The log stores bounded metadata only — never
raw memory text, field values, notes, or secrets.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from layered_memory.service import Access, MemoryService, bounded_int, clean, stamp


GENESIS_HASH = "0" * 64
AUDIT_TABLE = "memory_audit_log"
AUDIT_INDEXES = ("idx_memory_audit_log_owner_seq",)
MAX_QUERY_LIMIT = 1000
DEFAULT_QUERY_LIMIT = 100
MAX_EXPORT_EVENTS = 100_000
MAX_DETAIL_BYTES = 1024
MAX_SCOPE_BYTES = 1024
MAX_DETAIL_STRING = 64
MAX_ACTOR_BYTES = 128
MAX_SURFACE_BYTES = 32
MAX_ACTION_BYTES = 64
MAX_OUTCOME_BYTES = 32
MAX_TARGET_BYTES = 256
LOCK_RETRY_ATTEMPTS = 12
LOCK_RETRY_SLEEP_SEC = 0.05

SAFE_DETAIL_KEYS = frozenset({
    "accepted",
    "action_count",
    "adopted",
    "attested",
    "confirmed",
    "clusters",
    "count",
    "created",
    "denied",
    "direction",
    "dry_run",
    "erase_text",
    "erased",
    "error_type",
    "field_count",
    "fields_only",
    "forgotten",
    "include_summary",
    "links_created",
    "memory_count",
    "orphan_count",
    "parsed",
    "pending_count",
    "point_count",
    "reason",
    "reason_code",
    "rejected",
    "relation",
    "removed",
    "skipped",
    "skipped_duplicate",
    "stage_count",
    "status",
    "updated",
    "upserted",
    "version",
    "weight",
})
SAFE_DETAIL_STRING_KEYS = frozenset({
    "direction",
    "error_type",
    "reason",
    "reason_code",
    "relation",
    "status",
})
SAFE_DETAIL_BOOL_KEYS = frozenset({
    "accepted",
    "adopted",
    "attested",
    "confirmed",
    "created",
    "denied",
    "dry_run",
    "erase_text",
    "erased",
    "fields_only",
    "forgotten",
    "include_summary",
    "updated",
    "upserted",
})
SAFE_DETAIL_NUMBER_KEYS = frozenset({
    "action_count",
    "clusters",
    "count",
    "field_count",
    "links_created",
    "memory_count",
    "orphan_count",
    "parsed",
    "pending_count",
    "point_count",
    "rejected",
    "removed",
    "skipped",
    "skipped_duplicate",
    "stage_count",
    "version",
    "weight",
})
FORBIDDEN_DETAIL_KEYS = frozenset({
    "answer",
    "body",
    "content",
    "details",
    "fields",
    "jsonl",
    "note",
    "password",
    "query",
    "question",
    "reflection",
    "secret",
    "summary",
    "text",
    "token",
    "value",
    "values",
})
SAFE_SCOPE_KEYS = frozenset({"permissions", "project", "session"})

AUDIT_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS memory_audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    owner TEXT NOT NULL,
    actor TEXT NOT NULL,
    surface TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
)
"""
AUDIT_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_memory_audit_log_owner_seq
    ON memory_audit_log(owner, seq)
"""
AUDIT_SCHEMA = AUDIT_TABLE_SQL + ";\n" + AUDIT_INDEX_SQL + ";\n"


def canonical_json(value: Any) -> str:
    """Serialize ``value`` with the audit log's deterministic JSON rules."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def hash_payload(payload: Mapping[str, Any]) -> str:
    """Return the SHA-256 hex digest of a canonical audit payload."""
    return hashlib.sha256(canonical_json(dict(payload)).encode("utf-8")).hexdigest()


def _bounded_text(
    value: Any,
    name: str,
    max_bytes: int,
    *,
    allow_empty: bool = False,
) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    text = value.strip() if not allow_empty else value
    if not allow_empty:
        return clean(text, name, max_bytes)
    if len(text.encode("utf-8")) > max_bytes:
        raise ValueError(f"{name} exceeds {max_bytes} UTF-8 bytes")
    return text


def _finite_optional(value: Any, name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{name} must be a finite number")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(number):
        raise ValueError(f"{name} must be a finite number")
    return number


def _sanitize_detail(detail: Any) -> dict[str, Any]:
    if detail is None:
        return {}
    if not isinstance(detail, Mapping):
        raise ValueError("detail must be a JSON object")
    cleaned: dict[str, Any] = {}
    for raw_key, raw_value in detail.items():
        if not isinstance(raw_key, str):
            raise ValueError("detail keys must be strings")
        key = raw_key.strip()
        if key in FORBIDDEN_DETAIL_KEYS or key not in SAFE_DETAIL_KEYS:
            raise ValueError(f"detail key {raw_key!r} is not allowed")
        if raw_value is None:
            cleaned[key] = None
            continue
        if key in {"forgotten", "created"}:
            if isinstance(raw_value, bool):
                cleaned[key] = raw_value
                continue
            if isinstance(raw_value, int) and not isinstance(raw_value, bool) and raw_value >= 0:
                cleaned[key] = int(raw_value)
                continue
            raise ValueError(f"detail.{key} must be a boolean or a non-negative integer")
        if key in SAFE_DETAIL_BOOL_KEYS:
            if not isinstance(raw_value, bool):
                raise ValueError(f"detail.{key} must be a boolean")
            cleaned[key] = raw_value
            continue
        if key in SAFE_DETAIL_NUMBER_KEYS:
            if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
                raise ValueError(f"detail.{key} must be a finite number")
            number = float(raw_value)
            if not math.isfinite(number):
                raise ValueError(f"detail.{key} must be a finite number")
            if key != "weight":
                if not float(number).is_integer():
                    raise ValueError(f"detail.{key} must be an integer")
                cleaned[key] = int(number)
            else:
                cleaned[key] = number
            continue
        if key in SAFE_DETAIL_STRING_KEYS:
            if not isinstance(raw_value, str):
                raise ValueError(f"detail.{key} must be a string")
            text = raw_value.strip()
            if len(text.encode("utf-8")) > MAX_DETAIL_STRING:
                raise ValueError(f"detail.{key} exceeds {MAX_DETAIL_STRING} UTF-8 bytes")
            cleaned[key] = text
            continue
        raise ValueError(f"detail key {key!r} is not allowed")
    encoded = canonical_json(cleaned)
    if len(encoded.encode("utf-8")) > MAX_DETAIL_BYTES:
        raise ValueError(f"detail exceeds {MAX_DETAIL_BYTES} UTF-8 bytes")
    return cleaned


def _sanitize_scope(scope: Any) -> dict[str, Any]:
    if scope is None:
        return {}
    if isinstance(scope, Access):
        payload: dict[str, Any] = {
            "session": scope.session,
            "project": scope.project,
            "permissions": sorted(scope.permissions),
        }
    elif isinstance(scope, Mapping):
        payload = {}
        extra = sorted(str(key) for key in scope if str(key) not in SAFE_SCOPE_KEYS)
        if extra:
            raise ValueError("scope contains unsupported keys: " + ", ".join(extra))
        if "session" in scope and scope["session"] is not None:
            payload["session"] = _bounded_text(scope["session"], "scope.session", 256)
        if "project" in scope:
            project = scope["project"]
            payload["project"] = (
                None if project is None else _bounded_text(project, "scope.project", 256)
            )
        if "permissions" in scope and scope["permissions"] is not None:
            perms = scope["permissions"]
            if not isinstance(perms, (list, tuple, set, frozenset)):
                raise ValueError("scope.permissions must be a list of strings")
            cleaned_perms: list[str] = []
            for item in perms:
                cleaned_perms.append(_bounded_text(item, "scope.permission", 64))
            payload["permissions"] = sorted(set(cleaned_perms))
    else:
        raise ValueError("scope must be an Access, object, or null")
    encoded = canonical_json(payload)
    if len(encoded.encode("utf-8")) > MAX_SCOPE_BYTES:
        raise ValueError(f"scope exceeds {MAX_SCOPE_BYTES} UTF-8 bytes")
    return payload


def _entry_payload(
    *,
    seq: int,
    ts: float,
    owner: str,
    actor: str,
    surface: str,
    action: str,
    target_id: str,
    scope: Mapping[str, Any],
    outcome: str,
    detail: Mapping[str, Any],
    prev_hash: str,
) -> dict[str, Any]:
    return {
        "action": action,
        "actor": actor,
        "detail": dict(detail),
        "outcome": outcome,
        "owner": owner,
        "prev_hash": prev_hash,
        "scope": dict(scope),
        "seq": int(seq),
        "surface": surface,
        "target_id": target_id,
        "ts": float(ts),
    }


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    ts: float
    owner: str
    actor: str
    surface: str
    action: str
    target_id: str
    scope: dict[str, Any]
    outcome: str
    detail: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "owner": self.owner,
            "actor": self.actor,
            "surface": self.surface,
            "action": self.action,
            "target_id": self.target_id,
            "scope": dict(self.scope),
            "outcome": self.outcome,
            "detail": dict(self.detail),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True)
class AuditVerificationReport:
    ok: bool
    checked: int
    head_hash: str
    first_broken_seq: int | None
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked": self.checked,
            "head_hash": self.head_hash,
            "first_broken_seq": self.first_broken_seq,
            "reason": self.reason,
        }


def _row_to_event(row: sqlite3.Row) -> AuditEvent:
    scope = json.loads(str(row["scope_json"]))
    detail = json.loads(str(row["detail_json"]))
    if not isinstance(scope, dict) or not isinstance(detail, dict):
        raise ValueError("audit row JSON is not an object")
    return AuditEvent(
        seq=int(row["seq"]),
        ts=float(row["ts"]),
        owner=str(row["owner"]),
        actor=str(row["actor"]),
        surface=str(row["surface"]),
        action=str(row["action"]),
        target_id=str(row["target_id"]),
        scope=scope,
        outcome=str(row["outcome"]),
        detail=detail,
        prev_hash=str(row["prev_hash"]),
        entry_hash=str(row["entry_hash"]),
    )


def _is_locked(exc: BaseException) -> bool:
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    message = str(exc).lower()
    return "locked" in message or "busy" in message


def _connect_path(path: Path, *, write: bool) -> sqlite3.Connection:
    if write:
        conn = sqlite3.connect(str(path), timeout=30.0)
    else:
        uri = path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=30.0)
        conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.row_factory = sqlite3.Row
    conn.isolation_level = None
    return conn


def _ensure_schema_on(conn: sqlite3.Connection) -> None:
    conn.execute(AUDIT_TABLE_SQL)
    conn.execute(AUDIT_INDEX_SQL)


def _table_exists(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (AUDIT_TABLE,),
    ).fetchone()
    return row is not None


def verify_chain(
    *,
    db_path_or_conn: str | Path | sqlite3.Connection,
) -> AuditVerificationReport:
    """Walk the global hash chain and report the first integrity break."""
    close = False
    if isinstance(db_path_or_conn, sqlite3.Connection):
        conn = db_path_or_conn
        conn.row_factory = sqlite3.Row
    else:
        path = Path(db_path_or_conn)
        if not path.is_file():
            return AuditVerificationReport(
                ok=True,
                checked=0,
                head_hash=GENESIS_HASH,
                first_broken_seq=None,
                reason=None,
            )
        conn = _connect_path(path, write=False)
        close = True
    try:
        if not _table_exists(conn):
            return AuditVerificationReport(
                ok=True,
                checked=0,
                head_hash=GENESIS_HASH,
                first_broken_seq=None,
                reason=None,
            )
        rows = list(
            conn.execute(
                "SELECT * FROM memory_audit_log ORDER BY seq ASC"
            ).fetchall()
        )
        prev_hash = GENESIS_HASH
        expected_seq = 1
        checked = 0
        head_hash = GENESIS_HASH
        for row in rows:
            checked += 1
            seq = int(row["seq"])
            if seq != expected_seq:
                return AuditVerificationReport(
                    ok=False,
                    checked=checked,
                    head_hash=head_hash,
                    first_broken_seq=seq,
                    reason="sequence_gap",
                )
            stored_prev = str(row["prev_hash"])
            if stored_prev != prev_hash:
                return AuditVerificationReport(
                    ok=False,
                    checked=checked,
                    head_hash=head_hash,
                    first_broken_seq=seq,
                    reason="prev_hash_mismatch",
                )
            try:
                scope = json.loads(str(row["scope_json"]))
                detail = json.loads(str(row["detail_json"]))
            except json.JSONDecodeError:
                return AuditVerificationReport(
                    ok=False,
                    checked=checked,
                    head_hash=head_hash,
                    first_broken_seq=seq,
                    reason="invalid_json",
                )
            if not isinstance(scope, dict) or not isinstance(detail, dict):
                return AuditVerificationReport(
                    ok=False,
                    checked=checked,
                    head_hash=head_hash,
                    first_broken_seq=seq,
                    reason="invalid_json",
                )
            if str(row["scope_json"]) != canonical_json(scope):
                return AuditVerificationReport(
                    ok=False,
                    checked=checked,
                    head_hash=head_hash,
                    first_broken_seq=seq,
                    reason="noncanonical_scope",
                )
            if str(row["detail_json"]) != canonical_json(detail):
                return AuditVerificationReport(
                    ok=False,
                    checked=checked,
                    head_hash=head_hash,
                    first_broken_seq=seq,
                    reason="noncanonical_detail",
                )
            ts = float(row["ts"])
            if not math.isfinite(ts):
                return AuditVerificationReport(
                    ok=False,
                    checked=checked,
                    head_hash=head_hash,
                    first_broken_seq=seq,
                    reason="nonfinite_ts",
                )
            payload = _entry_payload(
                seq=seq,
                ts=ts,
                owner=str(row["owner"]),
                actor=str(row["actor"]),
                surface=str(row["surface"]),
                action=str(row["action"]),
                target_id=str(row["target_id"]),
                scope=scope,
                outcome=str(row["outcome"]),
                detail=detail,
                prev_hash=stored_prev,
            )
            recomputed = hash_payload(payload)
            stored_hash = str(row["entry_hash"])
            if recomputed != stored_hash:
                return AuditVerificationReport(
                    ok=False,
                    checked=checked,
                    head_hash=head_hash,
                    first_broken_seq=seq,
                    reason="entry_hash_mismatch",
                )
            prev_hash = stored_hash
            head_hash = stored_hash
            expected_seq += 1
        return AuditVerificationReport(
            ok=True,
            checked=checked,
            head_hash=head_hash,
            first_broken_seq=None,
            reason=None,
        )
    finally:
        if close:
            conn.close()


class AuditLog:
    """Owner-aware append-only audit log over a MemoryService database."""

    def __init__(self, service_or_path: MemoryService | str | Path) -> None:
        self.svc: MemoryService | None
        if isinstance(service_or_path, MemoryService):
            self.svc = service_or_path
            if not self.svc.path:
                raise ValueError("AuditLog requires a filesystem SQLite path")
            self.path = Path(self.svc.path)
        else:
            self.path = Path(service_or_path)
            self.svc = None

    def _ensure_schema(self) -> None:
        last_error: BaseException | None = None
        for attempt in range(LOCK_RETRY_ATTEMPTS):
            conn = _connect_path(self.path, write=True)
            try:
                try:
                    conn.execute("PRAGMA journal_mode = WAL")
                except sqlite3.OperationalError:
                    pass
                conn.execute("BEGIN IMMEDIATE")
                _ensure_schema_on(conn)
                conn.execute("COMMIT")
                return
            except sqlite3.OperationalError as exc:
                last_error = exc
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                if not _is_locked(exc) or attempt + 1 >= LOCK_RETRY_ATTEMPTS:
                    raise
                time.sleep(LOCK_RETRY_SLEEP_SEC * (attempt + 1))
            finally:
                conn.close()
        if last_error is not None:
            raise last_error

    def record(
        self,
        owner: str,
        action: str,
        *,
        actor: str = "",
        surface: str = "api",
        target_id: str = "",
        scope: Any = None,
        outcome: str = "ok",
        detail: Any = None,
        now: float | None = None,
    ) -> AuditEvent:
        """Append one tamper-evident event. Concurrent writers serialize."""
        owner_text = clean(owner, "owner", 256)
        action_text = clean(action, "action", MAX_ACTION_BYTES)
        actor_text = _bounded_text(actor, "actor", MAX_ACTOR_BYTES, allow_empty=True)
        surface_text = clean(surface, "surface", MAX_SURFACE_BYTES)
        target_text = _bounded_text(
            target_id, "target_id", MAX_TARGET_BYTES, allow_empty=True
        )
        outcome_text = clean(outcome, "outcome", MAX_OUTCOME_BYTES)
        scope_obj = _sanitize_scope(scope)
        detail_obj = _sanitize_detail(detail)
        at = stamp(now)
        scope_json = canonical_json(scope_obj)
        detail_json = canonical_json(detail_obj)
        last_error: BaseException | None = None
        row: sqlite3.Row | None = None
        for attempt in range(LOCK_RETRY_ATTEMPTS):
            conn = _connect_path(self.path, write=True)
            try:
                try:
                    conn.execute("PRAGMA journal_mode = WAL")
                except sqlite3.OperationalError:
                    pass
                conn.execute("BEGIN IMMEDIATE")
                _ensure_schema_on(conn)
                last = conn.execute(
                    "SELECT entry_hash FROM memory_audit_log ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = GENESIS_HASH if last is None else str(last["entry_hash"])
                cursor = conn.execute(
                    """INSERT INTO memory_audit_log (
                           ts, owner, actor, surface, action, target_id,
                           scope_json, outcome, detail_json, prev_hash, entry_hash
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        at,
                        owner_text,
                        actor_text,
                        surface_text,
                        action_text,
                        target_text,
                        scope_json,
                        outcome_text,
                        detail_json,
                        prev_hash,
                        "pending",
                    ),
                )
                seq = int(cursor.lastrowid or 0)
                if seq < 1:
                    raise sqlite3.Error("audit insert did not allocate a sequence")
                payload = _entry_payload(
                    seq=seq,
                    ts=at,
                    owner=owner_text,
                    actor=actor_text,
                    surface=surface_text,
                    action=action_text,
                    target_id=target_text,
                    scope=scope_obj,
                    outcome=outcome_text,
                    detail=detail_obj,
                    prev_hash=prev_hash,
                )
                entry_hash = hash_payload(payload)
                conn.execute(
                    "UPDATE memory_audit_log SET entry_hash = ? WHERE seq = ?",
                    (entry_hash, seq),
                )
                row = conn.execute(
                    "SELECT * FROM memory_audit_log WHERE seq = ?",
                    (seq,),
                ).fetchone()
                conn.execute("COMMIT")
                break
            except sqlite3.OperationalError as exc:
                last_error = exc
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                if not _is_locked(exc) or attempt + 1 >= LOCK_RETRY_ATTEMPTS:
                    raise
                time.sleep(LOCK_RETRY_SLEEP_SEC * (attempt + 1))
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
        else:
            if last_error is not None:
                raise last_error
            raise sqlite3.OperationalError("audit append failed")
        assert row is not None
        return _row_to_event(row)

    def verify_chain(self) -> AuditVerificationReport:
        return verify_chain(db_path_or_conn=self.path)

    def query(
        self,
        access: Access,
        *,
        action: str | None = None,
        surface: str | None = None,
        outcome: str | None = None,
        since: float | None = None,
        until: float | None = None,
        limit: int = DEFAULT_QUERY_LIMIT,
    ) -> list[AuditEvent]:
        """Return owner-scoped events. Never leaks another owner's rows."""
        cap = bounded_int(limit, 1, MAX_QUERY_LIMIT, "limit")
        since_at = _finite_optional(since, "since")
        until_at = _finite_optional(until, "until")
        action_text = None if action is None else clean(action, "action", MAX_ACTION_BYTES)
        surface_text = None if surface is None else clean(surface, "surface", MAX_SURFACE_BYTES)
        outcome_text = None if outcome is None else clean(outcome, "outcome", MAX_OUTCOME_BYTES)
        if not self.path.is_file():
            return []
        try:
            conn = _connect_path(self.path, write=False)
        except sqlite3.Error:
            return []
        try:
            if not _table_exists(conn):
                return []
            clauses = ["owner = ?"]
            params: list[Any] = [access.owner]
            if action_text is not None:
                clauses.append("action = ?")
                params.append(action_text)
            if surface_text is not None:
                clauses.append("surface = ?")
                params.append(surface_text)
            if outcome_text is not None:
                clauses.append("outcome = ?")
                params.append(outcome_text)
            if since_at is not None:
                clauses.append("ts >= ?")
                params.append(since_at)
            if until_at is not None:
                clauses.append("ts <= ?")
                params.append(until_at)
            params.append(cap)
            rows = conn.execute(
                "SELECT * FROM memory_audit_log WHERE "
                + " AND ".join(clauses)
                + " ORDER BY seq ASC LIMIT ?",
                params,
            ).fetchall()
            return [_row_to_event(row) for row in rows]
        finally:
            conn.close()

    def _query_all(
        self,
        access: Access,
        *,
        since: float | None,
        until: float | None,
    ) -> list[AuditEvent]:
        since_at = _finite_optional(since, "since")
        until_at = _finite_optional(until, "until")
        if not self.path.is_file():
            return []
        conn = _connect_path(self.path, write=False)
        try:
            if not _table_exists(conn):
                return []
            clauses = ["owner = ?"]
            params: list[Any] = [access.owner]
            if since_at is not None:
                clauses.append("ts >= ?")
                params.append(since_at)
            if until_at is not None:
                clauses.append("ts <= ?")
                params.append(until_at)
            rows = conn.execute(
                "SELECT * FROM memory_audit_log WHERE "
                + " AND ".join(clauses)
                + " ORDER BY seq ASC LIMIT ?",
                [*params, MAX_EXPORT_EVENTS],
            ).fetchall()
            return [_row_to_event(row) for row in rows]
        finally:
            conn.close()

    def export_jsonl(
        self,
        access: Access,
        *,
        since: float | None = None,
        until: float | None = None,
        include_verification: bool = True,
        now: float | None = None,
    ) -> str:
        """Return deterministic owner-scoped JSONL plus a manifest line."""
        bundle = self.export_bundle(
            access,
            since=since,
            until=until,
            include_verification=include_verification,
            now=now,
        )
        lines = [canonical_json(event) for event in bundle["events"]]
        manifest = {
            "count": bundle["count"],
            "manifest_sha256": bundle["manifest_sha256"],
            "owner": bundle["owner"],
            "type": "manifest",
        }
        if include_verification:
            manifest["verification"] = bundle["verification"]
        lines.append(canonical_json(manifest))
        return "\n".join(lines) + ("\n" if lines else "")

    def export_bundle(
        self,
        access: Access,
        *,
        since: float | None = None,
        until: float | None = None,
        include_verification: bool = True,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Return a deterministic owner-scoped export bundle."""
        if not isinstance(include_verification, bool):
            raise ValueError("include_verification must be a boolean")
        since_at = _finite_optional(since, "since")
        until_at = _finite_optional(until, "until")
        at = stamp(now)
        events = [event.to_dict() for event in self._query_all(
            access, since=since_at, until=until_at
        )]
        lines = [canonical_json(event) for event in events]
        manifest_sha256 = hashlib.sha256(
            ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
        ).hexdigest()
        payload: dict[str, Any] = {
            "count": len(events),
            "events": events,
            "generated_at": at,
            "manifest_sha256": manifest_sha256,
            "owner": access.owner,
            "since": since_at,
            "until": until_at,
        }
        if include_verification:
            payload["verification"] = self.verify_chain().to_dict()
        return payload

    def owner_event_counts(self, owner: str) -> dict[str, int]:
        """Privacy-safe per-action counts for one owner."""
        owner_text = clean(owner, "owner", 256)
        counts: dict[str, int] = {}
        if not self.path.is_file():
            return counts
        try:
            conn = _connect_path(self.path, write=False)
        except sqlite3.Error:
            return counts
        try:
            if not _table_exists(conn):
                return counts
            rows = conn.execute(
                """SELECT action, COUNT(*) AS n FROM memory_audit_log
                   WHERE owner = ? GROUP BY action ORDER BY action""",
                (owner_text,),
            ).fetchall()
            for row in rows:
                counts[str(row["action"])] = int(row["n"])
            return counts
        finally:
            conn.close()


def audit_table_present(db_path: str | Path) -> bool:
    """Return True when the companion audit table already exists."""
    path = Path(db_path)
    if not path.is_file():
        return False
    try:
        conn = _connect_path(path, write=False)
    except sqlite3.Error:
        return False
    try:
        return _table_exists(conn)
    except sqlite3.Error:
        return False
    finally:
        conn.close()


def known_audit_objects() -> tuple[frozenset[str], frozenset[str]]:
    """Companion table and index names that doctor should treat as expected."""
    return frozenset({AUDIT_TABLE}), frozenset(AUDIT_INDEXES)


def record_surface_event(
    db_path: str | Path,
    access: Access,
    action: str,
    *,
    actor: str = "",
    surface: str,
    target_id: str = "",
    outcome: str = "ok",
    detail: Mapping[str, Any] | None = None,
    now: float | None = None,
) -> AuditEvent | None:
    """Best-effort surface hook. Never stores memory text; failures stay local."""
    path = Path(db_path)
    if not path.is_file():
        return None
    try:
        log = AuditLog(path)
        return log.record(
            access.owner,
            action,
            actor=actor or access.session,
            surface=surface,
            target_id=target_id,
            scope=access,
            outcome=outcome,
            detail=detail,
            now=now,
        )
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return None
