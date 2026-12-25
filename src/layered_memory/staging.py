"""Guarded memory staging, change-set proposals, and batch review.

Zero-dependency companion over a MemoryService database. Schema v4 and
``service.py`` stay untouched: proposals live in ``memory_proposals``,
created lazily on the first write. Read-only inspection never creates
that table. Secret/PII scans record rule IDs and counts only — never
raw secret text. Visibility, expiry, owner, scope, project, and session
always go through public ``MemoryService`` APIs.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from layered_memory.audit import AuditLog
from layered_memory.graph import VALID_RELATIONS, MemoryGraph
from layered_memory.policy import scan_text
from layered_memory.service import (
    Access,
    Draft,
    MemoryService,
    clean,
    number,
    stamp,
    tokens,
)


PROPOSALS_TABLE = "memory_proposals"
PROPOSALS_INDEXES = (
    "idx_memory_proposals_scope",
    "idx_memory_proposals_fingerprint",
)
PROPOSALS_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory_proposals (
    proposal_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    project TEXT NOT NULL,
    session TEXT NOT NULL,
    action TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    proposer TEXT NOT NULL DEFAULT '',
    source_ref TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    hygiene_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    reviewed_at REAL,
    reviewer_note TEXT NOT NULL DEFAULT '',
    applied_ref TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_memory_proposals_scope
    ON memory_proposals(owner, project, session, status, created_at);
CREATE INDEX IF NOT EXISTS idx_memory_proposals_fingerprint
    ON memory_proposals(owner, project, session, fingerprint, status);
"""

VALID_ACTIONS = frozenset({"create", "correct_summary", "forget", "link"})
VALID_STATUSES = frozenset({"pending", "approved", "rejected"})
VALID_DECISIONS = frozenset({"approve", "reject"})
VALID_SCOPES = frozenset({"user", "project", "session"})
MAX_LIST_LIMIT = 500
DEFAULT_LIST_LIMIT = 100
MAX_BATCH_IDS = 100
MAX_TEXT_BYTES = 4096
MAX_NOTE_BYTES = 1024
MAX_REF_BYTES = 256
MAX_PAYLOAD_BYTES = 16_384
NEAR_DUP_THRESHOLD = 0.72
NOT_FOUND = "proposal is not visible"

_CREATE_REQUIRED = ("kind", "summary")
_CORRECT_REQUIRED = ("memory_id", "new_summary")
_FORGET_REQUIRED = ("memory_id",)
_LINK_REQUIRED = ("source_id", "target_id", "relation")


class StagingError(ValueError):
    """Structured staging failure that never echoes secret text."""

    def __init__(self, message: str, *, code: str, detail: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.detail = dict(detail or {})

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "ok": False,
            "error": str(self),
            "code": self.code,
            "detail": dict(self.detail),
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _require_finite(value: Any, name: str) -> float:
    return number(value, name)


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


def _require_id(value: Any, name: str) -> str:
    text = _optional_text(value, name, max_bytes=128, allow_empty=False)
    return text


def _canonical_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _project_key(access: Access) -> str:
    return access.project or ""


def _as_service(service: MemoryService | str | Path, *, read_only: bool) -> MemoryService:
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("staging requires a filesystem SQLite path")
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
        conn.executescript(PROPOSALS_SCHEMA)
        conn.commit()
    finally:
        conn.close()


def _hygiene_from_texts(texts: Iterable[str]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    total = 0
    for text in texts:
        if not text:
            continue
        for match in scan_text(text):
            counts[match.rule] = counts.get(match.rule, 0) + 1
            total += 1
    rule_ids = sorted(counts)
    payload = {
        "finding_count": total,
        "rule_ids": rule_ids,
        "rules": {rule: counts[rule] for rule in rule_ids},
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload


def _scan_payload_texts(action: str, payload: Mapping[str, Any], rationale: str) -> dict[str, Any]:
    texts: list[str] = [rationale]
    if action == "create":
        texts.append(str(payload.get("summary") or ""))
        texts.append(str(payload.get("kind") or ""))
    elif action == "correct_summary":
        texts.append(str(payload.get("new_summary") or ""))
    elif action == "link":
        texts.append(str(payload.get("relation") or ""))
        texts.append(str(payload.get("note") or ""))
    return _hygiene_from_texts(texts)


def _normalize_create_payload(raw: Mapping[str, Any], *, now: float) -> dict[str, Any]:
    missing = [key for key in _CREATE_REQUIRED if not str(raw.get(key) or "").strip()]
    if missing:
        raise ValueError("create payload requires kind and summary")
    kind = clean(str(raw["kind"]), "kind", 64)
    summary = clean(str(raw["summary"]), "summary", MAX_TEXT_BYTES)
    scope = raw.get("scope", "user")
    if scope is None:
        scope = "user"
    if not isinstance(scope, str) or scope not in VALID_SCOPES:
        raise ValueError("scope must be user, project, or session")
    payload: dict[str, Any] = {
        "kind": kind,
        "summary": summary,
        "scope": scope,
    }
    if "confidence" in raw and raw["confidence"] is not None:
        payload["confidence"] = _require_finite(raw["confidence"], "confidence")
    if "ttl" in raw and raw["ttl"] is not None:
        ttl = _require_finite(raw["ttl"], "ttl")
        if ttl <= 0:
            raise ValueError("ttl must be a positive finite number")
        payload["ttl"] = ttl
    if "expires_at" in raw and raw["expires_at"] is not None:
        payload["expires_at"] = _require_finite(raw["expires_at"], "expires_at")
    if "ttl" in payload and "expires_at" in payload:
        raise ValueError("create payload cannot set both ttl and expires_at")
    if "confirmed" in raw and raw["confirmed"] is not None:
        payload["confirmed"] = _require_bool(raw["confirmed"], "confirmed")
    if "fact_key" in raw and raw["fact_key"] is not None:
        payload["fact_key"] = clean(str(raw["fact_key"]), "fact_key", 256)
    # Bind ttl to a concrete expiry only at apply time; fingerprint uses the
    # operator-supplied ttl/expires_at so retries stay idempotent.
    _ = now
    encoded = _canonical_json(payload)
    if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"payload exceeds {MAX_PAYLOAD_BYTES} UTF-8 bytes")
    return payload


def _normalize_correct_payload(raw: Mapping[str, Any]) -> dict[str, Any]:
    missing = [key for key in _CORRECT_REQUIRED if not str(raw.get(key) or "").strip()]
    if missing:
        raise ValueError("correct_summary payload requires memory_id and new_summary")
    payload = {
        "memory_id": _require_id(raw["memory_id"], "memory_id"),
        "new_summary": clean(str(raw["new_summary"]), "new_summary", MAX_TEXT_BYTES),
    }
    return payload


def _normalize_forget_payload(raw: Mapping[str, Any]) -> dict[str, Any]:
    if not str(raw.get("memory_id") or "").strip():
        raise ValueError("forget payload requires memory_id")
    return {"memory_id": _require_id(raw["memory_id"], "memory_id")}


def _normalize_link_payload(raw: Mapping[str, Any]) -> dict[str, Any]:
    missing = [key for key in _LINK_REQUIRED if not str(raw.get(key) or "").strip()]
    if missing:
        raise ValueError("link payload requires source_id, target_id, and relation")
    relation = str(raw["relation"]).strip()
    if relation not in VALID_RELATIONS:
        raise ValueError("relation is not a supported graph relation")
    payload: dict[str, Any] = {
        "source_id": _require_id(raw["source_id"], "source_id"),
        "target_id": _require_id(raw["target_id"], "target_id"),
        "relation": relation,
    }
    if payload["source_id"] == payload["target_id"]:
        raise ValueError("self-loops are not allowed")
    if "note" in raw and raw["note"] is not None:
        payload["note"] = _optional_text(raw["note"], "note", max_bytes=MAX_NOTE_BYTES)
    if "weight" in raw and raw["weight"] is not None:
        payload["weight"] = _require_finite(raw["weight"], "weight")
    return payload


def normalize_payload(action: str, payload: Any, *, now: float) -> dict[str, Any]:
    if not isinstance(payload, Mapping):
        raise ValueError("payload must be a JSON object")
    if action == "create":
        return _normalize_create_payload(payload, now=now)
    if action == "correct_summary":
        return _normalize_correct_payload(payload)
    if action == "forget":
        return _normalize_forget_payload(payload)
    if action == "link":
        return _normalize_link_payload(payload)
    raise ValueError("action must be create, correct_summary, forget, or link")


def proposal_fingerprint(action: str, payload: Mapping[str, Any]) -> str:
    blob = _canonical_json({"action": action, "payload": dict(payload)})
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _row_to_public(row: sqlite3.Row, *, preview: Mapping[str, Any] | None = None) -> dict[str, Any]:
    payload = json.loads(str(row["payload_json"]))
    hygiene = json.loads(str(row["hygiene_json"]))
    item = {
        "proposal_id": str(row["proposal_id"]),
        "owner": str(row["owner"]),
        "project": str(row["project"]) or None,
        "session": str(row["session"]),
        "action": str(row["action"]),
        "payload": payload,
        "fingerprint": str(row["fingerprint"]),
        "proposer": str(row["proposer"]),
        "source_ref": str(row["source_ref"]),
        "rationale": str(row["rationale"]),
        "status": str(row["status"]),
        "hygiene": hygiene,
        "created_at": float(row["created_at"]),
        "reviewed_at": None if row["reviewed_at"] is None else float(row["reviewed_at"]),
        "reviewer_note": str(row["reviewer_note"]),
        "applied_ref": str(row["applied_ref"]),
        "deduplicated": False,
    }
    if preview is not None:
        item["preview"] = dict(preview)
    json.dumps(item, ensure_ascii=False, allow_nan=False)
    return item


def _scope_clause(access: Access) -> tuple[str, tuple[Any, ...]]:
    return (
        "owner = ? AND project = ? AND session = ?",
        (access.owner, _project_key(access), access.session),
    )


def _load_scoped(
    conn: sqlite3.Connection,
    access: Access,
    proposal_id: str,
) -> sqlite3.Row | None:
    clause, params = _scope_clause(access)
    return conn.execute(
        f"SELECT * FROM memory_proposals WHERE proposal_id = ? AND {clause}",
        (proposal_id, *params),
    ).fetchone()


def _visible_l1(
    service: MemoryService,
    access: Access,
    now: float,
) -> list[tuple[str, str]]:
    path = Path(service.path)
    if not path.is_file():
        return []
    try:
        conn = _connect(path, write=False)
    except sqlite3.Error:
        return []
    try:
        rows = conn.execute(
            """SELECT id FROM memories
               WHERE owner = ? AND forgotten = 0
               ORDER BY id ASC
               LIMIT 2000""",
            (access.owner,),
        ).fetchall()
    finally:
        conn.close()
    visible: list[tuple[str, str]] = []
    for row in rows:
        hit = service.get_memory(access, str(row["id"]), now=now)
        if hit is None or hit.summary is None:
            continue
        visible.append((str(hit.memory_id), str(hit.summary)))
    return visible


def _jaccard(left: str, right: str) -> float:
    a = set(tokens(left))
    b = set(tokens(right))
    if not a or not b:
        return 1.0 if left.strip().lower() == right.strip().lower() and left.strip() else 0.0
    inter = len(a & b)
    union = len(a | b)
    return float(inter) / float(union) if union else 0.0


def preview_create_conflicts(
    service: MemoryService,
    access: Access,
    summary: str,
    *,
    now: float,
) -> dict[str, Any]:
    """Read-only near-duplicate / conflict preview against scoped L1 memories."""
    folded = " ".join(summary.strip().lower().split())
    exact: list[dict[str, Any]] = []
    near: list[dict[str, Any]] = []
    for memory_id, existing in _visible_l1(service, access, now):
        other = " ".join(existing.strip().lower().split())
        score = _jaccard(summary, existing)
        item = {"memory_id": memory_id, "score": round(score, 6)}
        if other == folded:
            exact.append(item)
        elif score >= NEAR_DUP_THRESHOLD:
            near.append(item)
    exact.sort(key=lambda item: item["memory_id"])
    near.sort(key=lambda item: (-float(item["score"]), item["memory_id"]))
    payload = {
        "exact_match_count": len(exact),
        "near_duplicate_count": len(near),
        "exact_matches": exact[:20],
        "near_duplicates": near[:20],
        "conflict": bool(exact),
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload


def _maybe_preview(
    service: MemoryService,
    access: Access,
    item: Mapping[str, Any],
    *,
    include_preview: bool,
    now: float,
) -> dict[str, Any] | None:
    if not include_preview or item.get("action") != "create":
        return None
    payload = item.get("payload") or {}
    summary = str(payload.get("summary") or "")
    if not summary:
        return None
    return preview_create_conflicts(service, access, summary, now=now)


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
    outcome: str = "ok",
) -> None:
    AuditLog(service).record(
        access.owner,
        action,
        actor=actor or access.session,
        surface=surface,
        target_id=target_id,
        scope=access,
        outcome=outcome,
        detail=dict(detail),
        now=now,
    )


def propose_change(
    service: MemoryService | str | Path,
    access: Access,
    action: str,
    payload: Mapping[str, Any],
    *,
    proposer: str = "",
    source_ref: str = "",
    rationale: str = "",
    now: float | None = None,
    surface: str = "api",
    actor: str = "",
) -> dict[str, Any]:
    """Stage a guarded change-set proposal. Idempotent for identical pending rows."""
    if not isinstance(action, str) or action not in VALID_ACTIONS:
        raise ValueError("action must be create, correct_summary, forget, or link")
    at = stamp(now)
    normalized = normalize_payload(action, payload, now=at)
    proposer_text = _optional_text(proposer, "proposer", max_bytes=MAX_REF_BYTES)
    source_text = _optional_text(source_ref, "source_ref", max_bytes=MAX_REF_BYTES)
    rationale_text = _optional_text(rationale, "rationale", max_bytes=MAX_NOTE_BYTES)
    hygiene = _scan_payload_texts(action, normalized, rationale_text)
    fingerprint = proposal_fingerprint(action, normalized)
    if "memory:write" not in access.permissions:
        raise PermissionError("memory:write is required")
    svc = _as_service(service, read_only=False)
    if getattr(svc, "_read_only", False):
        raise PermissionError("read-only service cannot write to the database")
    _ensure_schema(svc.path)
    conn = _connect(svc.path, write=True)
    try:
        conn.execute("BEGIN IMMEDIATE")
        clause, params = _scope_clause(access)
        existing = conn.execute(
            f"""SELECT * FROM memory_proposals
                WHERE {clause} AND fingerprint = ? AND status = 'pending'
                ORDER BY created_at ASC, proposal_id ASC
                LIMIT 1""",
            (*params, fingerprint),
        ).fetchone()
        if existing is not None:
            conn.execute("COMMIT")
            item = _row_to_public(existing)
            item["deduplicated"] = True
            return item
        proposal_id = "prop_" + uuid.uuid4().hex
        conn.execute(
            """INSERT INTO memory_proposals (
                   proposal_id, owner, project, session, action, payload_json,
                   fingerprint, proposer, source_ref, rationale, status,
                   hygiene_json, created_at, reviewed_at, reviewer_note, applied_ref
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, '', '')""",
            (
                proposal_id,
                access.owner,
                _project_key(access),
                access.session,
                action,
                _canonical_json(normalized),
                fingerprint,
                proposer_text,
                source_text,
                rationale_text,
                _canonical_json(hygiene),
                at,
            ),
        )
        row = conn.execute(
            "SELECT * FROM memory_proposals WHERE proposal_id = ?",
            (proposal_id,),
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
    _record_audit(
        svc,
        access,
        "proposal_create",
        target_id=proposal_id,
        surface=surface,
        actor=actor or proposer_text or access.session,
        detail={
            "count": int(hygiene["finding_count"]),
            "status": "pending",
            "skipped_duplicate": 0,
            "dry_run": False,
        },
        now=at,
    )
    return item


def list_proposals(
    service: MemoryService | str | Path,
    access: Access,
    *,
    status: str | None = None,
    limit: int = DEFAULT_LIST_LIMIT,
    include_preview: bool = False,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """List scoped proposals. Missing table returns [] with zero writes."""
    at = stamp(now)
    preview = _require_bool(include_preview, "include_preview")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > MAX_LIST_LIMIT:
        raise ValueError(f"limit must be an integer in [1, {MAX_LIST_LIMIT}]")
    if status is not None:
        if not isinstance(status, str) or status not in VALID_STATUSES:
            raise ValueError("status must be pending, approved, or rejected")
    path: Path
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("staging requires a filesystem SQLite path")
        path = Path(service.path)
        reader = service if getattr(service, "_read_only", False) else MemoryService(service.path, read_only=True)
    else:
        path = Path(service)
        if not path.is_file():
            return []
        reader = MemoryService(path, read_only=True)
    if not path.is_file():
        return []
    try:
        conn = _connect(path, write=False)
    except sqlite3.Error:
        return []
    try:
        if not _table_exists(conn, PROPOSALS_TABLE):
            return []
        clause, params = _scope_clause(access)
        sql = f"SELECT * FROM memory_proposals WHERE {clause}"
        args: list[Any] = list(params)
        if status is not None:
            sql += " AND status = ?"
            args.append(status)
        sql += " ORDER BY created_at ASC, proposal_id ASC LIMIT ?"
        args.append(limit)
        rows = conn.execute(sql, args).fetchall()
    finally:
        conn.close()
    items: list[dict[str, Any]] = []
    for row in rows:
        item = _row_to_public(row)
        extra = _maybe_preview(reader, access, item, include_preview=preview, now=at)
        if extra is not None:
            item["preview"] = extra
        items.append(item)
    return items


def get_proposal(
    service: MemoryService | str | Path,
    access: Access,
    proposal_id: str,
    *,
    include_preview: bool = False,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Fetch one scoped proposal. Cross-scope ids return None with no leakage."""
    at = stamp(now)
    preview = _require_bool(include_preview, "include_preview")
    pid = _require_id(proposal_id, "proposal_id")
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("staging requires a filesystem SQLite path")
        path = Path(service.path)
        reader = service if getattr(service, "_read_only", False) else MemoryService(service.path, read_only=True)
    else:
        path = Path(service)
        if not path.is_file():
            return None
        reader = MemoryService(path, read_only=True)
    if not path.is_file():
        return None
    try:
        conn = _connect(path, write=False)
    except sqlite3.Error:
        return None
    try:
        if not _table_exists(conn, PROPOSALS_TABLE):
            return None
        row = _load_scoped(conn, access, pid)
    finally:
        conn.close()
    if row is None:
        return None
    item = _row_to_public(row)
    extra = _maybe_preview(reader, access, item, include_preview=preview, now=at)
    if extra is not None:
        item["preview"] = extra
    return item


def _require_write_for_action(access: Access, action: str) -> None:
    if action == "forget":
        if "memory:forget" not in access.permissions:
            raise PermissionError("memory:forget is required")
        return
    if "memory:write" not in access.permissions:
        raise PermissionError("memory:write is required")
    if action == "create" and "conversation:write" not in access.permissions:
        raise PermissionError("conversation:write is required")


def _create_live_memory(
    service: MemoryService,
    access: Access,
    payload: Mapping[str, Any],
    *,
    proposal_id: str,
    now: float,
) -> str:
    summary = str(payload["summary"])
    kind = str(payload["kind"])
    scope = str(payload.get("scope") or "user")
    if scope == "project" and access.project is None:
        raise ValueError("invalid scope for this access context")
    fact_key = str(payload.get("fact_key") or ("staging:" + hashlib.sha256(summary.encode("utf-8")).hexdigest()[:24]))
    source_key = f"staging:{proposal_id}"
    point_id = service.record_point(
        access,
        summary,
        summary,
        source_key=source_key,
        now=now,
    )
    expires_at = payload.get("expires_at")
    if payload.get("ttl") is not None:
        expires_at = now + float(payload["ttl"])
    admission = service.consolidate(
        access,
        point_id,
        Draft(
            summary,
            fact_key,
            scope=scope,
            kind=kind,
            expires_at=None if expires_at is None else float(expires_at),
        ),
        admission_score=float(payload.get("confidence", 1.0)),
        now=now,
    )
    if admission.memory_id is None or admission.status == "rejected":
        raise ValueError("admission rejected")
    memory_id = str(admission.memory_id)
    if payload.get("confirmed"):
        hit = service.get_memory(access, memory_id, now=now)
        if hit is None:
            raise LookupError(NOT_FOUND)
        confirmed = service.confirm_memory(access, memory_id, hit.version, now=now)
        if confirmed is None:
            raise ValueError("confirm rejected")
    return memory_id


def _apply_live_change(
    service: MemoryService,
    access: Access,
    action: str,
    payload: Mapping[str, Any],
    *,
    proposal_id: str,
    now: float,
) -> str:
    _require_write_for_action(access, action)
    if action == "create":
        return _create_live_memory(service, access, payload, proposal_id=proposal_id, now=now)
    if action == "correct_summary":
        memory_id = str(payload["memory_id"])
        hit = service.get_memory(access, memory_id, now=now)
        if hit is None:
            raise LookupError(NOT_FOUND)
        version = service.correct_summary(
            access, memory_id, hit.version, str(payload["new_summary"]), now=now
        )
        if version is None:
            raise LookupError(NOT_FOUND)
        return memory_id
    if action == "forget":
        memory_id = str(payload["memory_id"])
        forgotten = service.forget_memory(access, memory_id, now=now)
        if not forgotten:
            raise LookupError(NOT_FOUND)
        return memory_id
    if action == "link":
        graph = MemoryGraph(service)
        linked = graph.link(
            access,
            str(payload["source_id"]),
            str(payload["target_id"]),
            str(payload["relation"]),
            weight=float(payload.get("weight", 1.0)),
            note=str(payload.get("note") or ""),
            now=now,
        )
        return (
            f"{linked.get('src_id', payload['source_id'])}:"
            f"{linked.get('dst_id', payload['target_id'])}:"
            f"{linked.get('relation', payload['relation'])}"
        )
    raise ValueError("action must be create, correct_summary, forget, or link")


def _preview_apply(
    service: MemoryService,
    access: Access,
    item: Mapping[str, Any],
    *,
    now: float,
) -> dict[str, Any]:
    action = str(item["action"])
    payload = dict(item["payload"])
    preview: dict[str, Any] = {"action": action, "would_apply": True}
    if action == "create":
        preview["conflicts"] = preview_create_conflicts(
            service, access, str(payload.get("summary") or ""), now=now
        )
    elif action in {"correct_summary", "forget"}:
        hit = service.get_memory(access, str(payload["memory_id"]), now=now)
        preview["target_visible"] = hit is not None
        preview["would_apply"] = hit is not None
    elif action == "link":
        src = service.get_memory(access, str(payload["source_id"]), now=now)
        dst = service.get_memory(access, str(payload["target_id"]), now=now)
        preview["source_visible"] = src is not None
        preview["target_visible"] = dst is not None
        preview["would_apply"] = src is not None and dst is not None
    json.dumps(preview, ensure_ascii=False, allow_nan=False)
    return preview


def review_proposal(
    service: MemoryService | str | Path,
    access: Access,
    proposal_id: str,
    decision: str,
    *,
    dry_run: bool = True,
    allow_secrets: bool = False,
    reviewer_note: str = "",
    now: float | None = None,
    surface: str = "api",
    actor: str = "",
) -> dict[str, Any]:
    """Approve or reject one proposal. Default dry-run performs zero writes."""
    if not isinstance(decision, str) or decision not in VALID_DECISIONS:
        raise ValueError("decision must be approve or reject")
    dry = _require_bool(dry_run, "dry_run")
    secrets_ok = _require_bool(allow_secrets, "allow_secrets")
    note = _optional_text(reviewer_note, "reviewer_note", max_bytes=MAX_NOTE_BYTES)
    at = stamp(now)
    pid = _require_id(proposal_id, "proposal_id")

    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("staging requires a filesystem SQLite path")
        path = Path(service.path)
    else:
        path = Path(service)
    if not path.is_file():
        raise LookupError(NOT_FOUND)

    reader = MemoryService(path, read_only=True)
    try:
        conn = _connect(path, write=False)
    except sqlite3.Error as exc:
        raise LookupError(NOT_FOUND) from exc
    try:
        if not _table_exists(conn, PROPOSALS_TABLE):
            raise LookupError(NOT_FOUND)
        row = _load_scoped(conn, access, pid)
    finally:
        conn.close()
    if row is None:
        raise LookupError(NOT_FOUND)
    item = _row_to_public(row)
    if item["status"] != "pending":
        raise StagingError(
            "proposal is already reviewed",
            code="already_reviewed",
            detail={"status": item["status"]},
        )
    hygiene = item["hygiene"] if isinstance(item["hygiene"], dict) else {}
    finding_count = int(hygiene.get("finding_count") or 0)
    rule_ids = list(hygiene.get("rule_ids") or [])
    if decision == "approve" and finding_count > 0 and not secrets_ok:
        raise StagingError(
            "approval blocked by secret or PII findings",
            code="secrets_blocked",
            detail={
                "finding_count": finding_count,
                "rule_ids": rule_ids,
            },
        )

    preview = _preview_apply(reader, access, item, now=at)
    result = {
        "proposal_id": pid,
        "decision": decision,
        "dry_run": dry,
        "status": item["status"],
        "action": item["action"],
        "hygiene": {
            "finding_count": finding_count,
            "rule_ids": rule_ids,
        },
        "preview": preview,
        "applied_ref": "",
        "reviewed_at": None,
    }
    if dry:
        json.dumps(result, ensure_ascii=False, allow_nan=False)
        return result

    writer = _as_service(service if isinstance(service, MemoryService) and not getattr(service, "_read_only", False) else path, read_only=False)
    if getattr(writer, "_read_only", False):
        raise PermissionError("read-only service cannot write to the database")

    applied_ref = ""
    new_status = "rejected" if decision == "reject" else "approved"
    if decision == "approve":
        applied_ref = _apply_live_change(
            writer,
            access,
            str(item["action"]),
            item["payload"],
            proposal_id=pid,
            now=at,
        )
        new_status = "approved"

    conn = _connect(path, write=True)
    try:
        conn.execute("BEGIN IMMEDIATE")
        current = _load_scoped(conn, access, pid)
        if current is None:
            conn.execute("ROLLBACK")
            raise LookupError(NOT_FOUND)
        if str(current["status"]) != "pending":
            conn.execute("ROLLBACK")
            raise StagingError(
                "proposal is already reviewed",
                code="already_reviewed",
                detail={"status": str(current["status"])},
            )
        conn.execute(
            """UPDATE memory_proposals
               SET status = ?, reviewed_at = ?, reviewer_note = ?, applied_ref = ?
               WHERE proposal_id = ?""",
            (new_status, at, note, applied_ref, pid),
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

    audit_action = "proposal_approve" if decision == "approve" else "proposal_reject"
    _record_audit(
        writer,
        access,
        audit_action,
        target_id=pid,
        surface=surface,
        actor=actor or access.session,
        detail={
            "count": finding_count,
            "status": new_status,
            "dry_run": False,
        },
        now=at,
    )
    result.update(
        {
            "dry_run": False,
            "status": new_status,
            "applied_ref": applied_ref,
            "reviewed_at": at,
        }
    )
    json.dumps(result, ensure_ascii=False, allow_nan=False)
    return result


def batch_review_proposals(
    service: MemoryService | str | Path,
    access: Access,
    proposal_ids: Sequence[str],
    decision: str,
    *,
    dry_run: bool = True,
    allow_secrets: bool = False,
    reviewer_note: str = "",
    now: float | None = None,
    surface: str = "api",
    actor: str = "",
) -> dict[str, Any]:
    """Review multiple proposals and return per-id outcomes plus aggregate counts."""
    if not isinstance(proposal_ids, Sequence) or isinstance(proposal_ids, (str, bytes)):
        raise ValueError("proposal_ids must be a list of strings")
    if len(proposal_ids) < 1 or len(proposal_ids) > MAX_BATCH_IDS:
        raise ValueError(f"proposal_ids must contain 1 to {MAX_BATCH_IDS} ids")
    dry = _require_bool(dry_run, "dry_run")
    outcomes: list[dict[str, Any]] = []
    approved = 0
    rejected = 0
    blocked = 0
    missing = 0
    failed = 0
    for raw_id in proposal_ids:
        try:
            outcome = review_proposal(
                service,
                access,
                str(raw_id),
                decision,
                dry_run=dry,
                allow_secrets=allow_secrets,
                reviewer_note=reviewer_note,
                now=now,
                surface=surface,
                actor=actor,
            )
            outcomes.append({"ok": True, **outcome})
            if decision == "approve":
                approved += 1
            else:
                rejected += 1
        except LookupError:
            missing += 1
            outcomes.append(
                {
                    "ok": False,
                    "proposal_id": str(raw_id),
                    "error": NOT_FOUND,
                    "code": "not_found",
                }
            )
        except StagingError as exc:
            if exc.code == "secrets_blocked":
                blocked += 1
            else:
                failed += 1
            outcomes.append({"proposal_id": str(raw_id), **exc.to_dict()})
        except (ValueError, PermissionError) as exc:
            failed += 1
            outcomes.append(
                {
                    "ok": False,
                    "proposal_id": str(raw_id),
                    "error": str(exc),
                    "code": type(exc).__name__,
                }
            )
    payload = {
        "dry_run": dry,
        "decision": decision,
        "count": len(outcomes),
        "approved": approved,
        "rejected": rejected,
        "blocked": blocked,
        "missing": missing,
        "failed": failed,
        "outcomes": outcomes,
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload


def inspect_proposal_counts(
    db_path: str | Path,
    *,
    owner: str | None = None,
) -> dict[str, Any]:
    """Privacy-safe pending proposal counts. Never creates ``memory_proposals``."""
    path = Path(db_path)
    empty = {
        "available": False,
        "pending_count": 0,
        "approved_count": 0,
        "rejected_count": 0,
        "total_count": 0,
    }
    if not path.is_file():
        return empty
    try:
        conn = _connect(path, write=False)
    except sqlite3.Error:
        return empty
    try:
        if not _table_exists(conn, PROPOSALS_TABLE):
            return empty
        if owner is None:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS n FROM memory_proposals GROUP BY status"
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT status, COUNT(*) AS n FROM memory_proposals
                   WHERE owner = ? GROUP BY status""",
                (owner,),
            ).fetchall()
    finally:
        conn.close()
    counts = {str(row["status"]): int(row["n"]) for row in rows}
    pending = counts.get("pending", 0)
    approved = counts.get("approved", 0)
    rejected = counts.get("rejected", 0)
    payload = {
        "available": True,
        "pending_count": pending,
        "approved_count": approved,
        "rejected_count": rejected,
        "total_count": pending + approved + rejected,
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload
