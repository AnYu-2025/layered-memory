"""Verified multi-agent handoff packets for Access-scoped L1 memories.

Zero-dependency companion over a MemoryService database. Export is strictly
read-only: it never writes memory rows and never creates ``memory_links`` or
``memory_audit_log``. Visibility, expiry, owner, scope, project, and session
always go through public ``MemoryService`` APIs. Packets carry L1 summaries
only — never raw L2 field values or evidence text. Secret patterns are
redacted by default so credentials cannot cross agent boundaries.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from layered_memory.audit import AuditLog
from layered_memory.graph import GRAPH_TABLE, VALID_RELATIONS, MemoryGraph
from layered_memory.packer import estimate_tokens
from layered_memory.policy import redact_text
from layered_memory.service import (
    Access,
    Draft,
    MemoryService,
    bounded_int,
    clean,
    stamp,
)


SCHEMA = "layered-memory.handoff.v1"
MAX_PACKET_BYTES = 1_048_576
DEFAULT_BUDGET_TOKENS = 4000
MIN_BUDGET_TOKENS = 32
MAX_BUDGET_TOKENS = 1_000_000
MAX_QUERY_BYTES = 4096
MAX_TITLE_BYTES = 256
MAX_SCAN_MEMORIES = 500
MAX_ITEMS = 200
MAX_LINKS = 500
MAX_SUMMARY_BYTES = 4096
MAX_KEY_BYTES = 256
MAX_NOTE_BYTES = 1024
MAX_ID_BYTES = 128
VALID_SCOPES = frozenset({"user", "project", "session"})
SCOPE_ORDER = ("user", "project", "session")
_SHA256_HEX = frozenset("0123456789abcdef")
_REQUIRED_TOP = ("schema", "items", "links", "integrity_sha256")


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _require_budget(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"budget_tokens must be an integer in "
            f"[{MIN_BUDGET_TOKENS}, {MAX_BUDGET_TOKENS}]"
        )
    if value < MIN_BUDGET_TOKENS or value > MAX_BUDGET_TOKENS:
        raise ValueError(
            f"budget_tokens must be an integer in "
            f"[{MIN_BUDGET_TOKENS}, {MAX_BUDGET_TOKENS}]"
        )
    return value


def _require_query(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("query must be a string")
    if len(value.encode("utf-8")) > MAX_QUERY_BYTES:
        raise ValueError(f"query exceeds {MAX_QUERY_BYTES} UTF-8 bytes")
    if "\x00" in value:
        raise ValueError("query contains NUL bytes")
    return value


def _require_title(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("title must be a string")
    if "\x00" in value:
        raise ValueError("title contains NUL bytes")
    text = value.strip()
    if len(text.encode("utf-8")) > MAX_TITLE_BYTES:
        raise ValueError(f"title exceeds {MAX_TITLE_BYTES} UTF-8 bytes")
    return text


def _require_scopes(value: Any) -> tuple[str, ...] | None:
    if value is None:
        return None
    if isinstance(value, str):
        items: Sequence[Any] = (value,)
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        items = value
    else:
        raise ValueError("scopes must be a list of user, project, or session")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, str) or item not in VALID_SCOPES:
            raise ValueError("scopes must be a list of user, project, or session")
        if item not in seen:
            cleaned.append(item)
            seen.add(item)
    return tuple(cleaned)


def _require_scope(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in VALID_SCOPES:
        raise ValueError("scope must be user, project, or session")
    return value


def _as_service(
    service: MemoryService | str | Path,
    *,
    read_only: bool,
) -> MemoryService:
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("handoff requires a filesystem SQLite path")
        return service
    return MemoryService(service, read_only=read_only)


def _connect_ro(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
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


def normalize_key(value: str | None) -> str:
    if not value:
        return ""
    return " ".join(value.strip().lower().split())


def normalize_summary(value: str) -> str:
    return " ".join(value.strip().lower().split())


def item_fingerprint(summary: str, key: str | None) -> str:
    payload = normalize_key(key) + "\n" + normalize_summary(summary)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def provenance_key(fingerprint: str) -> str:
    return "handoff:" + fingerprint[:32]


def _canonical_bytes(payload: Mapping[str, Any]) -> bytes:
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return encoded.encode("utf-8")


def canonical_integrity(payload: Mapping[str, Any]) -> str:
    body = {key: value for key, value in payload.items() if key != "integrity_sha256"}
    return hashlib.sha256(_canonical_bytes(body)).hexdigest()


def dump_handoff_packet(packet: Mapping[str, Any]) -> str:
    """Serialize a packet with ``allow_nan=False`` and stable key order."""
    return json.dumps(
        packet,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        indent=2,
    ) + "\n"


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"JSON numbers must be finite (got {value})")


def load_handoff_bytes(raw: bytes, *, max_bytes: int = MAX_PACKET_BYTES) -> dict[str, Any]:
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("handoff payload must be bytes")
    if len(raw) > max_bytes:
        raise ValueError(f"handoff payload exceeds {max_bytes} bytes")
    if b"\x00" in raw:
        raise ValueError("handoff payload contains NUL bytes")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("handoff payload is not valid UTF-8") from exc
    return load_handoff_text(text, max_bytes=max_bytes)


def load_handoff_text(text: str, *, max_bytes: int = MAX_PACKET_BYTES) -> dict[str, Any]:
    if not isinstance(text, str):
        raise ValueError("handoff payload must be a string")
    encoded = text.encode("utf-8")
    if len(encoded) > max_bytes:
        raise ValueError(f"handoff payload exceeds {max_bytes} bytes")
    if "\x00" in text:
        raise ValueError("handoff payload contains NUL bytes")
    loaded = json.loads(text, parse_constant=_reject_json_constant)
    if not isinstance(loaded, dict):
        raise ValueError("handoff packet must be a JSON object")
    return loaded


def _walk_unsafe(value: Any, *, path: str) -> str | None:
    if isinstance(value, str):
        if "\x00" in value:
            return f"{path} contains NUL bytes"
        return None
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return None
    if isinstance(value, float):
        if not math.isfinite(value):
            return f"{path} is not a finite number"
        return None
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                return f"{path} has a non-string key"
            if "\x00" in key:
                return f"{path} key contains NUL bytes"
            found = _walk_unsafe(item, path=f"{path}.{key}")
            if found:
                return found
        return None
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        for index, item in enumerate(value):
            found = _walk_unsafe(item, path=f"{path}[{index}]")
            if found:
                return found
        return None
    return f"{path} has unsupported type {type(value).__name__}"


def _maybe_redact(text: str, *, enabled: bool) -> str:
    if not enabled or not text:
        return text
    return redact_text(text)


@dataclass(frozen=True)
class HandoffVerifyResult:
    valid: bool
    item_count: int
    link_count: int
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "valid": self.valid,
            "item_count": self.item_count,
            "link_count": self.link_count,
            "errors": list(self.errors),
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class HandoffImportResult:
    dry_run: bool
    created: int
    skipped: int
    links_created: int
    planned_create: int
    planned_skip: int
    planned_links: int
    created_ids: tuple[str, ...]
    skipped_ids: tuple[str, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "dry_run": self.dry_run,
            "created": self.created,
            "skipped": self.skipped,
            "links_created": self.links_created,
            "planned_create": self.planned_create,
            "planned_skip": self.planned_skip,
            "planned_links": self.planned_links,
            "created_ids": list(self.created_ids),
            "skipped_ids": list(self.skipped_ids),
            "errors": list(self.errors),
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class _VisibleMemory:
    memory_id: str
    scope: str
    key: str
    summary: str
    started: float
    score: float
    permanent: bool


def _meta_for(path: Path, memory_id: str) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return None
    try:
        row = conn.execute(
            """SELECT id, fact_key, canonical_key, scope, started, permanent
               FROM memories WHERE id = ?""",
            (memory_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    key = ""
    if row["canonical_key"]:
        key = str(row["canonical_key"])
    elif row["fact_key"]:
        key = str(row["fact_key"])
    return {
        "key": key,
        "scope": str(row["scope"]),
        "started": float(row["started"] or 0.0),
        "permanent": bool(row["permanent"]),
    }


def _scan_owner_ids(path: Path, owner: str) -> list[tuple[str, float]]:
    if not path.is_file():
        return []
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return []
    try:
        rows = conn.execute(
            """SELECT id, started
               FROM memories
               WHERE owner = ? AND forgotten = 0
               ORDER BY started DESC, id DESC
               LIMIT ?""",
            (owner, MAX_SCAN_MEMORIES),
        ).fetchall()
    finally:
        conn.close()
    return [(str(row["id"]), float(row["started"] or 0.0)) for row in rows]


def _visible_from_id(
    service: MemoryService,
    access: Access,
    memory_id: str,
    *,
    now: float,
    score: float,
) -> _VisibleMemory | None:
    hit = service.get_memory(access, memory_id, now=now)
    if hit is None or hit.summary is None:
        return None
    meta = _meta_for(Path(service.path), memory_id)
    if meta is None:
        return None
    return _VisibleMemory(
        memory_id=memory_id,
        scope=str(meta["scope"]),
        key=str(meta["key"]),
        summary=str(hit.summary),
        started=float(meta["started"]),
        score=score,
        permanent=bool(hit.permanent or meta["permanent"]),
    )


def _collect_visible(
    service: MemoryService,
    access: Access,
    query: str,
    *,
    scopes: tuple[str, ...] | None,
    now: float,
) -> list[_VisibleMemory]:
    found: dict[str, _VisibleMemory] = {}
    if query.strip():
        search = service.search(access, query, limit=50, now=now)
        for hit in search.hits:
            item = _visible_from_id(
                service,
                access,
                hit.memory_id,
                now=now,
                score=float(hit.score) if math.isfinite(float(hit.score)) else 0.0,
            )
            if item is None:
                continue
            found[item.memory_id] = item
    else:
        for memory_id, started in _scan_owner_ids(Path(service.path), access.owner):
            recency = (1.0 if started else 0.8) + min(started, 1e12) * 1e-15
            item = _visible_from_id(
                service, access, memory_id, now=now, score=recency
            )
            if item is None:
                continue
            found[item.memory_id] = item
    selected = list(found.values())
    if scopes is not None:
        allowed = set(scopes)
        selected = [item for item in selected if item.scope in allowed]
    selected.sort(
        key=lambda item: (
            -item.score,
            0 if item.permanent else 1,
            item.memory_id,
        )
    )
    return selected


def _suppress_superseded(
    path: Path,
    owner: str,
    candidates: list[_VisibleMemory],
) -> list[_VisibleMemory]:
    if not candidates or not path.is_file():
        return candidates
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return candidates
    try:
        if not _table_exists(conn, GRAPH_TABLE):
            return candidates
        ids = [item.memory_id for item in candidates]
        rows = []
        for start in range(0, len(ids), 400):
            chunk = ids[start : start + 400]
            placeholders = ",".join("?" for _ in chunk)
            rows.extend(
                conn.execute(
                    f"""SELECT src_id, dst_id FROM memory_links
                        WHERE owner = ? AND relation = 'supersedes'
                          AND src_id IN ({placeholders})
                        ORDER BY src_id, dst_id""",
                    (owner, *chunk),
                ).fetchall()
            )
    finally:
        conn.close()
    visible_ids = {item.memory_id for item in candidates}
    superseded: set[str] = set()
    for row in rows:
        src = str(row["src_id"])
        dst = str(row["dst_id"])
        if src in visible_ids and dst in visible_ids and src != dst:
            superseded.add(dst)
    if not superseded:
        return candidates
    return [item for item in candidates if item.memory_id not in superseded]


def _internal_links(
    path: Path,
    owner: str,
    selected_ids: set[str],
    *,
    redact_secrets: bool,
) -> list[dict[str, Any]]:
    if not selected_ids or not path.is_file():
        return []
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return []
    try:
        if not _table_exists(conn, GRAPH_TABLE):
            return []
        ids = sorted(selected_ids)
        rows = []
        for start in range(0, len(ids), 400):
            chunk = ids[start : start + 400]
            placeholders = ",".join("?" for _ in chunk)
            rows.extend(
                conn.execute(
                    f"""SELECT src_id, dst_id, relation, weight, note
                        FROM memory_links
                        WHERE owner = ?
                          AND src_id IN ({placeholders})
                        ORDER BY src_id, dst_id, relation""",
                    (owner, *chunk),
                ).fetchall()
            )
    finally:
        conn.close()
    rows.sort(key=lambda row: (str(row["src_id"]), str(row["dst_id"]), str(row["relation"])))
    links: list[dict[str, Any]] = []
    for row in rows:
        src = str(row["src_id"])
        dst = str(row["dst_id"])
        if src not in selected_ids or dst not in selected_ids or src == dst:
            continue
        relation = str(row["relation"])
        if relation not in VALID_RELATIONS:
            continue
        weight = float(row["weight"])
        if not math.isfinite(weight):
            continue
        note = _maybe_redact(str(row["note"] or ""), enabled=redact_secrets)
        links.append(
            {
                "src_id": src,
                "dst_id": dst,
                "relation": relation,
                "weight": weight,
                "note": note,
            }
        )
        if len(links) >= MAX_LINKS:
            break
    return links


def _select_budget(
    candidates: list[_VisibleMemory],
    *,
    budget_tokens: int,
    redact_secrets: bool,
) -> tuple[list[dict[str, Any]], int]:
    items: list[dict[str, Any]] = []
    used = 0
    for candidate in candidates:
        if len(items) >= MAX_ITEMS:
            break
        summary = _maybe_redact(candidate.summary, enabled=redact_secrets)
        key = _maybe_redact(candidate.key, enabled=redact_secrets)
        cost = estimate_tokens(summary) + (estimate_tokens(key) if key else 0)
        if cost <= 0:
            continue
        if used + cost > budget_tokens:
            continue
        fingerprint = item_fingerprint(summary, key or None)
        items.append(
            {
                "id": candidate.memory_id,
                "key": key,
                "scope": candidate.scope,
                "summary": summary,
                "note": "",
                "fingerprint": fingerprint,
                "estimated_tokens": cost,
            }
        )
        used += cost
    items.sort(key=lambda item: (SCOPE_ORDER.index(item["scope"]) if item["scope"] in SCOPE_ORDER else 99, item["id"]))
    return items, used


def create_handoff_packet(
    service: MemoryService | str | Path,
    access: Access,
    *,
    query: str = "",
    scopes: Sequence[str] | str | None = None,
    budget_tokens: int = DEFAULT_BUDGET_TOKENS,
    title: str | None = None,
    redact_secrets: bool = True,
    now: float | None = None,
) -> dict[str, Any]:
    """Export a verified, Access-scoped L1 handoff packet. Read-only."""
    svc = _as_service(service, read_only=True)
    query_text = _require_query(query)
    scope_filter = _require_scopes(scopes)
    budget = _require_budget(budget_tokens)
    title_text = _require_title(title)
    redact = _require_bool(redact_secrets, "redact_secrets")
    at = stamp(now)

    candidates = _collect_visible(
        svc, access, query_text, scopes=scope_filter, now=at
    )
    candidates = _suppress_superseded(Path(svc.path), access.owner, candidates)
    items, used = _select_budget(
        candidates, budget_tokens=budget, redact_secrets=redact
    )
    selected_ids = {str(item["id"]) for item in items}
    links = _internal_links(
        Path(svc.path),
        access.owner,
        selected_ids,
        redact_secrets=redact,
    )
    packet: dict[str, Any] = {
        "schema": SCHEMA,
        "title": title_text,
        "created_at": at,
        "budget_tokens": budget,
        "used_tokens": used,
        "item_count": len(items),
        "link_count": len(links),
        "items": items,
        "links": links,
    }
    packet["integrity_sha256"] = canonical_integrity(packet)
    encoded = _canonical_bytes(packet)
    if len(encoded) > MAX_PACKET_BYTES:
        raise ValueError(f"handoff packet exceeds {MAX_PACKET_BYTES} bytes")
    json.dumps(packet, ensure_ascii=False, allow_nan=False)
    return packet


def _item_errors(item: Any, index: int) -> list[str]:
    errors: list[str] = []
    prefix = f"items[{index}]"
    if not isinstance(item, Mapping):
        return [f"{prefix} must be an object"]
    memory_id = item.get("id")
    if not isinstance(memory_id, str) or not memory_id.strip():
        errors.append(f"{prefix}.id must be a non-empty string")
    elif len(memory_id.encode("utf-8")) > MAX_ID_BYTES:
        errors.append(f"{prefix}.id exceeds {MAX_ID_BYTES} UTF-8 bytes")
    summary = item.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        errors.append(f"{prefix}.summary must be a non-empty string")
    elif len(summary.encode("utf-8")) > MAX_SUMMARY_BYTES:
        errors.append(f"{prefix}.summary exceeds {MAX_SUMMARY_BYTES} UTF-8 bytes")
    key = item.get("key", "")
    if key is None:
        key = ""
    if not isinstance(key, str):
        errors.append(f"{prefix}.key must be a string")
    elif len(key.encode("utf-8")) > MAX_KEY_BYTES:
        errors.append(f"{prefix}.key exceeds {MAX_KEY_BYTES} UTF-8 bytes")
    scope = item.get("scope", "user")
    if not isinstance(scope, str) or scope not in VALID_SCOPES:
        errors.append(f"{prefix}.scope must be user, project, or session")
    note = item.get("note", "")
    if note is None:
        note = ""
    if not isinstance(note, str):
        errors.append(f"{prefix}.note must be a string")
    elif len(note.encode("utf-8")) > MAX_NOTE_BYTES:
        errors.append(f"{prefix}.note exceeds {MAX_NOTE_BYTES} UTF-8 bytes")
    fingerprint = item.get("fingerprint")
    if fingerprint is not None:
        if not isinstance(fingerprint, str) or len(fingerprint) != 64:
            errors.append(f"{prefix}.fingerprint must be a SHA-256 hex digest")
        elif any(char not in _SHA256_HEX for char in fingerprint):
            errors.append(f"{prefix}.fingerprint must be a SHA-256 hex digest")
    tokens = item.get("estimated_tokens")
    if tokens is not None:
        if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens < 0:
            errors.append(f"{prefix}.estimated_tokens must be a non-negative integer")
    return errors


def _link_errors(link: Any, index: int, item_ids: set[str]) -> list[str]:
    errors: list[str] = []
    prefix = f"links[{index}]"
    if not isinstance(link, Mapping):
        return [f"{prefix} must be an object"]
    src = link.get("src_id")
    dst = link.get("dst_id")
    if not isinstance(src, str) or not src.strip():
        errors.append(f"{prefix}.src_id must be a non-empty string")
    if not isinstance(dst, str) or not dst.strip():
        errors.append(f"{prefix}.dst_id must be a non-empty string")
    if isinstance(src, str) and isinstance(dst, str) and src == dst:
        errors.append(f"{prefix} cannot be a self-loop")
    if isinstance(src, str) and src not in item_ids:
        errors.append(f"{prefix}.src_id is not in items")
    if isinstance(dst, str) and dst not in item_ids:
        errors.append(f"{prefix}.dst_id is not in items")
    relation = link.get("relation")
    if not isinstance(relation, str) or relation not in VALID_RELATIONS:
        errors.append(f"{prefix}.relation is invalid")
    weight = link.get("weight", 1.0)
    if isinstance(weight, bool) or not isinstance(weight, (int, float)):
        errors.append(f"{prefix}.weight must be a finite number")
    else:
        number = float(weight)
        if not math.isfinite(number):
            errors.append(f"{prefix}.weight must be a finite number")
    note = link.get("note", "")
    if note is None:
        note = ""
    if not isinstance(note, str):
        errors.append(f"{prefix}.note must be a string")
    elif len(note.encode("utf-8")) > MAX_NOTE_BYTES:
        errors.append(f"{prefix}.note exceeds {MAX_NOTE_BYTES} UTF-8 bytes")
    return errors


def verify_handoff_packet(packet: Any) -> HandoffVerifyResult:
    """Pure deterministic validator for a handoff packet."""
    errors: list[str] = []
    item_count = 0
    link_count = 0

    if isinstance(packet, (bytes, bytearray)):
        try:
            packet = load_handoff_bytes(bytes(packet))
        except (ValueError, json.JSONDecodeError) as exc:
            return HandoffVerifyResult(False, 0, 0, (str(exc),))
    elif isinstance(packet, str):
        try:
            packet = load_handoff_text(packet)
        except (ValueError, json.JSONDecodeError) as exc:
            return HandoffVerifyResult(False, 0, 0, (str(exc),))

    if not isinstance(packet, Mapping):
        return HandoffVerifyResult(False, 0, 0, ("packet must be a JSON object",))

    unsafe = _walk_unsafe(packet, path="packet")
    if unsafe:
        errors.append(unsafe)

    try:
        serialized = json.dumps(packet, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        return HandoffVerifyResult(False, 0, 0, (f"packet is not JSON-serializable: {exc}",))
    if len(serialized.encode("utf-8")) > MAX_PACKET_BYTES:
        errors.append(f"packet exceeds {MAX_PACKET_BYTES} serialized bytes")

    for field in _REQUIRED_TOP:
        if field not in packet:
            errors.append(f"missing field {field}")

    schema = packet.get("schema")
    if schema != SCHEMA:
        errors.append(f"schema must be {SCHEMA}")

    items = packet.get("items")
    links = packet.get("links")
    if not isinstance(items, list):
        errors.append("items must be a list")
        items = []
    if not isinstance(links, list):
        errors.append("links must be a list")
        links = []
    if len(items) > MAX_ITEMS:
        errors.append(f"items exceeds {MAX_ITEMS}")
    if len(links) > MAX_LINKS:
        errors.append(f"links exceeds {MAX_LINKS}")

    item_count = len(items) if isinstance(packet.get("items"), list) else 0
    link_count = len(links) if isinstance(packet.get("links"), list) else 0

    item_ids: set[str] = set()
    for index, item in enumerate(items):
        errors.extend(_item_errors(item, index))
        if isinstance(item, Mapping) and isinstance(item.get("id"), str):
            memory_id = str(item["id"])
            if memory_id in item_ids:
                errors.append(f"duplicate item id {memory_id}")
            item_ids.add(memory_id)

    for index, link in enumerate(links):
        errors.extend(_link_errors(link, index, item_ids))

    created_at = packet.get("created_at")
    if created_at is not None:
        if isinstance(created_at, bool) or not isinstance(created_at, (int, float)):
            errors.append("created_at must be a finite number")
        elif not math.isfinite(float(created_at)):
            errors.append("created_at must be a finite number")

    budget = packet.get("budget_tokens")
    if budget is not None:
        if isinstance(budget, bool) or not isinstance(budget, int):
            errors.append("budget_tokens must be an integer")
    used = packet.get("used_tokens")
    if used is not None:
        if isinstance(used, bool) or not isinstance(used, int) or used < 0:
            errors.append("used_tokens must be a non-negative integer")

    digest = packet.get("integrity_sha256")
    if not isinstance(digest, str) or len(digest) != 64 or any(
        char not in _SHA256_HEX for char in digest
    ):
        errors.append("integrity_sha256 must be a SHA-256 hex digest")
    else:
        try:
            expected = canonical_integrity(packet)
        except (TypeError, ValueError) as exc:
            errors.append(f"integrity hash failed: {exc}")
        else:
            if digest != expected:
                errors.append("integrity_sha256 mismatch")

    declared_items = packet.get("item_count")
    if declared_items is not None and declared_items != item_count:
        errors.append("item_count does not match items")
    declared_links = packet.get("link_count")
    if declared_links is not None and declared_links != link_count:
        errors.append("link_count does not match links")

    # Deduplicate while preserving order.
    unique: list[str] = []
    seen: set[str] = set()
    for error in errors:
        if error not in seen:
            unique.append(error)
            seen.add(error)
    return HandoffVerifyResult(
        valid=not unique,
        item_count=item_count,
        link_count=link_count,
        errors=tuple(unique),
    )


def _visible_index(
    service: MemoryService,
    access: Access,
    now: float,
) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """Return key->id, summary fingerprint->id, provenance->id maps."""
    keys: dict[str, str] = {}
    summaries: dict[str, str] = {}
    provenance: dict[str, str] = {}
    for memory_id, _started in _scan_owner_ids(Path(service.path), access.owner):
        item = _visible_from_id(service, access, memory_id, now=now, score=1.0)
        if item is None:
            continue
        folded = normalize_key(item.key)
        if folded and folded not in keys:
            keys[folded] = item.memory_id
        summaries.setdefault(
            hashlib.sha256(normalize_summary(item.summary).encode("utf-8")).hexdigest(),
            item.memory_id,
        )
        if item.key.startswith("handoff:"):
            provenance[item.key] = item.memory_id
        meta = _meta_for(Path(service.path), memory_id)
        if meta is not None:
            fact_or_canon = str(meta["key"])
            if fact_or_canon.startswith("handoff:"):
                provenance[fact_or_canon] = item.memory_id
    return keys, summaries, provenance


def _match_existing(
    item: Mapping[str, Any],
    *,
    keys: Mapping[str, str],
    summaries: Mapping[str, str],
    provenance: Mapping[str, str],
) -> str | None:
    fingerprint = str(item.get("fingerprint") or item_fingerprint(
        str(item.get("summary") or ""),
        str(item.get("key") or "") or None,
    ))
    marker = provenance_key(fingerprint)
    if marker in provenance:
        return provenance[marker]
    folded_marker = normalize_key(marker)
    if folded_marker in keys:
        return keys[folded_marker]
    key = str(item.get("key") or "")
    folded = normalize_key(key)
    if folded and folded in keys:
        return keys[folded]
    summary_fp = hashlib.sha256(
        normalize_summary(str(item.get("summary") or "")).encode("utf-8")
    ).hexdigest()
    return summaries.get(summary_fp)


def _import_scope(item_scope: str, requested: str | None, access: Access) -> str:
    scope = requested or item_scope or "user"
    if scope not in VALID_SCOPES:
        scope = "user"
    if scope == "project" and access.project is None:
        return "user"
    if scope == "session" and not access.session:
        return "user"
    return scope


def _create_imported_memory(
    service: MemoryService,
    access: Access,
    item: Mapping[str, Any],
    *,
    scope: str,
    now: float,
) -> str:
    summary = clean(str(item["summary"]), "summary", MAX_SUMMARY_BYTES)
    key = str(item.get("key") or "").strip()
    fingerprint = str(item.get("fingerprint") or item_fingerprint(summary, key or None))
    marker = provenance_key(fingerprint)
    fact_key = key if key else marker
    fact_key = clean(fact_key, "fact_key", MAX_KEY_BYTES)
    canonical = key if key else marker
    source_key = provenance_key(fingerprint)
    question = key or summary
    try:
        point_id = service.record_point(
            access,
            question,
            summary,
            source_key=source_key,
            now=now,
        )
    except ValueError:
        point_id = service.record_point(
            access,
            question,
            summary,
            source_key=f"{source_key}:{int(now)}",
            now=now,
        )
    admission = service.consolidate(
        access,
        point_id,
        Draft(
            summary,
            fact_key,
            scope=scope,
            canonical_key=canonical,
        ),
        admission_score=1.0,
        now=now,
    )
    if admission.memory_id is None or admission.status == "rejected":
        raise ValueError("admission rejected")
    return str(admission.memory_id)


def _require_write(access: Access) -> None:
    if "memory:write" not in access.permissions:
        raise PermissionError("memory:write is required")
    if "conversation:write" not in access.permissions:
        raise PermissionError("conversation:write is required")


def import_handoff_packet(
    service: MemoryService | str | Path,
    access: Access,
    packet: Any,
    *,
    scope: str | None = None,
    dry_run: bool = True,
    redact_on_import: bool = True,
    recreate_links: bool = True,
    now: float | None = None,
    surface: str = "api",
    actor: str = "",
) -> HandoffImportResult:
    """Verify and optionally import a handoff packet into ``access``."""
    verified = verify_handoff_packet(packet)
    if not verified.valid:
        raise ValueError(
            "handoff packet failed verification: " + "; ".join(verified.errors)
        )
    if isinstance(packet, (bytes, bytearray)):
        payload = load_handoff_bytes(bytes(packet))
    elif isinstance(packet, str):
        payload = load_handoff_text(packet)
    elif isinstance(packet, Mapping):
        payload = dict(packet)
    else:
        raise ValueError("handoff packet must be a JSON object")

    dry = _require_bool(dry_run, "dry_run")
    redact = _require_bool(redact_on_import, "redact_on_import")
    relink = _require_bool(recreate_links, "recreate_links")
    target_scope = _require_scope(scope)
    at = stamp(now)
    svc = _as_service(service, read_only=dry)

    items_in = list(payload.get("items") or [])
    links_in = list(payload.get("links") or [])
    prepared: list[dict[str, Any]] = []
    for raw in items_in:
        item = dict(raw)
        summary = str(item.get("summary") or "")
        key = str(item.get("key") or "")
        note = str(item.get("note") or "")
        if redact:
            summary = redact_text(summary)
            key = redact_text(key) if key else ""
            note = redact_text(note) if note else ""
        item["summary"] = summary
        item["key"] = key
        item["note"] = note
        item["fingerprint"] = item_fingerprint(summary, key or None)
        prepared.append(item)

    keys, summaries, provenance = _visible_index(svc, access, at)
    planned_create_items: list[dict[str, Any]] = []
    planned_skip_ids: list[str] = []
    id_map: dict[str, str] = {}
    errors: list[str] = []

    for item in prepared:
        source_id = str(item["id"])
        matched = _match_existing(
            item, keys=keys, summaries=summaries, provenance=provenance
        )
        if matched is not None:
            planned_skip_ids.append(matched)
            id_map[source_id] = matched
            continue
        planned_create_items.append(item)
        # Reserve fingerprints so duplicate items inside one packet collapse.
        fingerprint = str(item["fingerprint"])
        marker = provenance_key(fingerprint)
        provenance[marker] = source_id
        folded = normalize_key(str(item.get("key") or "") or marker)
        if folded:
            keys[folded] = source_id
        summaries[
            hashlib.sha256(
                normalize_summary(str(item["summary"])).encode("utf-8")
            ).hexdigest()
        ] = source_id

    planned_links = 0
    if relink:
        for link in links_in:
            src = str(link.get("src_id") or "")
            dst = str(link.get("dst_id") or "")
            if src in id_map or any(str(item["id"]) == src for item in planned_create_items):
                if dst in id_map or any(str(item["id"]) == dst for item in planned_create_items):
                    if src != dst:
                        planned_links += 1

    if dry:
        return HandoffImportResult(
            dry_run=True,
            created=0,
            skipped=0,
            links_created=0,
            planned_create=len(planned_create_items),
            planned_skip=len(planned_skip_ids),
            planned_links=planned_links,
            created_ids=(),
            skipped_ids=tuple(planned_skip_ids),
            errors=tuple(errors),
        )

    _require_write(access)
    created_ids: list[str] = []
    skipped_ids = list(planned_skip_ids)
    for item in planned_create_items:
        source_id = str(item["id"])
        try:
            memory_id = _create_imported_memory(
                svc,
                access,
                item,
                scope=_import_scope(str(item.get("scope") or "user"), target_scope, access),
                now=at,
            )
        except (ValueError, PermissionError) as exc:
            errors.append(str(exc))
            continue
        created_ids.append(memory_id)
        id_map[source_id] = memory_id

    links_created = 0
    if relink and id_map:
        graph = MemoryGraph(svc)
        for link in links_in:
            mapped_src = id_map.get(str(link.get("src_id") or ""))
            mapped_dst = id_map.get(str(link.get("dst_id") or ""))
            if mapped_src is None or mapped_dst is None or mapped_src == mapped_dst:
                continue
            relation = str(link.get("relation") or "")
            if relation not in VALID_RELATIONS:
                continue
            note = str(link.get("note") or "")
            if redact and note:
                note = redact_text(note)
            weight = link.get("weight", 1.0)
            try:
                linked = graph.link(
                    access,
                    mapped_src,
                    mapped_dst,
                    relation,
                    weight=weight,
                    note=note,
                    now=at,
                )
            except (ValueError, LookupError, PermissionError) as exc:
                errors.append(str(exc))
                continue
            if linked.get("created"):
                links_created += 1

    imported = HandoffImportResult(
        dry_run=False,
        created=len(created_ids),
        skipped=len(skipped_ids),
        links_created=links_created,
        planned_create=len(planned_create_items),
        planned_skip=len(planned_skip_ids),
        planned_links=planned_links,
        created_ids=tuple(created_ids),
        skipped_ids=tuple(skipped_ids),
        errors=tuple(errors),
    )
    AuditLog(svc).record(
        access.owner,
        "handoff_import",
        actor=actor or access.session,
        surface=surface,
        target_id="",
        scope=access,
        outcome="ok",
        detail={
            "created": imported.created,
            "skipped": imported.skipped,
            "links_created": imported.links_created,
            "parsed": len(prepared),
            "rejected": len(errors),
            "dry_run": False,
        },
        now=at,
    )
    return imported
