"""Deterministic offline Phone ↔ Desktop sync bundles for Schema v4 memories.

Zero-dependency companion over a MemoryService database. Export, verify, and
preview are strictly read-only: they never write memory rows and never create
``memory_links`` or ``memory_audit_log``. Visibility always goes through public
``MemoryService.get_memory``. Apply records new items through ``record_point``
and ``consolidate`` so Schema v4 invariants stay intact. Confirmed or permanent
local memories are never overwritten.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from pathlib import Path
from typing import Any, Mapping, Sequence

from layered_memory.service import (
    SCHEMA_VERSION,
    Access,
    Draft,
    MemoryService,
    bounded_int,
    clean,
    fingerprint,
    stamp,
)


FORMAT_VERSION = 1
DEFAULT_LIMIT = 500
MAX_LIMIT = 500
MAX_SCAN_MEMORIES = 5_000
MAX_BUNDLE_BYTES = 1_048_576
MAX_SUMMARY_BYTES = 4096
MAX_KEY_BYTES = 256
MAX_ID_BYTES = 128
MAX_KIND_BYTES = 64
VALID_SCOPES = frozenset({"user", "project", "session"})
SCOPE_ORDER = ("user", "project", "session")
CONFLICT_POLICIES = frozenset({"skip", "keep_local", "record_as_point"})
_SHA256_HEX = frozenset("0123456789abcdef")
_REQUIRED_TOP = (
    "format_version",
    "schema_version",
    "exported_at",
    "source_fingerprint",
    "items",
    "sha256",
)
_ITEM_COMPARE_KEYS = (
    "key",
    "topic",
    "scope",
    "kind",
    "summary",
    "permanent",
)


def _canonical_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def items_sha256(items: Sequence[Mapping[str, Any]]) -> str:
    """SHA-256 of canonical sorted JSON for the bundle ``items`` list."""
    return hashlib.sha256(_canonical_bytes(list(items))).hexdigest()


def dump_sync_bundle(
    bundle: Mapping[str, Any],
    *,
    max_bytes: int = MAX_BUNDLE_BYTES,
) -> str:
    """Serialize a bundle with stable key order and a trailing newline.

    Pretty-print when the result still fits ``max_bytes``. Fall back to compact
    JSON so a bundle that verified under the compact size cap can be reimported
    from the exported document.
    """
    pretty = json.dumps(
        bundle,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        indent=2,
    ) + "\n"
    if len(pretty.encode("utf-8")) <= max_bytes:
        return pretty
    compact = json.dumps(
        bundle,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ) + "\n"
    if len(compact.encode("utf-8")) > max_bytes:
        raise ValueError(f"sync bundle exceeds {max_bytes} bytes")
    return compact


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"JSON numbers must be finite (got {value})")


def load_sync_bundle_bytes(raw: bytes, *, max_bytes: int = MAX_BUNDLE_BYTES) -> dict[str, Any]:
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("sync bundle payload must be bytes")
    if len(raw) > max_bytes:
        raise ValueError(f"sync bundle payload exceeds {max_bytes} bytes")
    if b"\x00" in raw:
        raise ValueError("sync bundle payload contains NUL bytes")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("sync bundle payload is not valid UTF-8") from exc
    return load_sync_bundle_text(text, max_bytes=max_bytes)


def load_sync_bundle_text(text: str, *, max_bytes: int = MAX_BUNDLE_BYTES) -> dict[str, Any]:
    if not isinstance(text, str):
        raise ValueError("sync bundle payload must be a string")
    encoded = text.encode("utf-8")
    if len(encoded) > max_bytes:
        raise ValueError(f"sync bundle payload exceeds {max_bytes} bytes")
    if "\x00" in text:
        raise ValueError("sync bundle payload contains NUL bytes")
    loaded = json.loads(text, parse_constant=_reject_json_constant)
    if not isinstance(loaded, dict):
        raise ValueError("sync bundle must be a JSON object")
    return loaded


def _as_bundle(bundle: Any) -> dict[str, Any]:
    if isinstance(bundle, (bytes, bytearray)):
        return load_sync_bundle_bytes(bytes(bundle))
    if isinstance(bundle, str):
        return load_sync_bundle_text(bundle)
    if isinstance(bundle, Mapping):
        return dict(bundle)
    raise ValueError("sync bundle must be a JSON object")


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


def _require_limit(value: Any) -> int:
    if value is None:
        return DEFAULT_LIMIT
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"limit must be an integer in [1, {MAX_LIMIT}]")
    return bounded_int(value, 1, MAX_LIMIT, "limit")


def _require_since(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("since must be a finite timestamp")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("since must be a finite timestamp")
    return number


def _require_policy(value: Any) -> str:
    if not isinstance(value, str) or value not in CONFLICT_POLICIES:
        raise ValueError("conflict_policy must be skip, keep_local, or record_as_point")
    return value


def _require_sha256(value: Any, name: str) -> str | None:
    if not isinstance(value, str) or len(value) != 64:
        return None
    if any(char not in _SHA256_HEX for char in value):
        return None
    return value


def _as_service(service: MemoryService, *, write: bool) -> MemoryService:
    if not isinstance(service, MemoryService):
        raise ValueError("sync bundle APIs require a MemoryService instance")
    if not service.path:
        raise ValueError("sync bundle requires a filesystem SQLite path")
    if write and getattr(service, "_read_only", False):
        raise PermissionError("read-only service cannot apply a sync bundle")
    return service


def _connect_ro(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.row_factory = sqlite3.Row
    return conn


def source_fingerprint_for(access: Access) -> str:
    """Stable Access-scoped fingerprint; never includes a filesystem path."""
    payload = {
        "owner": access.owner,
        "project": access.project,
        "schema_version": SCHEMA_VERSION,
        "session": access.session,
    }
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def normalize_key(value: str | None) -> str:
    if not value:
        return ""
    return " ".join(value.strip().lower().split())


def normalize_summary(value: str) -> str:
    return " ".join(value.strip().lower().split())


def item_identity(item: Mapping[str, Any]) -> str:
    key = normalize_key(str(item.get("key") or item.get("topic") or ""))
    topic = normalize_key(str(item.get("topic") or item.get("key") or ""))
    return key or topic


def item_fingerprint(item: Mapping[str, Any]) -> str:
    payload = {
        "key": normalize_key(str(item.get("key") or "")),
        "kind": str(item.get("kind") or "fact"),
        "scope": str(item.get("scope") or "user"),
        "summary": normalize_summary(str(item.get("summary") or "")),
        "topic": normalize_key(str(item.get("topic") or "")),
    }
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def _scan_owner_rows(path: Path, owner: str) -> list[sqlite3.Row]:
    if not path.is_file():
        return []
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return []
    try:
        rows = conn.execute(
            """SELECT id, scope, fact_key, canonical_key, kind, started,
                      observed, expires, permanent, version, forgotten
               FROM memories
               WHERE owner = ? AND forgotten = 0
               ORDER BY started ASC, id ASC
               LIMIT ?""",
            (owner, MAX_SCAN_MEMORIES),
        ).fetchall()
    finally:
        conn.close()
    return list(rows)


def _item_from_row(
    service: MemoryService,
    access: Access,
    row: sqlite3.Row,
    *,
    now: float,
) -> dict[str, Any] | None:
    hit = service.get_memory(access, str(row["id"]), now=now)
    if hit is None or hit.summary is None:
        return None
    fact_key = str(row["fact_key"] or "")
    canonical = str(row["canonical_key"] or "")
    key = canonical or fact_key
    scope = str(row["scope"] or "user")
    if scope not in VALID_SCOPES:
        return None
    kind = str(row["kind"] or "fact")
    observed = row["observed"]
    expires = row["expires"]
    return {
        "expires_at": None if expires is None else float(expires),
        "key": key,
        "kind": kind,
        "memory_id": str(row["id"]),
        "observed": None if observed is None else float(observed),
        "permanent": bool(hit.permanent or row["permanent"]),
        "scope": scope,
        "started": float(row["started"] or 0.0),
        "summary": str(hit.summary),
        "topic": fact_key or key,
        "version": int(row["version"] or hit.version or 1),
    }


def _collect_visible_items(
    service: MemoryService,
    access: Access,
    *,
    since: float | None,
    limit: int | None,
    now: float,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for row in _scan_owner_rows(Path(service.path), access.owner):
        started = float(row["started"] or 0.0)
        if since is not None and started < since:
            continue
        item = _item_from_row(service, access, row, now=now)
        if item is None:
            continue
        items.append(item)
    items.sort(
        key=lambda item: (
            SCOPE_ORDER.index(item["scope"]) if item["scope"] in SCOPE_ORDER else 99,
            normalize_key(str(item["key"])),
            normalize_key(str(item["topic"])),
            str(item["memory_id"]),
        )
    )
    if limit is None:
        return items
    return items[:limit]


def export_sync_bundle(
    svc: MemoryService,
    access: Access,
    *,
    since: float | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    """Export Access-scoped live L1 memories into a canonical sync envelope.

    Strictly read-only: never mutates the database and never creates lazy
    companion tables.
    """
    service = _as_service(svc, write=False)
    if not isinstance(access, Access):
        raise ValueError("access must be an Access instance")
    since_at = _require_since(since)
    cap = _require_limit(limit)
    at = stamp(None)
    items = _collect_visible_items(
        service, access, since=since_at, limit=cap, now=at
    )
    bundle: dict[str, Any] = {
        "exported_at": at,
        "format_version": FORMAT_VERSION,
        "items": items,
        "schema_version": SCHEMA_VERSION,
        "sha256": items_sha256(items),
        "source_fingerprint": source_fingerprint_for(access),
    }
    encoded = _canonical_bytes(bundle)
    if len(encoded) > MAX_BUNDLE_BYTES:
        raise ValueError(f"sync bundle exceeds {MAX_BUNDLE_BYTES} bytes")
    json.dumps(bundle, ensure_ascii=False, allow_nan=False)
    dump_sync_bundle(bundle)
    return bundle


def _item_errors(item: Any, index: int) -> list[str]:
    errors: list[str] = []
    prefix = f"items[{index}]"
    if not isinstance(item, Mapping):
        return [f"{prefix} must be an object"]
    memory_id = item.get("memory_id")
    if not isinstance(memory_id, str) or not memory_id.strip():
        errors.append(f"{prefix}.memory_id must be a non-empty string")
    elif len(memory_id.encode("utf-8")) > MAX_ID_BYTES:
        errors.append(f"{prefix}.memory_id exceeds {MAX_ID_BYTES} UTF-8 bytes")
    summary = item.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        errors.append(f"{prefix}.summary must be a non-empty string")
    elif len(summary.encode("utf-8")) > MAX_SUMMARY_BYTES:
        errors.append(f"{prefix}.summary exceeds {MAX_SUMMARY_BYTES} UTF-8 bytes")
    for field, cap in (("key", MAX_KEY_BYTES), ("topic", MAX_KEY_BYTES), ("kind", MAX_KIND_BYTES)):
        value = item.get(field, "")
        if value is None:
            value = ""
        if not isinstance(value, str):
            errors.append(f"{prefix}.{field} must be a string")
        elif len(value.encode("utf-8")) > cap:
            errors.append(f"{prefix}.{field} exceeds {cap} UTF-8 bytes")
    scope = item.get("scope", "user")
    if not isinstance(scope, str) or scope not in VALID_SCOPES:
        errors.append(f"{prefix}.scope must be user, project, or session")
    permanent = item.get("permanent", False)
    if not isinstance(permanent, bool):
        errors.append(f"{prefix}.permanent must be a boolean")
    version = item.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        errors.append(f"{prefix}.version must be a positive integer")
    for field in ("started", "observed", "expires_at"):
        value = item.get(field)
        if value is None:
            if field == "started":
                errors.append(f"{prefix}.started must be a finite number")
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{prefix}.{field} must be a finite number")
        elif not math.isfinite(float(value)):
            errors.append(f"{prefix}.{field} must be a finite number")
    return errors


def verify_sync_bundle(bundle: Any) -> dict[str, Any]:
    """Validate envelope structure, versions, bounds, and items sha256."""
    errors: list[str] = []
    item_count = 0
    payload: dict[str, Any] | None = None

    try:
        payload = _as_bundle(bundle)
    except (ValueError, json.JSONDecodeError, TypeError) as exc:
        return {
            "valid": False,
            "format_version": None,
            "schema_version": None,
            "item_count": 0,
            "sha256": None,
            "errors": [str(exc)],
        }

    unsafe = _walk_unsafe(payload, path="bundle")
    if unsafe:
        errors.append(unsafe)

    try:
        serialized = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        return {
            "valid": False,
            "format_version": payload.get("format_version"),
            "schema_version": payload.get("schema_version"),
            "item_count": 0,
            "sha256": payload.get("sha256"),
            "errors": [f"bundle is not JSON-serializable: {exc}"],
        }
    if len(serialized.encode("utf-8")) > MAX_BUNDLE_BYTES:
        errors.append(f"bundle exceeds {MAX_BUNDLE_BYTES} serialized bytes")

    for field in _REQUIRED_TOP:
        if field not in payload:
            errors.append(f"missing field {field}")

    format_version = payload.get("format_version")
    if type(format_version) is not int or format_version != FORMAT_VERSION:
        errors.append(f"format_version must be {FORMAT_VERSION}")
    schema_version = payload.get("schema_version")
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION}")

    exported_at = payload.get("exported_at")
    if isinstance(exported_at, bool) or not isinstance(exported_at, (int, float)):
        errors.append("exported_at must be a finite number")
    elif not math.isfinite(float(exported_at)):
        errors.append("exported_at must be a finite number")

    fingerprint = payload.get("source_fingerprint")
    if _require_sha256(fingerprint, "source_fingerprint") is None:
        errors.append("source_fingerprint must be a SHA-256 hex digest")

    items = payload.get("items")
    if not isinstance(items, list):
        errors.append("items must be a list")
        items = []
    if len(items) > MAX_LIMIT:
        errors.append(f"items exceeds {MAX_LIMIT}")
    item_count = len(items) if isinstance(payload.get("items"), list) else 0

    seen_ids: set[str] = set()
    for index, item in enumerate(items):
        errors.extend(_item_errors(item, index))
        if isinstance(item, Mapping) and isinstance(item.get("memory_id"), str):
            memory_id = str(item["memory_id"])
            if memory_id in seen_ids:
                errors.append(f"duplicate item memory_id {memory_id}")
            seen_ids.add(memory_id)

    digest = payload.get("sha256")
    if _require_sha256(digest, "sha256") is None:
        errors.append("sha256 must be a SHA-256 hex digest")
    elif isinstance(payload.get("items"), list):
        try:
            expected = items_sha256(items)
        except (TypeError, ValueError) as exc:
            errors.append(f"sha256 computation failed: {exc}")
        else:
            if digest != expected:
                errors.append("sha256 mismatch")

    unique: list[str] = []
    seen: set[str] = set()
    for error in errors:
        if error not in seen:
            unique.append(error)
            seen.add(error)
    return {
        "valid": not unique,
        "format_version": format_version,
        "schema_version": schema_version,
        "item_count": item_count,
        "sha256": digest if isinstance(digest, str) else None,
        "errors": unique,
    }


def _require_valid_bundle(bundle: Any) -> dict[str, Any]:
    verified = verify_sync_bundle(bundle)
    if not verified["valid"]:
        raise ValueError(
            "sync bundle failed verification: " + "; ".join(verified["errors"])
        )
    return _as_bundle(bundle)


def _local_index(
    service: MemoryService,
    access: Access,
    *,
    now: float,
) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for item in _collect_visible_items(
        service, access, since=None, limit=None, now=now
    ):
        identity = item_identity(item)
        if identity and identity not in indexed:
            indexed[identity] = item
        memory_id = str(item["memory_id"])
        indexed.setdefault("id:" + memory_id, item)
    return indexed


def _match_local(
    incoming: Mapping[str, Any],
    indexed: Mapping[str, dict[str, Any]],
) -> dict[str, Any] | None:
    identity = item_identity(incoming)
    if identity and identity in indexed:
        return indexed[identity]
    memory_id = incoming.get("memory_id")
    if isinstance(memory_id, str) and ("id:" + memory_id) in indexed:
        return indexed["id:" + memory_id]
    return None


def _is_identical(incoming: Mapping[str, Any], local: Mapping[str, Any]) -> bool:
    for key in _ITEM_COMPARE_KEYS:
        left = incoming.get(key)
        right = local.get(key)
        if key in {"key", "topic"}:
            if normalize_key(str(left or "")) != normalize_key(str(right or "")):
                return False
        elif key == "summary":
            if normalize_summary(str(left or "")) != normalize_summary(str(right or "")):
                return False
        elif key == "permanent":
            if bool(left) != bool(right):
                return False
        else:
            if str(left or "") != str(right or ""):
                return False
    return True


def _classify_item(
    incoming: Mapping[str, Any],
    indexed: Mapping[str, dict[str, Any]],
) -> dict[str, Any]:
    local = _match_local(incoming, indexed)
    payload: dict[str, Any] = {
        "memory_id": incoming.get("memory_id"),
        "key": incoming.get("key") or "",
        "topic": incoming.get("topic") or "",
        "summary": incoming.get("summary"),
        "scope": incoming.get("scope") or "user",
        "incoming_permanent": bool(incoming.get("permanent")),
        "local_memory_id": None,
        "local_permanent": False,
        "local_confirmed": False,
        "status": "new",
    }
    if local is None:
        return payload
    payload["local_memory_id"] = local["memory_id"]
    payload["local_permanent"] = bool(local.get("permanent"))
    payload["local_confirmed"] = bool(local.get("permanent"))
    if _is_identical(incoming, local):
        payload["status"] = "identical"
    else:
        payload["status"] = "conflict"
    return payload


def preview_sync_import(
    svc: MemoryService,
    access: Access,
    bundle: Any,
) -> dict[str, Any]:
    """Read-only diff of a verified bundle against local Access-scoped memories."""
    service = _as_service(svc, write=False)
    if not isinstance(access, Access):
        raise ValueError("access must be an Access instance")
    payload = _require_valid_bundle(bundle)
    at = stamp(None)
    indexed = _local_index(service, access, now=at)
    classified = [_classify_item(item, indexed) for item in payload["items"]]
    counts = {"identical": 0, "new": 0, "conflict": 0}
    for row in classified:
        counts[str(row["status"])] += 1
    result = {
        "dry_run": True,
        "item_count": len(classified),
        "identical": counts["identical"],
        "new": counts["new"],
        "conflict": counts["conflict"],
        "items": classified,
        "sha256": payload["sha256"],
        "source_fingerprint": payload["source_fingerprint"],
    }
    json.dumps(result, ensure_ascii=False, allow_nan=False)
    return result


def _import_scope(item_scope: str, access: Access) -> str:
    scope = item_scope if item_scope in VALID_SCOPES else "user"
    if scope == "project" and access.project is None:
        return "user"
    if scope == "session" and not access.session:
        return "user"
    return scope


def _require_write(access: Access) -> None:
    if "memory:write" not in access.permissions:
        raise PermissionError("memory:write is required")
    if "conversation:write" not in access.permissions:
        raise PermissionError("conversation:write is required")


def _record_imported_memory(
    service: MemoryService,
    access: Access,
    item: Mapping[str, Any],
    *,
    now: float,
) -> str:
    summary = clean(str(item["summary"]), "summary", MAX_SUMMARY_BYTES)
    key = str(item.get("key") or item.get("topic") or "").strip()
    topic = str(item.get("topic") or key).strip()
    fingerprint = item_fingerprint(item)
    fact_key = clean(topic or key or f"sync:{fingerprint[:24]}", "fact_key", MAX_KEY_BYTES)
    canonical = key or None
    source_key = "sync:" + fingerprint
    question = key or topic or summary
    point_id = service.record_point(
        access, question, summary, source_key=source_key, now=now
    )
    admission = service.consolidate(
        access,
        point_id,
        Draft(
            summary,
            fact_key,
            scope=_import_scope(str(item.get("scope") or "user"), access),
            kind=str(item.get("kind") or "fact"),
            canonical_key=canonical,
        ),
        admission_score=1.0,
        now=now,
    )
    if admission.memory_id is None or admission.status == "rejected":
        raise ValueError("admission rejected")
    return str(admission.memory_id)


def _existing_point_id(
    service: MemoryService,
    access: Access,
    source_key: str,
) -> int | None:
    digest = fingerprint(access.owner, source_key)
    path = Path(service.path)
    if not path.is_file():
        return None
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return None
    try:
        row = conn.execute(
            """SELECT id FROM points
               WHERE source_hash = ? AND owner = ? AND hidden = 0""",
            (digest, access.owner),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return int(row["id"])


def _record_conflict_point(
    service: MemoryService,
    access: Access,
    item: Mapping[str, Any],
    *,
    now: float,
) -> tuple[int, bool]:
    summary = clean(str(item["summary"]), "summary", MAX_SUMMARY_BYTES)
    key = str(item.get("key") or item.get("topic") or "").strip()
    digest = item_fingerprint(item)
    source_key = "sync-conflict:" + digest
    question = key or summary
    existing = _existing_point_id(service, access, source_key)
    point_id = int(
        service.record_point(
            access, question, summary, source_key=source_key, now=now
        )
    )
    return point_id, existing is None


def apply_sync_import(
    svc: MemoryService,
    access: Access,
    bundle: Any,
    *,
    conflict_policy: str = "skip",
) -> dict[str, Any]:
    """Apply a verified bundle without overwriting confirmed local memories.

    ``conflict_policy`` is one of ``skip``, ``keep_local``, or
    ``record_as_point``. Identical items are skipped. New items are recorded
    through public MemoryService APIs. Applying the same bundle twice writes
    nothing on the second pass.
    """
    service = _as_service(svc, write=True)
    if not isinstance(access, Access):
        raise ValueError("access must be an Access instance")
    policy = _require_policy(conflict_policy)
    _require_write(access)
    payload = _require_valid_bundle(bundle)
    preview = preview_sync_import(service, access, payload)
    at = stamp(None)

    created_ids: list[str] = []
    recorded_points: list[int] = []
    skipped = 0
    kept_local = 0
    protected_permanent = 0
    actions: list[dict[str, Any]] = []

    incoming_by_id = {
        str(item["memory_id"]): item for item in payload["items"]
    }

    for row in preview["items"]:
        status = str(row["status"])
        incoming = incoming_by_id[str(row["memory_id"])]
        action: dict[str, Any] = {
            "memory_id": row["memory_id"],
            "status": status,
            "action": "skip",
            "local_memory_id": row["local_memory_id"],
            "local_permanent": bool(row["local_permanent"]),
            "protected_permanent": False,
        }
        if status == "identical":
            skipped += 1
            action["action"] = "skip_identical"
        elif status == "new":
            created = _record_imported_memory(service, access, incoming, now=at)
            created_ids.append(created)
            action["action"] = "insert"
            action["created_memory_id"] = created
        else:
            permanent = bool(row["local_permanent"])
            if permanent:
                protected_permanent += 1
                action["protected_permanent"] = True
            if policy == "record_as_point":
                point_id, created_point = _record_conflict_point(
                    service, access, incoming, now=at
                )
                if created_point:
                    recorded_points.append(point_id)
                    action["action"] = "record_as_point"
                else:
                    skipped += 1
                    action["action"] = "skip_existing_point"
                action["point_id"] = point_id
            elif policy == "keep_local":
                kept_local += 1
                action["action"] = "keep_local"
            else:
                skipped += 1
                action["action"] = "skip_conflict"
        actions.append(action)

    writes = len(created_ids) + len(recorded_points)
    result = {
        "dry_run": False,
        "conflict_policy": policy,
        "item_count": preview["item_count"],
        "identical": preview["identical"],
        "new": preview["new"],
        "conflict": preview["conflict"],
        "created": len(created_ids),
        "created_ids": created_ids,
        "recorded_points": recorded_points,
        "skipped": skipped,
        "kept_local": kept_local,
        "protected_permanent": protected_permanent,
        "writes": writes,
        "items": actions,
        "sha256": payload["sha256"],
    }
    json.dumps(result, ensure_ascii=False, allow_nan=False)
    return result
