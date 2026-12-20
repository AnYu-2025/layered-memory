"""Batch import/export helpers that call MemoryService public APIs only.

Export may use the documented owner-level raw-audit SQLite read boundary
solely to discover memory ids for ``--all-owner``. All field/summary values
still go through MemoryService methods (including ``get_memory`` for
summary-live by-id rows when search does not surface them).
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Iterator, TextIO

from layered_memory.service import Access, Detail, Draft, MemoryService


SUPPORTED_IMPORT_OPS = frozenset({
    "record",
    "confirm",
    "append",
    "classify",
    "attest",
    "adopt",
    "correct_summary",
    "correct_detail",
    "forget",
    "erase_point",
    "search",
})


def _audit_connect(path: Path | str) -> sqlite3.Connection:
    uri = f"{Path(path).resolve().as_uri()}?mode=ro"
    db = sqlite3.connect(uri, uri=True)
    db.row_factory = sqlite3.Row
    return db


def list_owner_memory_ids(db_path: Path | str, owner: str) -> list[str]:
    """Discover memory ids for an owner via raw-audit (read-only)."""
    db = _audit_connect(db_path)
    try:
        rows = db.execute(
            """SELECT id FROM memories
               WHERE owner = ? AND forgotten = 0
               ORDER BY started, id""",
            (owner,),
        ).fetchall()
        return [row["id"] for row in rows]
    finally:
        db.close()


def _details_dict(items: dict[str, str] | list | None) -> tuple[Detail, ...]:
    if not items:
        return ()
    if isinstance(items, dict):
        return tuple(Detail(str(k), str(k), str(v)) for k, v in items.items())
    out: list[Detail] = []
    for item in items:
        if isinstance(item, str):
            if "=" not in item:
                raise ValueError(f"field must be key=value, got {item!r}")
            key, value = item.split("=", 1)
            out.append(Detail(key, key, value))
        elif isinstance(item, dict):
            key = str(item["key"])
            value = str(item["value"])
            label = str(item.get("label", key))
            depth = int(item.get("depth", 1))
            permission = item.get("permission")
            expires_at = item.get("expires_at")
            out.append(
                Detail(
                    key,
                    label,
                    value,
                    depth=depth,
                    permission=permission,
                    expires_at=expires_at,
                )
            )
        else:
            raise ValueError(f"unsupported field item: {item!r}")
    return tuple(out)


def export_memory(
    svc: MemoryService,
    access: Access,
    memory_id: str,
    *,
    query: str = "",
    now: float | None = None,
    include_details: bool = True,
    field_keys: Iterable[str] = (),
) -> dict[str, Any] | None:
    """Export one memory via public APIs.

    Uses ``get_memory`` (by-id) when search does not surface the row.
    Non-permanent field values are read only when ``field_keys`` is provided
    (catalog + open_details in-process). Permanent fields use
    ``permanent_field_catalog`` / ``read_permanent_details``.
    """
    hits = [
        hit
        for hit in svc.search(access, query or memory_id, limit=50, now=now).hits
        if hit.memory_id == memory_id
    ]
    hit = hits[0] if hits else None
    permanent = None
    if "memory:read_pinned" in access.permissions:
        permanent = svc.permanent_field_catalog(access, memory_id, now=now)

    if hit is None and permanent is None:
        for candidate in svc.search(access, "", limit=50, now=now).hits:
            if candidate.memory_id == memory_id:
                hit = candidate
                break
    if hit is None:
        hit = svc.get_memory(access, memory_id, now=now)
    if hit is None and permanent is None:
        return None

    # permanent_field_catalog return is lightly annotated upstream-style;
    # after the guard above, at least one of hit/permanent is set.
    if hit is not None:
        version = hit.version
        summary = hit.summary
        permanent_flag = bool(hit.permanent)
        level = hit.level
        score = hit.score
    else:
        assert permanent is not None
        version = permanent[0]
        summary = None
        permanent_flag = True
        level = None
        score = None
    record: dict[str, Any] = {
        "memory_id": memory_id,
        "version": version,
        "summary": summary,
        "permanent": permanent_flag,
        "level": level,
        "score": score,
        "fields": {},
        "permanent_fields": {},
    }

    if not include_details or "memory:read_pinned" not in access.permissions:
        return record

    if permanent is not None:
        perm_version, catalog = permanent
        keys = [key for key, _label, _depth in catalog]
        if keys:
            values = svc.read_permanent_details(
                access, memory_id, perm_version, keys, now=now
            )
            if values:
                record["permanent_fields"] = values
                record["permanent_catalog"] = [
                    {"key": key, "label": label, "depth": depth}
                    for key, label, depth in catalog
                ]

    wanted = tuple(dict.fromkeys(field_keys))
    if wanted and hit is not None and hit.summary is not None:
        catalogued = svc.field_catalog(
            access, query or (hit.summary or ""), memory_id, version, now=now
        )
        if catalogued is not None:
            _search, token = catalogued
            values = svc.open_details(access, token, list(wanted), now=now)
            if values is not None:
                record["fields"] = values
            else:
                record["fields_error"] = "ticket_open_failed"
    return record


def export_memories(
    svc: MemoryService,
    access: Access,
    *,
    memory_ids: Iterable[str] | None = None,
    query: str | None = None,
    all_owner: bool = False,
    now: float | None = None,
    include_details: bool = True,
    field_keys: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Export rows for the selected ids.

    Visibility uses public search, ``get_memory`` (by-id), and/or permanent
    catalog. ``not_visible_via_public_api`` remains only when the memory is
    not summary-live for this access and has no readable permanent fields
    (e.g. gated permission, forgotten, or out of scope).
    """
    ids: list[str] = []
    if memory_ids:
        ids.extend(memory_ids)
    if query is not None:
        for hit in svc.search(access, query, limit=50, now=now).hits:
            if hit.memory_id not in ids:
                ids.append(hit.memory_id)
    if all_owner:
        for mid in list_owner_memory_ids(svc.path, access.owner):
            if mid not in ids:
                ids.append(mid)
    if not ids:
        raise ValueError("export requires --memory-id, --query, and/or --all-owner")

    out: list[dict[str, Any]] = []
    for mid in ids:
        row = export_memory(
            svc, access, mid,
            query=query or "",
            now=now,
            include_details=include_details,
            field_keys=field_keys,
        )
        if row is not None:
            out.append(row)
        else:
            out.append({
                "memory_id": mid,
                "error": "not_visible_via_public_api",
                "hint": (
                    "memory is not summary-live for this access and has no "
                    "readable permanent fields (check scope, summary permission, "
                    "expiry/retention); --all-owner only discovers ids via raw-audit"
                ),
            })
    return out


def _resolve(value: Any, ctx: dict[str, Any]) -> Any:
    if not isinstance(value, str) or not value.startswith("$"):
        return value
    key = value[1:]
    if key not in ctx:
        raise ValueError(f"unknown placeholder {value!r}")
    return ctx[key]


def apply_import_op(
    svc: MemoryService,
    access: Access,
    op: dict[str, Any],
    ctx: dict[str, Any],
) -> dict[str, Any]:
    kind = op.get("op")
    now = op.get("now", ctx.get("now"))

    if kind == "record":
        point_id = svc.record_point(
            access,
            _resolve(op["question"], ctx),
            _resolve(op["answer"], ctx),
            source_key=_resolve(op["source_key"], ctx),
            now=now,
        )
        result = {"op": kind, "point_id": point_id}
        ctx["last_point_id"] = point_id
        if "alias" in op:
            ctx[str(op["alias"]) + "_point_id"] = point_id
        if op.get("summary"):
            draft = Draft(
                _resolve(op["summary"], ctx),
                _resolve(op.get("fact_key", op["source_key"]), ctx),
                scope=op.get("scope", "user"),
                kind=op.get("kind", "fact"),
                canonical_key=op.get("canonical_key"),
                permission=op.get("permission"),
                expires_at=op.get("expires_at"),
                valid_from=op.get("valid_from"),
                valid_to=op.get("valid_to"),
                details=_details_dict(op.get("fields") or op.get("details")),
                observed_at=op.get("observed_at"),
            )
            admission = svc.consolidate(
                access,
                point_id,
                draft,
                admission_score=float(op.get("admission_score", 1)),
                now=now,
            )
            result["admission"] = {
                "status": admission.status,
                "memory_id": admission.memory_id,
                "version": admission.version,
                "pending_details": list(admission.pending_details),
            }
            if admission.memory_id:
                ctx["last_memory_id"] = admission.memory_id
                ctx["last_version"] = admission.version
                if "alias" in op:
                    ctx[str(op["alias"]) + "_memory_id"] = admission.memory_id
                    ctx[str(op["alias"]) + "_version"] = admission.version
        return result

    if kind == "confirm":
        memory_id = _resolve(op.get("memory_id", "$last_memory_id"), ctx)
        version = int(_resolve(op.get("version", "$last_version"), ctx))
        new_version = svc.confirm_memory(
            access,
            memory_id,
            version,
            include_summary=not bool(op.get("fields_only")),
            field_keys=tuple(op.get("field_keys") or op.get("fields") or ()),
            now=now,
        )
        if new_version is not None:
            ctx["last_version"] = new_version
            ctx["last_memory_id"] = memory_id
        return {"op": kind, "memory_id": memory_id, "version": new_version}

    if kind == "append":
        memory_id = _resolve(op.get("memory_id", "$last_memory_id"), ctx)
        version = int(_resolve(op.get("version", "$last_version"), ctx))
        new_version = svc.append_details(
            access,
            memory_id,
            version,
            _details_dict(op.get("fields") or op.get("details")),
            now=now,
        )
        if new_version is not None:
            ctx["last_version"] = new_version
            ctx["last_memory_id"] = memory_id
        return {"op": kind, "memory_id": memory_id, "version": new_version}

    if kind == "classify":
        memory_id = _resolve(op.get("memory_id", "$last_memory_id"), ctx)
        version = int(_resolve(op.get("version", "$last_version"), ctx))
        classification = svc.classify_details(
            access,
            memory_id,
            version,
            _details_dict(op.get("fields") or op.get("details")),
            now=now,
        )
        return {
            "op": kind,
            "memory_id": memory_id,
            "classification": classification,
        }

    if kind == "attest":
        memory_id = _resolve(op.get("memory_id", "$last_memory_id"), ctx)
        version = int(_resolve(op.get("version", "$last_version"), ctx))
        ok = svc.attest(
            access,
            memory_id,
            version,
            evidence_key=_resolve(op["evidence_key"], ctx),
            observed_at=op["observed_at"],
            now=now,
        )
        return {"op": kind, "memory_id": memory_id, "attested": ok}

    if kind == "adopt":
        memory_id = _resolve(op.get("memory_id", "$last_memory_id"), ctx)
        version = int(_resolve(op.get("version", "$last_version"), ctx))
        point_id = int(_resolve(op.get("point_id", "$last_point_id"), ctx))
        ok = svc.record_adoption(access, memory_id, version, point_id, now=now)
        return {"op": kind, "memory_id": memory_id, "adopted": ok}

    if kind == "correct_summary":
        memory_id = _resolve(op.get("memory_id", "$last_memory_id"), ctx)
        version = int(_resolve(op.get("version", "$last_version"), ctx))
        new_version = svc.correct_summary(
            access,
            memory_id,
            version,
            _resolve(op["summary"], ctx),
            observed_at=op.get("observed_at"),
            now=now,
        )
        if new_version is not None:
            ctx["last_version"] = new_version
            ctx["last_memory_id"] = memory_id
        return {
            "op": kind,
            "memory_id": memory_id,
            "version": new_version,
            "observed_at_omitted": "observed_at" not in op,
        }

    if kind == "correct_detail":
        memory_id = _resolve(op.get("memory_id", "$last_memory_id"), ctx)
        version = int(_resolve(op.get("version", "$last_version"), ctx))
        new_version = svc.correct_detail(
            access,
            memory_id,
            version,
            _resolve(op["key"], ctx),
            _resolve(op["value"], ctx),
            now=now,
        )
        if new_version is not None:
            ctx["last_version"] = new_version
            ctx["last_memory_id"] = memory_id
        return {"op": kind, "memory_id": memory_id, "version": new_version}

    if kind == "forget":
        memory_id = _resolve(op.get("memory_id", "$last_memory_id"), ctx)
        erase_text = bool(op.get("erase_text", False))
        ok = svc.forget_memory(
            access, memory_id, now=now, erase_text=erase_text
        )
        return {
            "op": kind,
            "memory_id": memory_id,
            "forgotten": ok,
            "erase_text": erase_text,
        }

    if kind == "erase_point":
        point_id = int(_resolve(op.get("point_id", "$last_point_id"), ctx))
        ok = svc.erase_point_text(access, point_id, now=now)
        return {"op": kind, "point_id": point_id, "erased": ok}

    if kind == "search":
        # Use a distinct name: an earlier branch used `result` as a dict.
        search_result = svc.search(
            access,
            _resolve(op.get("query", ""), ctx),
            limit=int(op.get("limit", 10)),
            now=now,
        )
        return {
            "op": kind,
            "point_ids": list(search_result.point_ids),
            "hits": [
                {
                    "memory_id": hit.memory_id,
                    "version": hit.version,
                    "summary": hit.summary,
                    "permanent": hit.permanent,
                    "level": hit.level,
                    "score": hit.score,
                }
                for hit in search_result.hits
            ],
        }

    raise ValueError(f"unsupported op {kind!r}; expected one of {sorted(SUPPORTED_IMPORT_OPS)}")



def _parse_jsonl_line(lineno: int, line: str) -> dict[str, Any] | None:
    """Return a JSON object, None for blank/comment, or raise ValueError."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"line {lineno}: invalid JSON ({exc})") from exc
    if not isinstance(obj, dict):
        raise ValueError(f"line {lineno}: expected a JSON object")
    return obj


def iter_jsonl(stream: TextIO) -> Iterator[tuple[int, dict[str, Any]]]:
    for lineno, line in enumerate(stream, 1):
        obj = _parse_jsonl_line(lineno, line)
        if obj is not None:
            yield lineno, obj


def import_jsonl(
    svc: MemoryService,
    access: Access,
    stream: TextIO,
    *,
    now: float | None = None,
    stop_on_error: bool = True,
) -> list[dict[str, Any]]:
    """Replay JSONL ops. Blank lines and ``#`` comments are skipped.

    Parse errors use the same rules as ``iter_jsonl``. When ``stop_on_error``
    is true (default), the first bad row ends the batch.
    """
    ctx: dict[str, Any] = {}
    if now is not None:
        ctx["now"] = now
    results: list[dict[str, Any]] = []
    for lineno, line in enumerate(stream, 1):
        try:
            op = _parse_jsonl_line(lineno, line)
            if op is None:
                continue
            result = apply_import_op(svc, access, op, ctx)
            result["line"] = lineno
            results.append(result)
        except (ValueError, PermissionError, KeyError, TypeError, json.JSONDecodeError) as exc:
            text = line.strip()
            row: Any
            try:
                row = json.loads(text) if text[:1] == "{" else text
            except Exception:
                row = text
            err = {
                "line": lineno,
                "op": row.get("op") if isinstance(row, dict) else None,
                "error": f"{type(exc).__name__}: {exc}",
                "row": row,
            }
            results.append(err)
            if stop_on_error:
                break
    return results


def write_jsonl(path: Path | str, rows: Iterable[dict[str, Any]]) -> int:
    count = 0
    with open(path, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            count += 1
    return count
