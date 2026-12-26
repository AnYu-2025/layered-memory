"""Batch import/export helpers that call MemoryService public APIs only.

Export may use the documented owner-level raw-audit SQLite read boundary
solely to discover memory ids for ``--all-owner``. All field/summary values
still go through MemoryService methods (including ``get_memory`` for
summary-live by-id rows when search does not surface them).
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
import tempfile
import time
from collections import ChainMap
from collections.abc import Mapping, MutableMapping
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Iterable, Iterator, TextIO

from layered_memory.service import Access, Detail, Draft, Hit, MemoryService, stamp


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


def _integer(value: Any) -> int:
    if type(value) not in (str, int):
        raise ValueError("expected an integer or integer string")
    return int(value)


def _flag(op: dict[str, Any], name: str) -> bool:
    value = op.get(name, False)
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a JSON boolean")
    return value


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
            depth = _integer(item.get("depth", 1))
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
    query: str | None = None,
    now: float | None = None,
    include_details: bool = True,
    field_keys: Iterable[str] = (),
) -> dict[str, Any] | None:
    """Export by id, preserving the level and redaction of an explicit search hit."""
    at = stamp(now)
    hit = None
    if query is not None:
        hits = svc.search(access, query, limit=50, now=at).hits
        hit = next((h for h in hits if h.memory_id == memory_id), None)
    return _export_row(
        svc, access, memory_id, hit, now=at, include_details=include_details,
        field_keys=tuple(dict.fromkeys(field_keys)) if include_details else (),
    )


def _export_row(
    svc: MemoryService,
    access: Access,
    memory_id: str,
    hit: Hit | None,
    *,
    now: float,
    include_details: bool,
    field_keys: tuple[str, ...],
) -> dict[str, Any] | None:
    # An L1 hit must never be upgraded to an unredacted by-id result.
    if hit is None:
        hit = svc.get_memory(access, memory_id, now=now)
    permanent = None
    if "memory:read_pinned" in access.permissions and (include_details or hit is None):
        permanent = svc.permanent_field_catalog(access, memory_id, now=now)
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
        if perm_version != version:
            record["fields_error"] = "version_changed"
            return record
        keys = [key for key, _label, _depth in catalog]
        if keys:
            values = svc.read_permanent_details(
                access, memory_id, perm_version, keys, now=now
            )
            if values is None:
                record["fields_error"] = "permanent_read_failed"
                return record
            record["permanent_fields"] = values
            record["permanent_catalog"] = [
                {"key": key, "label": label, "depth": depth}
                for key, label, depth in catalog
            ]

    # Tickets only cover non-permanent fields. Requesting even one pinned
    # key in the same ticket would mask all the other requested values.
    wanted = [key for key in field_keys if key not in record["permanent_fields"]]
    if wanted and hit is not None and hit.summary is not None:
        token = svc.issue_detail_ticket(access, memory_id, version, now=now)
        values = svc.open_details(access, token, wanted, now=now) if token else None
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
    """Export each selected id once, in first-seen order.

    An empty query result or empty owner selection returns an empty list.
    All reads evaluate expiry at the same time, but use separate transactions.
    A failed detail read is reported in ``fields_error`` on the affected row.

    Visibility uses public search, ``get_memory`` (by-id), and/or permanent
    catalog. ``not_visible_via_public_api`` remains only when the memory is
    not summary-live for this access and has no readable permanent fields
    (e.g. gated permission, forgotten, or out of scope).
    """
    at = stamp(now)
    # Keep first-seen order and the original search hit for every selected
    # id. Searching again per row would rescan the entire owner each time.
    selected: dict[str, Hit | None] = dict.fromkeys(memory_ids or ())
    if not selected and query is None and not all_owner:
        raise ValueError("export requires --memory-id, --query, and/or --all-owner")
    if query is not None:
        for hit in svc.search(access, query, limit=50, now=at).hits:
            selected[hit.memory_id] = hit
    if all_owner:
        for mid in list_owner_memory_ids(svc.path, access.owner):
            selected.setdefault(mid, None)

    wanted = tuple(dict.fromkeys(field_keys)) if include_details else ()
    out: list[dict[str, Any]] = []
    for mid, matched in selected.items():
        row = _export_row(
            svc, access, mid, matched,
            now=at,
            include_details=include_details,
            field_keys=wanted,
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


def _resolve(value: Any, ctx: Mapping[str, Any]) -> Any:
    if not isinstance(value, str) or not value.startswith("$"):
        return value
    key = value[1:]
    if key not in ctx:
        raise ValueError(f"unknown placeholder {value!r}")
    return ctx[key]


def _memory_id(op: dict[str, Any], ctx: Mapping[str, Any]) -> str:
    value = _resolve(op.get("memory_id", "$last_memory_id"), ctx)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("memory_id must be a non-empty string")
    return value


def apply_import_op(
    svc: MemoryService,
    access: Access,
    op: dict[str, Any],
    ctx: MutableMapping[str, Any],
) -> dict[str, Any]:
    kind = op.get("op")
    now = op.get("now", ctx.get("now"))

    if kind == "record":
        if isinstance(op.get("admission_score"), bool):
            raise ValueError("admission_score must be numeric")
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
        memory_id = _memory_id(op, ctx)
        version = _integer(_resolve(op.get("version", "$last_version"), ctx))
        new_version = svc.confirm_memory(
            access,
            memory_id,
            version,
            include_summary=not _flag(op, "fields_only"),
            field_keys=op.get("field_keys", op.get("fields", ())),
            now=now,
        )
        if new_version is not None:
            ctx["last_version"] = new_version
            ctx["last_memory_id"] = memory_id
        return {"op": kind, "memory_id": memory_id, "version": new_version}

    if kind == "append":
        memory_id = _memory_id(op, ctx)
        version = _integer(_resolve(op.get("version", "$last_version"), ctx))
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
        memory_id = _memory_id(op, ctx)
        version = _integer(_resolve(op.get("version", "$last_version"), ctx))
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
        memory_id = _memory_id(op, ctx)
        version = _integer(_resolve(op.get("version", "$last_version"), ctx))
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
        memory_id = _memory_id(op, ctx)
        version = _integer(_resolve(op.get("version", "$last_version"), ctx))
        point_id = _integer(_resolve(op.get("point_id", "$last_point_id"), ctx))
        ok = svc.record_adoption(access, memory_id, version, point_id, now=now)
        return {"op": kind, "memory_id": memory_id, "adopted": ok}

    if kind == "correct_summary":
        memory_id = _memory_id(op, ctx)
        version = _integer(_resolve(op.get("version", "$last_version"), ctx))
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
        memory_id = _memory_id(op, ctx)
        version = _integer(_resolve(op.get("version", "$last_version"), ctx))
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
        memory_id = _memory_id(op, ctx)
        erase_text = _flag(op, "erase_text")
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
        point_id = _integer(_resolve(op.get("point_id", "$last_point_id"), ctx))
        ok = svc.erase_point_text(access, point_id, now=now)
        return {"op": kind, "point_id": point_id, "erased": ok}

    if kind == "search":
        # Use a distinct name: an earlier branch used `result` as a dict.
        search_result = svc.search(
            access,
            _resolve(op.get("query", ""), ctx),
            limit=_integer(op.get("limit", 10)),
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


class _RollbackBatch(Exception):
    """Signal an intentional rollback without hiding SQLite or I/O errors."""


def _check_result(result: dict[str, Any]) -> None:
    """Catch service-level misses that otherwise look like successful calls."""
    if result.get("admission", {}).get("status") == "rejected":
        raise ValueError("record admission rejected")
    for name in ("version", "classification", "attested", "adopted", "forgotten", "erased"):
        if name in result and (result[name] is None or result[name] is False):
            raise ValueError(f"{result['op']} did not succeed ({name}={result[name]})")


def _replay(
    svc: MemoryService,
    access: Access,
    stream: TextIO,
    *,
    now: float | None = None,
    stop_on_error: bool,
    strict: bool,
) -> list[dict[str, Any]]:
    ctx: MutableMapping[str, Any] = {}
    if now is not None:
        ctx["now"] = now
    results: list[dict[str, Any]] = []
    for lineno, line in enumerate(stream, 1):
        op = None
        try:
            op = _parse_jsonl_line(lineno, line)
            if op is None:
                continue
            # Record spans two calls (point + admission). Isolate both writes
            # and alias updates, including during continue-on-error replay.
            pending: dict[str, Any] = {}
            scope = svc.atomic() if op.get("op") == "record" else nullcontext(svc)
            with scope as row_svc:
                result = apply_import_op(row_svc, access, op, ChainMap(pending, ctx))
                if strict:
                    _check_result(result)
            ctx.update(pending)
            result["line"] = lineno
            results.append(result)
        except (ValueError, PermissionError, KeyError, TypeError, OverflowError) as exc:
            results.append({
                "line": lineno,
                "op": op.get("op") if op is not None else None,
                "error": f"{type(exc).__name__}: {exc}",
                "row": op if op is not None else line.strip(),
            })
            if stop_on_error:
                break
    return results


def import_jsonl(
    svc: MemoryService,
    access: Access,
    stream: TextIO,
    *,
    now: float | None = None,
    stop_on_error: bool = True,
    atomic: bool = False,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    """Replay JSONL, skipping blank lines and comments.

    Default replay commits individual rows. In atomic mode any error or
    service miss rolls back the batch. A dry run always rolls back. Both
    support collecting multiple errors without committing successful rows.
    Tentative IDs in rolled-back results must not be reused.
    """
    if not atomic and not dry_run:
        return _replay(svc, access, stream, now=now, stop_on_error=stop_on_error, strict=False)

    try:
        with svc.atomic() as tx:
            results = _replay(tx, access, stream, now=now, stop_on_error=stop_on_error, strict=True)
            if dry_run or any("error" in row for row in results):
                raise _RollbackBatch
    except _RollbackBatch:
        for row in results:
            row["rolled_back"] = True
    return results


def import_report(
    results: list[dict[str, Any]], *, atomic: bool, dry_run: bool
) -> dict[str, Any]:
    """Summarize replay consistently for the CLI and the local console."""
    errors = sum("error" in row for row in results)
    rolled_back = dry_run or (atomic and errors > 0)
    return {
        "mode": "dry_run" if dry_run else "atomic" if atomic else "incremental",
        "results": results,
        "errors": errors,
        "rolled_back": rolled_back,
        "applied": 0 if rolled_back else len(results) - errors,
    }


def _replace_atomic(src: Path, dst: Path) -> None:
    if sys.platform != "win32":
        os.replace(src, dst)
        return
    for attempt in range(5):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.02 * (attempt + 1))


def write_jsonl(path: Path | str, rows: Iterable[dict[str, Any]]) -> int:
    """Publish complete UTF-8 JSONL atomically, retaining existing file permissions."""
    target = Path(path).absolute()
    try:
        previous = target.lstat()
    except FileNotFoundError:
        previous = None
    if previous is not None:
        if not stat.S_ISREG(previous.st_mode) or previous.st_nlink != 1:
            raise ValueError("JSONL output must be a regular file without links")
        if not os.access(target, os.W_OK):
            raise PermissionError(f"cannot write {target}")

    count = 0
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=target.parent,
            prefix=".lm-export-", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
                count += 1
            handle.flush()
            if previous is not None:
                os.chmod(temporary, previous.st_mode & 0o777)
            os.fsync(handle.fileno())
        _replace_atomic(temporary, target)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return count
