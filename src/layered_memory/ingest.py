"""Idempotent structured ingestion and L1 Markdown knowledge-base export.

Zero-dependency companion over a MemoryService database. Parsers accept
Markdown or JSONL and never execute untrusted paths from Web/MCP callers.
Dry-run ingestion performs no writes and never creates ``memory_links`` or
``memory_audit_log``. Execute binds every created memory to the bound
``Access`` and records one privacy-safe count-only audit event. Export is
strictly read-only, Access-scoped, and L1-summary-only.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from layered_memory.audit import AuditLog
from layered_memory.service import (
    Access,
    Draft,
    MemoryService,
    bounded_int,
    clean,
    stamp,
)


DEFAULT_MAX_BYTES = 1_048_576
DEFAULT_EXPORT_LIMIT = 200
MAX_EXPORT_LIMIT = 500
MAX_SCAN_MEMORIES = 500
MAX_SUMMARY_BYTES = 4096
MAX_KEY_BYTES = 256
MAX_TAG_BYTES = 64
MAX_TAGS = 16
MAX_EVIDENCE_BYTES = 8192
VALID_FORMATS = frozenset({"markdown", "jsonl"})
VALID_SCOPES = frozenset({"user", "project", "session"})
SCOPE_ORDER = ("user", "project", "session")

_KEY_SPLIT = re.compile(r"[:./|=_\-\s]+")
_HEADING_RE = re.compile(r"^(#{2,3})\s+(.*\S)\s*$")
_BULLET_RE = re.compile(r"^(\s*)([-*])\s+(.*)$")
_KV_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(.*)$")
_FENCE_RE = re.compile(r"^\s*```")


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _require_format(value: Any) -> str:
    if not isinstance(value, str) or value not in VALID_FORMATS:
        raise ValueError("format must be markdown or jsonl")
    return value


def _require_scope(value: Any) -> str:
    if value is None:
        return "user"
    if not isinstance(value, str) or value not in VALID_SCOPES:
        raise ValueError("scope must be user, project, or session")
    return value


def _require_max_bytes(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("max_bytes must be a positive integer")
    if value < 1 or value > DEFAULT_MAX_BYTES:
        raise ValueError(f"max_bytes must be an integer in [1, {DEFAULT_MAX_BYTES}]")
    return value


def _require_limit(value: Any) -> int:
    if value is None:
        return DEFAULT_EXPORT_LIMIT
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"limit must be an integer in [1, {MAX_EXPORT_LIMIT}]")
    return bounded_int(value, 1, MAX_EXPORT_LIMIT, "limit")


def _as_service(service: MemoryService | str | Path) -> MemoryService:
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("ingest requires a filesystem SQLite path")
        return service
    return MemoryService(service)


def decode_ingest_bytes(raw: bytes, *, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    """Decode ingest bytes, rejecting size, NUL, and invalid UTF-8."""
    cap = _require_max_bytes(max_bytes)
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("ingest payload must be bytes")
    if len(raw) > cap:
        raise ValueError(f"ingest payload exceeds {cap} bytes")
    if b"\x00" in raw:
        raise ValueError("ingest payload contains NUL bytes")
    try:
        return bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("ingest payload is not valid UTF-8") from exc


def _require_text(content: Any, *, max_bytes: int) -> str:
    cap = _require_max_bytes(max_bytes)
    if isinstance(content, (bytes, bytearray)):
        return decode_ingest_bytes(bytes(content), max_bytes=cap)
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    encoded = content.encode("utf-8")
    if len(encoded) > cap:
        raise ValueError(f"ingest payload exceeds {cap} bytes")
    if "\x00" in content:
        raise ValueError("ingest payload contains NUL bytes")
    return content


def normalize_key(value: str | None) -> str:
    if not value:
        return ""
    return " ".join(part for part in _KEY_SPLIT.split(value.strip().lower()) if part)


def normalize_summary(value: str) -> str:
    return " ".join(value.strip().lower().split())


def summary_fingerprint(summary: str) -> str:
    return hashlib.sha256(normalize_summary(summary).encode("utf-8")).hexdigest()


def candidate_fingerprint(summary: str, key: str | None) -> str:
    payload = normalize_key(key) + "\n" + normalize_summary(summary)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _clean_tags(raw: Any) -> tuple[str, ...]:
    if raw is None or raw == "":
        return ()
    items: list[str]
    if isinstance(raw, str):
        items = [part.strip() for part in raw.split(",")]
    elif isinstance(raw, (list, tuple)):
        items = []
        for item in raw:
            if not isinstance(item, str):
                raise ValueError("tags must be strings")
            items.append(item.strip())
    else:
        raise ValueError("tags must be a string or a list of strings")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in items:
        if not item:
            continue
        tag = clean(item, "tag", MAX_TAG_BYTES)
        folded = tag.lower()
        if folded in seen:
            continue
        seen.add(folded)
        cleaned.append(tag)
        if len(cleaned) > MAX_TAGS:
            raise ValueError(f"at most {MAX_TAGS} tags are allowed")
    return tuple(cleaned)


def _optional_key(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("key must be a string")
    text = value.strip()
    if not text:
        return None
    return clean(text, "key", MAX_KEY_BYTES)


def _require_summary(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("summary must be a non-empty string")
    return clean(value, "summary", MAX_SUMMARY_BYTES)


@dataclass(frozen=True)
class IngestCandidate:
    summary: str
    key: str | None
    tags: tuple[str, ...]
    source_line: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "key": self.key,
            "tags": list(self.tags),
            "source_line": self.source_line,
        }


@dataclass(frozen=True)
class IngestIssue:
    source_line: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"source_line": self.source_line, "reason": self.reason}


@dataclass(frozen=True)
class ParseBatch:
    candidates: tuple[IngestCandidate, ...]
    errors: tuple[IngestIssue, ...]


@dataclass(frozen=True)
class IngestResult:
    dry_run: bool
    format: str
    parsed: int
    created: int
    skipped_duplicate: int
    rejected: int
    created_ids: tuple[str, ...]
    errors: tuple[IngestIssue, ...]

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "dry_run": self.dry_run,
            "format": self.format,
            "parsed": self.parsed,
            "created": self.created,
            "skipped_duplicate": self.skipped_duplicate,
            "rejected": self.rejected,
            "created_ids": list(self.created_ids),
            "errors": [item.to_dict() for item in self.errors],
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class MarkdownExport:
    markdown: str
    count: int

    def to_dict(self) -> dict[str, Any]:
        payload = {"markdown": self.markdown, "count": self.count}
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class _VisibleMemory:
    memory_id: str
    scope: str
    key: str
    summary: str
    started: float


def _connect_ro(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.row_factory = sqlite3.Row
    return conn


def _flush_bullet(
    current: dict[str, Any] | None,
    candidates: list[IngestCandidate],
    errors: list[IngestIssue],
) -> None:
    if current is None:
        return
    summary = str(current.get("summary") or "").strip()
    if not summary:
        return
    try:
        candidate = IngestCandidate(
            summary=_require_summary(summary),
            key=_optional_key(current.get("key")),
            tags=_clean_tags(current.get("tags")),
            source_line=int(current["source_line"]),
        )
    except ValueError as exc:
        errors.append(IngestIssue(int(current["source_line"]), str(exc)))
        return
    candidates.append(candidate)


def parse_markdown_entries(content: str) -> ParseBatch:
    """Parse Markdown headings, bullets, and optional ``key: value`` lines."""
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    candidates: list[IngestCandidate] = []
    errors: list[IngestIssue] = []
    in_fence = False
    topic: str | None = None
    current: dict[str, Any] | None = None
    for line_no, raw in enumerate(content.splitlines(), 1):
        if _FENCE_RE.match(raw):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        stripped = raw.strip()
        if not stripped:
            continue
        heading = _HEADING_RE.match(stripped)
        if heading:
            _flush_bullet(current, candidates, errors)
            current = None
            topic = heading.group(2).strip()
            continue
        if stripped.startswith("#"):
            continue
        bullet = _BULLET_RE.match(raw)
        if bullet:
            _flush_bullet(current, candidates, errors)
            text = bullet.group(3).strip()
            if not text:
                current = None
                continue
            tags: tuple[str, ...] = ()
            if topic:
                try:
                    tags = _clean_tags(topic)
                except ValueError:
                    tags = ()
            current = {
                "summary": text,
                "key": None,
                "tags": tags,
                "source_line": line_no,
            }
            continue
        kv = _KV_RE.match(stripped)
        if kv and current is not None:
            field = kv.group(1).strip().lower()
            value = kv.group(2).strip()
            if field == "key":
                current["key"] = value
            elif field == "tags":
                current["tags"] = value
            elif field == "summary" and value:
                current["summary"] = value
            continue
    _flush_bullet(current, candidates, errors)
    return ParseBatch(tuple(candidates), tuple(errors))


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"JSON numbers must be finite (got {value})")


def _parse_jsonl_object(line: str) -> dict[str, Any]:
    loaded = json.loads(line, parse_constant=_reject_json_constant)
    if not isinstance(loaded, dict):
        raise ValueError("JSONL row must be an object")
    return loaded


def parse_jsonl_entries(content: str) -> ParseBatch:
    """Parse JSONL rows, collecting per-line errors without aborting the batch."""
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    candidates: list[IngestCandidate] = []
    errors: list[IngestIssue] = []
    for line_no, raw in enumerate(content.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            row = _parse_jsonl_object(raw)
            summary = _require_summary(row.get("summary"))
            key = _optional_key(row.get("key"))
            tags = _clean_tags(row.get("tags"))
            if "confidence" in row and row["confidence"] is not None:
                confidence = row["confidence"]
                if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
                    raise ValueError("confidence must be a finite number")
                number = float(confidence)
                if not math.isfinite(number):
                    raise ValueError("confidence must be a finite number")
            if "evidence" in row and row["evidence"] is not None:
                evidence = row["evidence"]
                if not isinstance(evidence, str):
                    raise ValueError("evidence must be a string")
                if evidence.strip():
                    clean(evidence, "evidence", MAX_EVIDENCE_BYTES)
            candidates.append(
                IngestCandidate(
                    summary=summary,
                    key=key,
                    tags=tags,
                    source_line=line_no,
                )
            )
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            errors.append(IngestIssue(line_no, str(exc)))
    return ParseBatch(tuple(candidates), tuple(errors))


def parse_entries(content: str, format: str) -> ParseBatch:
    fmt = _require_format(format)
    if fmt == "markdown":
        return parse_markdown_entries(content)
    return parse_jsonl_entries(content)


def _visible_memories(
    service: MemoryService,
    access: Access,
    now: float,
) -> list[_VisibleMemory]:
    path = Path(service.path)
    if not path.is_file():
        return []
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return []
    try:
        rows = conn.execute(
            """SELECT id, scope, fact_key, canonical_key, started
               FROM memories
               WHERE owner = ? AND forgotten = 0
               ORDER BY id ASC
               LIMIT ?""",
            (access.owner, MAX_SCAN_MEMORIES),
        ).fetchall()
    finally:
        conn.close()
    visible: list[_VisibleMemory] = []
    for row in rows:
        hit = service.get_memory(access, str(row["id"]), now=now)
        if hit is None or hit.summary is None:
            continue
        key = ""
        if row["canonical_key"]:
            key = str(row["canonical_key"])
        elif row["fact_key"]:
            key = str(row["fact_key"])
        visible.append(
            _VisibleMemory(
                memory_id=str(row["id"]),
                scope=str(row["scope"]),
                key=key,
                summary=str(hit.summary),
                started=float(row["started"] or 0.0),
            )
        )
    return visible


def _index_visible(
    memories: Iterable[_VisibleMemory],
) -> tuple[set[str], set[str]]:
    keys: set[str] = set()
    summaries: set[str] = set()
    for item in memories:
        folded = normalize_key(item.key)
        if folded:
            keys.add(folded)
        summaries.add(summary_fingerprint(item.summary))
    return keys, summaries


def _is_duplicate(
    candidate: IngestCandidate,
    keys: set[str],
    summaries: set[str],
) -> bool:
    folded = normalize_key(candidate.key)
    if folded and folded in keys:
        return True
    return summary_fingerprint(candidate.summary) in summaries


def _remember_candidate(
    candidate: IngestCandidate,
    keys: set[str],
    summaries: set[str],
) -> None:
    folded = normalize_key(candidate.key)
    if folded:
        keys.add(folded)
    summaries.add(summary_fingerprint(candidate.summary))


def _fact_key_for(candidate: IngestCandidate) -> str:
    if candidate.key:
        return candidate.key
    digest = summary_fingerprint(candidate.summary)[:24]
    return f"ingest:{digest}"


def _create_memory(
    service: MemoryService,
    access: Access,
    candidate: IngestCandidate,
    *,
    scope: str,
    now: float,
) -> str:
    fact_key = _fact_key_for(candidate)
    source_key = "ingest:" + candidate_fingerprint(candidate.summary, candidate.key)
    question = candidate.key or candidate.summary
    try:
        point_id = service.record_point(
            access,
            question,
            candidate.summary,
            source_key=source_key,
            now=now,
        )
    except ValueError:
        point_id = service.record_point(
            access,
            question,
            candidate.summary,
            source_key=f"{source_key}:{int(now)}",
            now=now,
        )
    admission = service.consolidate(
        access,
        point_id,
        Draft(
            candidate.summary,
            fact_key,
            scope=scope,
            canonical_key=candidate.key,
        ),
        admission_score=1.0,
        now=now,
    )
    if admission.memory_id is None or admission.status == "rejected":
        raise ValueError("admission rejected")
    return str(admission.memory_id)


def ingest_text(
    service: MemoryService | str | Path,
    access: Access,
    content: str | bytes,
    *,
    format: str = "markdown",
    scope: str | None = None,
    dry_run: bool = True,
    max_bytes: int = DEFAULT_MAX_BYTES,
    now: float | None = None,
    surface: str = "api",
    actor: str = "",
) -> IngestResult:
    """Parse ``content`` and optionally admit new memories for ``access``."""
    svc = _as_service(service)
    fmt = _require_format(format)
    target_scope = _require_scope(scope)
    dry = _require_bool(dry_run, "dry_run")
    text = _require_text(content, max_bytes=max_bytes)
    at = stamp(now)
    if target_scope == "project" and access.project is None:
        raise ValueError("invalid scope for this access context")

    batch = parse_entries(text, fmt)
    visible = _visible_memories(svc, access, at)
    keys, summaries = _index_visible(visible)

    created_ids: list[str] = []
    skipped = 0
    rejected = len(batch.errors)
    errors = list(batch.errors)
    pending: list[IngestCandidate] = []

    for candidate in batch.candidates:
        if _is_duplicate(candidate, keys, summaries):
            skipped += 1
            continue
        pending.append(candidate)
        _remember_candidate(candidate, keys, summaries)

    if dry:
        return IngestResult(
            dry_run=True,
            format=fmt,
            parsed=len(batch.candidates),
            created=len(pending),
            skipped_duplicate=skipped,
            rejected=rejected,
            created_ids=(),
            errors=tuple(errors),
        )

    if "memory:write" not in access.permissions:
        raise PermissionError("memory:write is required")
    if "conversation:write" not in access.permissions:
        raise PermissionError("conversation:write is required")

    for candidate in pending:
        try:
            memory_id = _create_memory(
                svc, access, candidate, scope=target_scope, now=at
            )
        except (ValueError, PermissionError) as exc:
            rejected += 1
            errors.append(IngestIssue(candidate.source_line, str(exc)))
            continue
        created_ids.append(memory_id)

    result = IngestResult(
        dry_run=False,
        format=fmt,
        parsed=len(batch.candidates),
        created=len(created_ids),
        skipped_duplicate=skipped,
        rejected=rejected,
        created_ids=tuple(created_ids),
        errors=tuple(errors),
    )
    AuditLog(svc).record(
        access.owner,
        "ingest",
        actor=actor or access.session,
        surface=surface,
        target_id="",
        scope=access,
        outcome="ok",
        detail={
            "parsed": result.parsed,
            "created": result.created,
            "skipped_duplicate": result.skipped_duplicate,
            "rejected": result.rejected,
            "dry_run": False,
        },
        now=at,
    )
    return result


def ingest_file(
    service: MemoryService | str | Path,
    access: Access,
    path: str | Path,
    *,
    format: str = "markdown",
    scope: str | None = None,
    dry_run: bool = True,
    max_bytes: int = DEFAULT_MAX_BYTES,
    now: float | None = None,
    surface: str = "cli",
    actor: str = "",
) -> IngestResult:
    """CLI helper: read a local file (or ``-`` is not handled here) and ingest."""
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"input file not found: {target}")
    cap = _require_max_bytes(max_bytes)
    size = target.stat().st_size
    if size > cap:
        raise ValueError(f"ingest payload exceeds {cap} bytes")
    raw = target.read_bytes()
    text = decode_ingest_bytes(raw, max_bytes=cap)
    return ingest_text(
        service,
        access,
        text,
        format=format,
        scope=scope,
        dry_run=dry_run,
        max_bytes=cap,
        now=now,
        surface=surface,
        actor=actor,
    )


def _md_escape_line(text: str) -> str:
    return " ".join(text.replace("\r", "\n").split())


def export_markdown(
    service: MemoryService | str | Path,
    access: Access,
    *,
    limit: int = DEFAULT_EXPORT_LIMIT,
    now: float | None = None,
) -> MarkdownExport:
    """Return Access-scoped L1 Markdown suitable for MEMORY.md review."""
    svc = _as_service(service)
    cap = _require_limit(limit)
    at = stamp(now)
    visible = _visible_memories(svc, access, at)
    visible.sort(
        key=lambda item: (
            SCOPE_ORDER.index(item.scope) if item.scope in SCOPE_ORDER else 99,
            normalize_key(item.key),
            normalize_summary(item.summary),
            item.memory_id,
        )
    )
    selected = visible[:cap]
    grouped: dict[str, list[_VisibleMemory]] = {scope: [] for scope in SCOPE_ORDER}
    extra: dict[str, list[_VisibleMemory]] = {}
    for item in selected:
        if item.scope in grouped:
            grouped[item.scope].append(item)
        else:
            extra.setdefault(item.scope, []).append(item)

    lines = ["# MEMORY", ""]
    for scope in list(SCOPE_ORDER) + sorted(extra):
        rows = grouped.get(scope) or extra.get(scope) or []
        if not rows:
            continue
        lines.append(f"## {scope}")
        lines.append("")
        for item in rows:
            lines.append(f"- {_md_escape_line(item.summary)}")
            if item.key:
                lines.append(f"key: {_md_escape_line(item.key)}")
            lines.append("")
    markdown = "\n".join(lines).rstrip() + "\n"
    return MarkdownExport(markdown=markdown, count=len(selected))
