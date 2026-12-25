"""Episodic timeline, deterministic session digest, and decay forecast.

Zero-dependency, strictly read-only companion over a MemoryService database.
Never writes memory rows and never creates ``memory_links`` or
``memory_audit_log``. Visibility, expiry, owner, scope, project, session,
and L1 summary redaction always go through public ``MemoryService`` APIs.
Timeline and digest payloads contain L1 summaries only — never raw L2
field values or secrets.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from layered_memory.audit import AUDIT_TABLE
from layered_memory.graph import GRAPH_TABLE
from layered_memory.service import (
    Access,
    MemoryService,
    bounded_int,
    stamp,
)


VALID_BUCKETS = frozenset({"day", "week"})
DEFAULT_TIMELINE_LIMIT = 200
MAX_TIMELINE_LIMIT = 200
DEFAULT_DIGEST_LIMIT = 500
MAX_DIGEST_LIMIT = 500
DEFAULT_TOP_TERMS = 10
MAX_TOP_TERMS = 50
DEFAULT_EXPIRING_WITHIN_SECONDS = 7 * 86400
MAX_EXPIRING_WITHIN_SECONDS = 365 * 86400
MAX_SCAN_MEMORIES = 2000
MAX_GRAPH_HUBS = 20
SCOPE_ORDER = ("user", "project", "session")
STATUS_ORDER = ("active", "permanent")

_CJK_START = "\u3400"
_CJK_END = "\u9fff"
_EN_TOKEN = re.compile(r"[a-z0-9_]+")
_CJK_RUN = re.compile(r"[\u3400-\u9fff]+")

EN_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "been", "but", "by",
    "for", "from", "had", "has", "have", "he", "her", "him", "his",
    "i", "if", "in", "into", "is", "it", "its", "me", "my", "no",
    "not", "of", "on", "or", "our", "she", "so", "than", "that",
    "the", "their", "them", "then", "there", "these", "they", "this",
    "to", "too", "was", "we", "were", "will", "with", "you", "your",
})
CJK_STOPWORDS = frozenset({
    "的", "了", "是", "在", "和", "与", "或", "也", "就", "都", "而",
    "及", "等", "这", "那", "我", "你", "他", "她", "它", "们", "着",
    "过", "很", "还", "又", "把", "被", "让", "给", "对", "从", "到",
    "为", "以", "于", "中", "上", "下", "不", "有", "没", "会", "能",
})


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


def _as_service(service: MemoryService | str | Path) -> MemoryService:
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("timeline requires a filesystem SQLite path")
        return service
    return MemoryService(service)


def _optional_stamp(value: Any, name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number")
    try:
        return stamp(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number") from exc


def _require_window(
    since: Any,
    until: Any,
) -> tuple[float | None, float | None]:
    start = _optional_stamp(since, "since")
    end = _optional_stamp(until, "until")
    if start is not None and end is not None and start > end:
        raise ValueError("since must be <= until")
    return start, end


def _require_bucket(value: Any) -> str:
    if not isinstance(value, str) or value not in VALID_BUCKETS:
        raise ValueError("bucket must be day or week")
    return value


def _require_limit(value: Any, *, default: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"limit must be an integer in [1, {maximum}]")
    return bounded_int(value, 1, maximum, "limit")


def _require_top_terms(value: Any) -> int:
    if value is None:
        return DEFAULT_TOP_TERMS
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"top_terms must be an integer in [1, {MAX_TOP_TERMS}]")
    return bounded_int(value, 1, MAX_TOP_TERMS, "top_terms")


def _require_expiring_within(value: Any) -> float:
    if value is None:
        return float(DEFAULT_EXPIRING_WITHIN_SECONDS)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("expiring_within_seconds must be a finite number >= 0")
    seconds = float(value)
    if not math.isfinite(seconds) or seconds < 0.0:
        raise ValueError("expiring_within_seconds must be a finite number >= 0")
    if seconds > MAX_EXPIRING_WITHIN_SECONDS:
        raise ValueError(
            f"expiring_within_seconds must be <= {MAX_EXPIRING_WITHIN_SECONDS}"
        )
    return seconds


def _in_window(ts: float, since: float | None, until: float | None) -> bool:
    if since is not None and ts < since:
        return False
    if until is not None and ts > until:
        return False
    return True


def _utc_day(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def _utc_week(ts: float) -> str:
    iso = datetime.fromtimestamp(ts, tz=timezone.utc).isocalendar()
    return f"{iso.year}-W{iso.week:02d}"


def _bucket_key(ts: float, bucket: str) -> str:
    if bucket == "week":
        return _utc_week(ts)
    return _utc_day(ts)


def _memory_key(row: sqlite3.Row) -> str:
    if row["canonical_key"]:
        return str(row["canonical_key"])
    if row["fact_key"]:
        return str(row["fact_key"])
    return ""


def _updated_at(row: sqlite3.Row) -> float:
    started = float(row["started"] or 0.0)
    candidates = [started]
    if row["observed"] is not None:
        candidates.append(float(row["observed"]))
    if row["confirmed_at"] is not None:
        candidates.append(float(row["confirmed_at"]))
    return max(candidates)


def _status_for(hit_permanent: bool, row_permanent: bool) -> str:
    return "permanent" if hit_permanent or row_permanent else "active"


def _sorted_counts(counter: Counter[str], order: tuple[str, ...]) -> dict[str, int]:
    keys = [key for key in order if counter.get(key)]
    extras = sorted(key for key in counter if key not in order and counter[key])
    return {key: int(counter[key]) for key in keys + extras}


def extract_terms(text: str) -> list[str]:
    """Return deterministic CJK + English keyword tokens from ``text``."""
    if not isinstance(text, str) or not text:
        return []
    lowered = text.lower()
    terms: list[str] = []
    for token in _EN_TOKEN.findall(lowered):
        if len(token) < 2 or token in EN_STOPWORDS:
            continue
        terms.append(token)
    for run in _CJK_RUN.findall(text):
        if len(run) >= 2:
            terms.append(run)
        for index in range(len(run) - 1):
            gram = run[index:index + 2]
            if gram in CJK_STOPWORDS:
                continue
            terms.append(gram)
        if len(run) == 1 and run not in CJK_STOPWORDS:
            terms.append(run)
    return terms


def top_terms_from_texts(texts: list[str], *, limit: int) -> list[TermCount]:
    counts: Counter[str] = Counter()
    for text in texts:
        counts.update(extract_terms(text))
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [TermCount(term=term, count=int(count)) for term, count in ranked[:limit]]


@dataclass(frozen=True)
class TermCount:
    term: str
    count: int

    def to_dict(self) -> dict[str, Any]:
        return {"term": self.term, "count": self.count}


@dataclass(frozen=True)
class TimelineEntry:
    id: str
    key: str
    scope: str
    status: str
    created_at: float
    updated_at: float
    summary: str

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "id": self.id,
            "key": self.key,
            "scope": self.scope,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "summary": self.summary,
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class TimelineBucket:
    key: str
    count: int
    by_scope: dict[str, int]
    by_status: dict[str, int]
    entries: tuple[TimelineEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "key": self.key,
            "count": self.count,
            "by_scope": dict(self.by_scope),
            "by_status": dict(self.by_status),
            "entries": [entry.to_dict() for entry in self.entries],
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class TimelineResult:
    bucket: str
    since: float | None
    until: float | None
    now: float
    total: int
    buckets: tuple[TimelineBucket, ...]

    def render_markdown(self) -> str:
        lines = [
            "# Memory timeline",
            f"bucket: {self.bucket}",
            f"now: {self.now}",
            f"total: {self.total}",
            "",
        ]
        if not self.buckets:
            lines.append("_No visible memories._")
            return "\n".join(lines) + "\n"
        for bucket in self.buckets:
            lines.append(f"## {bucket.key}")
            lines.append(f"count: {bucket.count}")
            if bucket.by_scope:
                scopes = ", ".join(
                    f"{scope}={count}" for scope, count in bucket.by_scope.items()
                )
                lines.append(f"scope: {scopes}")
            if bucket.by_status:
                statuses = ", ".join(
                    f"{status}={count}" for status, count in bucket.by_status.items()
                )
                lines.append(f"status: {statuses}")
            for entry in bucket.entries:
                summary = " ".join(entry.summary.replace("\r", "\n").split())
                lines.append(
                    f"- **{entry.id}** (`{entry.key}`, {entry.scope}, {entry.status})"
                )
                lines.append(f"  {summary}")
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "bucket": self.bucket,
            "since": self.since,
            "until": self.until,
            "now": self.now,
            "total": self.total,
            "buckets": [bucket.to_dict() for bucket in self.buckets],
            "markdown": self.render_markdown(),
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class ExpiringMemory:
    id: str
    key: str
    scope: str
    status: str
    expires_at: float
    summary: str

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "id": self.id,
            "key": self.key,
            "scope": self.scope,
            "status": self.status,
            "expires_at": self.expires_at,
            "summary": self.summary,
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class GraphHub:
    id: str
    degree: int

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "degree": self.degree}


@dataclass(frozen=True)
class DigestResult:
    since: float | None
    until: float | None
    now: float
    total_visible: int
    by_scope: dict[str, int]
    by_status: dict[str, int]
    top_terms: tuple[TermCount, ...]
    expiring_soon: tuple[ExpiringMemory, ...]
    graph_hubs: tuple[GraphHub, ...]
    audit_summary: dict[str, int]
    expiring_within_seconds: float
    memories: tuple[TimelineEntry, ...]

    def render_markdown(self) -> str:
        lines = [
            "# Memory digest",
            f"now: {self.now}",
            f"total_visible: {self.total_visible}",
            "",
            "## Counts by scope",
        ]
        if self.by_scope:
            for scope, count in self.by_scope.items():
                lines.append(f"- {scope}: {count}")
        else:
            lines.append("- (none)")
        lines.append("")
        lines.append("## Counts by status")
        if self.by_status:
            for status, count in self.by_status.items():
                lines.append(f"- {status}: {count}")
        else:
            lines.append("- (none)")
        lines.append("")
        lines.append("## Top terms")
        if self.top_terms:
            for term in self.top_terms:
                lines.append(f"- {term.term}: {term.count}")
        else:
            lines.append("- (none)")
        lines.append("")
        lines.append("## Expiring soon")
        if self.expiring_soon:
            for expiring in self.expiring_soon:
                summary = " ".join(expiring.summary.replace("\r", "\n").split())
                lines.append(
                    f"- **{expiring.id}** (`{expiring.key}`, {expiring.scope}, "
                    f"{expiring.status}, expires_at={expiring.expires_at})"
                )
                lines.append(f"  {summary}")
        else:
            lines.append("- (none)")
        lines.append("")
        lines.append("## Graph hubs")
        if self.graph_hubs:
            for hub in self.graph_hubs:
                lines.append(f"- {hub.id}: degree {hub.degree}")
        else:
            lines.append("- (none)")
        lines.append("")
        lines.append("## Audit summary")
        if self.audit_summary:
            for action, count in self.audit_summary.items():
                lines.append(f"- {action}: {count}")
        else:
            lines.append("- (none)")
        lines.append("")
        lines.append("## Visible memories")
        if self.memories:
            for memory in self.memories:
                summary = " ".join(memory.summary.replace("\r", "\n").split())
                lines.append(
                    f"- **{memory.id}** (`{memory.key}`, {memory.scope}, {memory.status})"
                )
                lines.append(f"  {summary}")
        else:
            lines.append("- (none)")
        return "\n".join(lines).rstrip() + "\n"

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "since": self.since,
            "until": self.until,
            "now": self.now,
            "total_visible": self.total_visible,
            "by_scope": dict(self.by_scope),
            "by_status": dict(self.by_status),
            "top_terms": [item.to_dict() for item in self.top_terms],
            "expiring_soon": [item.to_dict() for item in self.expiring_soon],
            "graph_hubs": [item.to_dict() for item in self.graph_hubs],
            "audit_summary": dict(self.audit_summary),
            "expiring_within_seconds": self.expiring_within_seconds,
            "memories": [item.to_dict() for item in self.memories],
            "markdown": self.render_markdown(),
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class _VisibleMemory:
    memory_id: str
    key: str
    scope: str
    status: str
    created_at: float
    updated_at: float
    summary: str
    expires_at: float | None


def _visible_memories(
    service: MemoryService,
    access: Access,
    now: float,
    *,
    since: float | None,
    until: float | None,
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
            """SELECT id, scope, fact_key, canonical_key, started, observed,
                      confirmed_at, permanent, expires
               FROM memories
               WHERE owner = ? AND forgotten = 0
               ORDER BY started ASC, id ASC
               LIMIT ?""",
            (access.owner, MAX_SCAN_MEMORIES),
        ).fetchall()
    finally:
        conn.close()
    visible: list[_VisibleMemory] = []
    for row in rows:
        created_at = float(row["started"] or 0.0)
        if not _in_window(created_at, since, until):
            continue
        hit = service.get_memory(access, str(row["id"]), now=now)
        if hit is None or hit.summary is None:
            continue
        expires_raw = row["expires"]
        expires_at = None if expires_raw is None else float(expires_raw)
        visible.append(
            _VisibleMemory(
                memory_id=str(row["id"]),
                key=_memory_key(row),
                scope=str(row["scope"]),
                status=_status_for(bool(hit.permanent), bool(row["permanent"])),
                created_at=created_at,
                updated_at=_updated_at(row),
                summary=str(hit.summary),
                expires_at=expires_at,
            )
        )
    return visible


def _select_recent(items: list[_VisibleMemory], limit: int) -> list[_VisibleMemory]:
    ranked = sorted(items, key=lambda item: (-item.created_at, item.memory_id))
    chosen = ranked[:limit]
    chosen.sort(key=lambda item: (item.created_at, item.memory_id))
    return chosen


def _graph_hubs(
    path: Path,
    owner: str,
    visible_ids: set[str],
) -> tuple[GraphHub, ...]:
    if not visible_ids or not path.is_file():
        return ()
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return ()
    try:
        if not _table_exists(conn, GRAPH_TABLE):
            return ()
        rows = conn.execute(
            """SELECT src_id, dst_id FROM memory_links
               WHERE owner = ?
               ORDER BY src_id, dst_id, relation""",
            (owner,),
        ).fetchall()
    finally:
        conn.close()
    degree: Counter[str] = Counter()
    for row in rows:
        src = str(row["src_id"])
        dst = str(row["dst_id"])
        if src not in visible_ids or dst not in visible_ids or src == dst:
            continue
        degree[src] += 1
        degree[dst] += 1
    ranked = sorted(degree.items(), key=lambda item: (-item[1], item[0]))
    return tuple(
        GraphHub(id=memory_id, degree=int(count))
        for memory_id, count in ranked[:MAX_GRAPH_HUBS]
        if count > 0
    )


def _audit_summary(
    path: Path,
    owner: str,
    *,
    since: float | None,
    until: float | None,
) -> dict[str, int]:
    if not path.is_file():
        return {}
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return {}
    try:
        if not _table_exists(conn, AUDIT_TABLE):
            return {}
        clauses = ["owner = ?"]
        params: list[Any] = [owner]
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)
        if until is not None:
            clauses.append("ts <= ?")
            params.append(until)
        rows = conn.execute(
            f"""SELECT action, COUNT(*) AS n
                FROM memory_audit_log
                WHERE {' AND '.join(clauses)}
                GROUP BY action
                ORDER BY action ASC""",
            params,
        ).fetchall()
    finally:
        conn.close()
    return {str(row["action"]): int(row["n"]) for row in rows}


def build_timeline(
    service: MemoryService | str | Path,
    access: Access,
    *,
    since: float | None = None,
    until: float | None = None,
    bucket: str = "day",
    limit: int = DEFAULT_TIMELINE_LIMIT,
    now: float | None = None,
) -> TimelineResult:
    """Group Access-visible memories into deterministic UTC buckets."""
    svc = _as_service(service)
    start, end = _require_window(since, until)
    kind = _require_bucket(bucket)
    cap = _require_limit(limit, default=DEFAULT_TIMELINE_LIMIT, maximum=MAX_TIMELINE_LIMIT)
    at = stamp(now)
    visible = _select_recent(
        _visible_memories(svc, access, at, since=start, until=end),
        cap,
    )
    grouped: dict[str, list[_VisibleMemory]] = {}
    for item in visible:
        grouped.setdefault(_bucket_key(item.created_at, kind), []).append(item)
    buckets: list[TimelineBucket] = []
    for key in sorted(grouped):
        rows = grouped[key]
        scope_counts: Counter[str] = Counter(item.scope for item in rows)
        status_counts: Counter[str] = Counter(item.status for item in rows)
        entries = tuple(
            TimelineEntry(
                id=item.memory_id,
                key=item.key,
                scope=item.scope,
                status=item.status,
                created_at=item.created_at,
                updated_at=item.updated_at,
                summary=item.summary,
            )
            for item in rows
        )
        buckets.append(
            TimelineBucket(
                key=key,
                count=len(entries),
                by_scope=_sorted_counts(scope_counts, SCOPE_ORDER),
                by_status=_sorted_counts(status_counts, STATUS_ORDER),
                entries=entries,
            )
        )
    return TimelineResult(
        bucket=kind,
        since=start,
        until=end,
        now=at,
        total=len(visible),
        buckets=tuple(buckets),
    )


def build_digest(
    service: MemoryService | str | Path,
    access: Access,
    *,
    since: float | None = None,
    until: float | None = None,
    expiring_within_seconds: float = DEFAULT_EXPIRING_WITHIN_SECONDS,
    top_terms: int = DEFAULT_TOP_TERMS,
    limit: int = DEFAULT_DIGEST_LIMIT,
    now: float | None = None,
) -> DigestResult:
    """Build a deterministic Access-scoped digest and decay forecast."""
    svc = _as_service(service)
    start, end = _require_window(since, until)
    horizon = _require_expiring_within(expiring_within_seconds)
    term_cap = _require_top_terms(top_terms)
    cap = _require_limit(limit, default=DEFAULT_DIGEST_LIMIT, maximum=MAX_DIGEST_LIMIT)
    at = stamp(now)
    visible = _select_recent(
        _visible_memories(svc, access, at, since=start, until=end),
        cap,
    )
    scope_counts: Counter[str] = Counter(item.scope for item in visible)
    status_counts: Counter[str] = Counter(item.status for item in visible)
    texts = [f"{item.key} {item.summary}" for item in visible]
    terms = tuple(top_terms_from_texts(texts, limit=term_cap))
    horizon_end = at + horizon
    expiring = [
        item
        for item in visible
        if item.expires_at is not None and at < item.expires_at <= horizon_end
    ]
    expiring.sort(key=lambda item: (item.expires_at or 0.0, item.memory_id))
    path = Path(svc.path)
    visible_ids = {item.memory_id for item in visible}
    hubs = _graph_hubs(path, access.owner, visible_ids)
    audit = _audit_summary(path, access.owner, since=start, until=end)
    return DigestResult(
        since=start,
        until=end,
        now=at,
        total_visible=len(visible),
        by_scope=_sorted_counts(scope_counts, SCOPE_ORDER),
        by_status=_sorted_counts(status_counts, STATUS_ORDER),
        top_terms=terms,
        expiring_soon=tuple(
            ExpiringMemory(
                id=item.memory_id,
                key=item.key,
                scope=item.scope,
                status=item.status,
                expires_at=float(item.expires_at or 0.0),
                summary=item.summary,
            )
            for item in expiring
        ),
        graph_hubs=hubs,
        audit_summary=audit,
        expiring_within_seconds=horizon,
        memories=tuple(
            TimelineEntry(
                id=item.memory_id,
                key=item.key,
                scope=item.scope,
                status=item.status,
                created_at=item.created_at,
                updated_at=item.updated_at,
                summary=item.summary,
            )
            for item in visible
        ),
    )
