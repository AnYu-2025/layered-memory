"""Read-only multi-database federation, recall fusion, and context packing.

Zero-dependency companion that queries a primary MemoryService database plus
optional pre-registered secondary databases. Every source is opened strictly
read-only (SQLite URI ``mode=ro`` plus ``query_only``). Missing files are
never created. Visibility, expiry, owner, project, session, forgotten rows,
and L1 summary access always go through public MemoryService APIs. Reports
contain L1 summaries only — never raw L2 field values, other-owner rows, or
host filesystem paths in sanitized mode.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from layered_memory.packer import (
    DEFAULT_BUDGET_TOKENS,
    MAX_BUDGET_TOKENS,
    MIN_BUDGET_TOKENS,
    VALID_FORMATS,
    _truncate_to_budget,
    _xml_attr,
    estimate_tokens,
)
from layered_memory.service import (
    APP_ID,
    SCHEMA_VERSION,
    Access,
    Hit,
    MemoryService,
    bounded_int,
    stamp,
)


ALIAS_RE = re.compile(r"^[A-Za-z0-9._-]+$")
PRIMARY_ALIAS = "primary"
VALID_FUSIONS = frozenset({"rrf", "weighted"})
DEFAULT_FUSION = "rrf"
RRF_K = 60
DEFAULT_LIMIT = 10
MAX_LIMIT = 50
MAX_QUERY_BYTES = 4096
MAX_SOURCES = 32
NEAR_DUP_JACCARD = 0.92
_WEIGHT_TOKEN_RE = re.compile(
    r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$"
)
_NONFINITE_WEIGHT_TOKENS = frozenset({
    "nan",
    "+nan",
    "-nan",
    "inf",
    "+inf",
    "-inf",
    "infinity",
    "+infinity",
    "-infinity",
})
_PATH_LEAK_KEYS = frozenset({
    "path",
    "db",
    "db_path",
    "file",
    "filename",
    "filepath",
    "source_path",
})


@dataclass(frozen=True)
class FederatedSource:
    """One pre-registered secondary database.

    ``owner`` is never stored here: federated queries always bind the
    caller's owner. Optional ``project`` / ``session`` override the
    caller's scope for this source only.
    """

    alias: str
    db_path: Path
    weight: float = 1.0
    project: str | None = None
    session: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "alias", _require_alias(self.alias))
        object.__setattr__(self, "db_path", Path(self.db_path))
        object.__setattr__(self, "weight", _require_weight(self.weight))
        if self.project is not None:
            object.__setattr__(self, "project", _require_scope_text(self.project, "project"))
        if self.session is not None:
            object.__setattr__(self, "session", _require_scope_text(self.session, "session"))


def _require_alias(value: Any) -> str:
    if not isinstance(value, str) or not value or ALIAS_RE.fullmatch(value) is None:
        raise ValueError("alias must match [A-Za-z0-9._-]+")
    if value == PRIMARY_ALIAS:
        raise ValueError("alias 'primary' is reserved for the bound database")
    return value


def _require_scope_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip() or value.strip() != value:
        raise ValueError(f"{name} must be a non-empty string without surrounding whitespace")
    if len(value) > 256:
        raise ValueError(f"{name} exceeds 256 characters")
    return value


def _require_weight(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("weight must be a finite number > 0")
    weight = float(value)
    if not math.isfinite(weight) or weight <= 0.0:
        raise ValueError("weight must be a finite number > 0")
    return weight


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _require_query(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("query must be a string")
    if len(value.encode("utf-8")) > MAX_QUERY_BYTES:
        raise ValueError(f"query exceeds {MAX_QUERY_BYTES} UTF-8 bytes")
    return value


def _require_limit(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"limit must be an integer in [1, {MAX_LIMIT}]")
    return bounded_int(value, 1, MAX_LIMIT, "limit")


def _require_fusion(value: Any) -> str:
    if not isinstance(value, str) or value not in VALID_FUSIONS:
        raise ValueError("fusion must be rrf or weighted")
    return value


def _require_budget(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"budget_tokens must be an integer >= {MIN_BUDGET_TOKENS}"
        )
    if value < MIN_BUDGET_TOKENS or value > MAX_BUDGET_TOKENS:
        raise ValueError(
            f"budget_tokens must be an integer in "
            f"[{MIN_BUDGET_TOKENS}, {MAX_BUDGET_TOKENS}]"
        )
    return value


def _require_format(value: Any) -> str:
    if not isinstance(value, str) or value not in VALID_FORMATS:
        raise ValueError("format must be markdown, xml, or json")
    return value


def _looks_like_weight_token(text: str) -> bool:
    token = text.strip()
    if not token:
        return False
    if token.lower() in _NONFINITE_WEIGHT_TOKENS:
        return True
    return _WEIGHT_TOKEN_RE.fullmatch(token) is not None


def parse_source_spec(spec: str) -> FederatedSource:
    """Parse ``alias=path`` or ``alias=path:weight``.

    Windows drive letters such as ``C:\\foo\\bar.db`` are preserved: a
    trailing ``:weight`` is recognized only when the suffix is numeric
    (or a non-finite token, which is then rejected).
    """
    if not isinstance(spec, str) or "=" not in spec:
        raise ValueError("source spec must be alias=path or alias=path:weight")
    alias, rest = spec.split("=", 1)
    alias = alias.strip()
    rest = rest.strip()
    if not rest:
        raise ValueError("source path is empty")
    path_text = rest
    weight = 1.0
    if ":" in rest:
        head, tail = rest.rsplit(":", 1)
        windows_drive_only = len(head) == 1 and head.isalpha()
        if not windows_drive_only and _looks_like_weight_token(tail):
            if not head:
                raise ValueError("source path is empty")
            try:
                parsed_weight = float(tail)
            except ValueError as exc:
                raise ValueError("weight must be a finite number > 0") from exc
            weight = _require_weight(parsed_weight)
            path_text = head
    return FederatedSource(alias=alias, db_path=Path(path_text), weight=weight)


def parse_source_specs(specs: Sequence[str] | None) -> tuple[FederatedSource, ...]:
    if not specs:
        return ()
    parsed: list[FederatedSource] = []
    seen: set[str] = set()
    for spec in specs:
        source = parse_source_spec(spec)
        if source.alias in seen:
            raise ValueError(f"duplicate federated source alias: {source.alias}")
        seen.add(source.alias)
        parsed.append(source)
    if len(parsed) > MAX_SOURCES:
        raise ValueError(f"at most {MAX_SOURCES} federated sources are allowed")
    return tuple(parsed)


def normalize_sources(
    sources: Sequence[FederatedSource | str] | None,
) -> tuple[FederatedSource, ...]:
    if not sources:
        return ()
    parsed: list[FederatedSource] = []
    seen: set[str] = set()
    for item in sources:
        source = parse_source_spec(item) if isinstance(item, str) else item
        if not isinstance(source, FederatedSource):
            raise ValueError("sources must be FederatedSource values or alias=path specs")
        if source.alias in seen:
            raise ValueError(f"duplicate federated source alias: {source.alias}")
        seen.add(source.alias)
        parsed.append(source)
    if len(parsed) > MAX_SOURCES:
        raise ValueError(f"at most {MAX_SOURCES} federated sources are allowed")
    return tuple(parsed)


def _connect_ro(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.row_factory = sqlite3.Row
    return conn


def _is_layered_memory_db(path: Path) -> bool:
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return False
    try:
        identity = tuple(
            conn.execute(f"PRAGMA {name}").fetchone()[0]
            for name in ("application_id", "user_version")
        )
        if identity != (APP_ID, SCHEMA_VERSION):
            return False
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memories'"
        ).fetchone()
        return row is not None
    except sqlite3.Error:
        return False
    finally:
        conn.close()


def _open_readonly_service(path: Path) -> MemoryService:
    if not path.is_file():
        raise FileNotFoundError("database does not exist")
    if not _is_layered_memory_db(path):
        raise ValueError("database is not a valid layered-memory schema v4 file")
    return MemoryService(path, read_only=True)


def _source_access(caller: Access, source: FederatedSource | None) -> Access:
    if source is None:
        return caller
    session = caller.session if source.session is None else source.session
    project = caller.project if source.project is None else source.project
    return Access(caller.owner, session, project, caller.permissions)


def _status_entry(
    *,
    alias: str,
    weight: float,
    available: bool,
    hit_count: int,
    error: str | None = None,
    db_path: Path | None = None,
    sanitize_paths: bool = True,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "alias": alias,
        "weight": weight,
        "available": available,
        "hit_count": hit_count,
    }
    if error:
        payload["error"] = error
    if not sanitize_paths and db_path is not None:
        payload["db_path"] = str(db_path)
    return payload


def list_federated_sources(
    sources: Sequence[FederatedSource | str] | None,
    *,
    primary_path: str | Path | None = None,
    include_primary: bool = True,
    sanitize_paths: bool = True,
) -> dict[str, Any]:
    """Return configured aliases, weights, and availability without host paths."""
    configured = normalize_sources(sources)
    include_primary_flag = _require_bool(include_primary, "include_primary")
    entries: list[dict[str, Any]] = []
    if include_primary_flag:
        primary = Path(primary_path) if primary_path is not None else None
        available = bool(primary is not None and primary.is_file() and _is_layered_memory_db(primary))
        entries.append(
            _status_entry(
                alias=PRIMARY_ALIAS,
                weight=1.0,
                available=available,
                hit_count=0,
                error=None if available else "primary database is missing or unreadable",
                db_path=primary,
                sanitize_paths=sanitize_paths,
            )
        )
    for source in configured:
        available = source.db_path.is_file() and _is_layered_memory_db(source.db_path)
        entries.append(
            _status_entry(
                alias=source.alias,
                weight=source.weight,
                available=available,
                hit_count=0,
                error=None if available else "source database is missing or unreadable",
                db_path=source.db_path,
                sanitize_paths=sanitize_paths,
            )
        )
    payload = {
        "include_primary": include_primary_flag,
        "sources": entries,
        "count": len(entries),
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload


def _hydrate_hit(
    service: MemoryService,
    access: Access,
    hit: Hit,
    *,
    now: float,
) -> dict[str, Any] | None:
    live = service.get_memory(access, hit.memory_id, now=now)
    if live is None or not live.summary:
        return None
    score = float(hit.score)
    if not math.isfinite(score):
        score = 0.0
    return {
        "memory_id": live.memory_id,
        "version": live.version,
        "level": hit.level,
        "score": score,
        "summary": None if (hit.level == "L1" and hit.summary is None) else live.summary,
        "permanent": bool(live.permanent),
    }


def _query_source(
    *,
    alias: str,
    path: Path,
    weight: float,
    access: Access,
    query: str,
    now: float,
    per_source_limit: int,
    strict: bool,
    sanitize_paths: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not path.is_file():
        message = "source database is missing or unreadable"
        if strict:
            raise ValueError(f"federated source '{alias}' is missing or unreadable")
        return (
            _status_entry(
                alias=alias,
                weight=weight,
                available=False,
                hit_count=0,
                error=message,
                db_path=path,
                sanitize_paths=sanitize_paths,
            ),
            [],
        )
    try:
        service = _open_readonly_service(path)
        found = service.search(access, query, limit=per_source_limit, now=now)
    except (OSError, sqlite3.Error, ValueError, TypeError) as exc:
        if strict:
            raise ValueError(
                f"federated source '{alias}' is missing, unreadable, or not a valid layered-memory database"
            ) from exc
        return (
            _status_entry(
                alias=alias,
                weight=weight,
                available=False,
                hit_count=0,
                error="source database is missing, unreadable, or not a valid layered-memory database",
                db_path=path,
                sanitize_paths=sanitize_paths,
            ),
            [],
        )
    hits: list[dict[str, Any]] = []
    for rank, hit in enumerate(found.hits, start=1):
        hydrated = _hydrate_hit(service, access, hit, now=now)
        if hydrated is None:
            continue
        hydrated["source_alias"] = alias
        hydrated["source_rank"] = rank
        hydrated["source_score"] = hydrated["score"]
        hydrated["source_weight"] = weight
        hits.append(hydrated)
    # Re-number ranks after dropping unhydratable hits so fusion stays dense.
    for rank, item in enumerate(hits, start=1):
        item["source_rank"] = rank
    return (
        _status_entry(
            alias=alias,
            weight=weight,
            available=True,
            hit_count=len(hits),
            db_path=path,
            sanitize_paths=sanitize_paths,
        ),
        hits,
    )


def _normalize_summary(text: str) -> str:
    return " ".join(text.casefold().split())


def _token_set(text: str) -> set[str]:
    return {token for token in _normalize_summary(text).split(" ") if token}


def _near_identical(left: str, right: str) -> bool:
    if _normalize_summary(left) == _normalize_summary(right):
        return True
    a = _token_set(left)
    b = _token_set(right)
    if not a or not b:
        return False
    union = a | b
    if not union:
        return False
    return (len(a & b) / len(union)) >= NEAR_DUP_JACCARD


def _rrf_score(weight: float, rank: int) -> float:
    return weight / (RRF_K + rank)


def _weighted_scores(hits: list[dict[str, Any]], weight: float) -> None:
    if not hits:
        return
    scores = [float(item["source_score"]) for item in hits]
    lo = min(scores)
    hi = max(scores)
    for item in hits:
        raw = float(item["source_score"])
        if hi > lo:
            normalized = (raw - lo) / (hi - lo)
        elif hi > 0.0:
            normalized = raw / hi
        else:
            normalized = 0.0
        item["fused_score"] = normalized * weight


def _fuse_hits(
    per_source: list[tuple[str, float, list[dict[str, Any]]]],
    *,
    fusion: str,
) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    for alias, weight, hits in per_source:
        ranked = list(hits)
        if fusion == "weighted":
            _weighted_scores(ranked, weight)
        else:
            for item in ranked:
                item["fused_score"] = _rrf_score(weight, int(item["source_rank"]))
        for item in ranked:
            item["source_alias"] = alias
            item["also_in_sources"] = []
            merged.append(item)
    merged.sort(
        key=lambda item: (
            -float(item["fused_score"]),
            str(item["source_alias"]),
            str(item["memory_id"]),
        )
    )
    return merged


def _dedup_hits(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    kept: list[dict[str, Any]] = []
    for item in hits:
        if item["summary"] is None:
            kept.append(item)
            continue
        match: dict[str, Any] | None = None
        for existing in kept:
            if existing["summary"] is None:
                continue
            if _near_identical(str(existing["summary"]), str(item["summary"])):
                match = existing
                break
        if match is None:
            kept.append(item)
            continue
        alias = str(item["source_alias"])
        extras = list(match.get("also_in_sources") or [])
        if alias != match["source_alias"] and alias not in extras:
            extras.append(alias)
            extras.sort()
            match["also_in_sources"] = extras
    return kept


def _public_result(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "memory_id": item["memory_id"],
        "version": item["version"],
        "level": item["level"],
        "score": item["score"],
        "summary": item["summary"],
        "permanent": item["permanent"],
        "source_alias": item["source_alias"],
        "source_rank": item["source_rank"],
        "source_score": item["source_score"],
        "fused_score": item["fused_score"],
        "also_in_sources": list(item.get("also_in_sources") or []),
    }


def _primary_path(
    primary: MemoryService | str | Path | None,
) -> Path | None:
    if primary is None:
        return None
    if isinstance(primary, MemoryService):
        if not primary.path:
            raise ValueError("federation requires a filesystem SQLite path")
        return Path(primary.path)
    return Path(primary)


def federated_recall(
    primary: MemoryService | str | Path | None,
    access: Access,
    query: str,
    sources: Sequence[FederatedSource | str] | None = None,
    *,
    include_primary: bool = True,
    limit: int = DEFAULT_LIMIT,
    fusion: str = DEFAULT_FUSION,
    dedup: bool = True,
    strict: bool = False,
    now: float | None = None,
    sanitize_paths: bool = True,
    source_filter: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Recall L1 summaries from the primary DB and configured secondary DBs."""
    if not isinstance(access, Access):
        raise ValueError("access must be an Access")
    query_text = _require_query(query)
    include_primary_flag = _require_bool(include_primary, "include_primary")
    cap = _require_limit(limit)
    fusion_name = _require_fusion(fusion)
    dedup_flag = _require_bool(dedup, "dedup")
    strict_flag = _require_bool(strict, "strict")
    sanitize = _require_bool(sanitize_paths, "sanitize_paths")
    at = stamp(now)
    configured = normalize_sources(sources)
    allowed_aliases = {source.alias for source in configured}
    if include_primary_flag:
        allowed_aliases.add(PRIMARY_ALIAS)
    selected_aliases: set[str] | None = None
    if source_filter is not None:
        selected_aliases = set()
        for raw in source_filter:
            if not isinstance(raw, str) or not raw:
                raise ValueError("sources filter must contain alias strings")
            if raw != PRIMARY_ALIAS and ALIAS_RE.fullmatch(raw) is None:
                raise ValueError("unknown federated source alias")
            if raw not in allowed_aliases:
                raise ValueError(f"unknown federated source alias: {raw}")
            selected_aliases.add(raw)
        if not selected_aliases:
            raise ValueError("sources filter must name at least one configured alias")

    jobs: list[tuple[str, Path, float, Access]] = []
    primary_path = _primary_path(primary)
    if include_primary_flag and (selected_aliases is None or PRIMARY_ALIAS in selected_aliases):
        if primary_path is None:
            raise ValueError("primary database path is required when include_primary is true")
        jobs.append((PRIMARY_ALIAS, primary_path, 1.0, access))
    for source in configured:
        if selected_aliases is not None and source.alias not in selected_aliases:
            continue
        jobs.append(
            (
                source.alias,
                source.db_path,
                source.weight,
                _source_access(access, source),
            )
        )
    if not jobs:
        raise ValueError("federated recall requires the primary database or at least one source")

    per_source_limit = MAX_LIMIT
    statuses: list[dict[str, Any]] = []
    ranked_sources: list[tuple[str, float, list[dict[str, Any]]]] = []
    for alias, path, weight, source_access in jobs:
        status, hits = _query_source(
            alias=alias,
            path=path,
            weight=weight,
            access=source_access,
            query=query_text,
            now=at,
            per_source_limit=per_source_limit,
            strict=strict_flag,
            sanitize_paths=sanitize,
        )
        statuses.append(status)
        ranked_sources.append((alias, weight, hits))

    fused = _fuse_hits(ranked_sources, fusion=fusion_name)
    total_merged = len(fused)
    if dedup_flag:
        fused = _dedup_hits(fused)
    results = [_public_result(item) for item in fused[:cap]]
    payload = {
        "query": query_text,
        "fusion": fusion_name,
        "now": at,
        "include_primary": include_primary_flag,
        "dedup": dedup_flag,
        "strict": strict_flag,
        "limit": cap,
        "sources": statuses,
        "source_statuses": statuses,
        "total_merged": total_merged,
        "results": results,
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    _assert_no_path_leak(payload, sanitize=sanitize)
    return payload


def _assert_no_path_leak(payload: Mapping[str, Any], *, sanitize: bool) -> None:
    if not sanitize:
        return
    blob = json.dumps(payload, ensure_ascii=False)
    for key in _PATH_LEAK_KEYS:
        if f'"{key}"' in blob:
            raise RuntimeError("federated report leaked a filesystem path field")


def _render_markdown(items: list[dict[str, Any]], *, budget: int, query: str) -> str:
    lines = [
        "# Federated memory context",
        f"query: {query}",
        f"budget_tokens: {budget}",
        "",
    ]
    if not items:
        lines.append("_No memories packed._")
        return "\n".join(lines) + "\n"
    for item in items:
        alias = str(item["source_alias"])
        lines.append(
            f"- **{item['memory_id']}** [{alias}] "
            f"(score={float(item['fused_score']):.6f}, source_rank={item['source_rank']})"
        )
        summary = str(item["summary"]).replace("\r\n", "\n").replace("\r", "\n")
        for part in summary.split("\n"):
            lines.append(f"  {part}")
    return "\n".join(lines).rstrip() + "\n"


def _render_xml(items: list[dict[str, Any]], *, budget: int, query: str) -> str:
    parts = [
        "<federated_context"
        f' budget_tokens="{budget}"'
        f' query="{_xml_attr(query)}"'
        ">",
    ]
    for item in items:
        parts.append(
            "<memory"
            f' id="{_xml_attr(str(item["memory_id"]))}"'
            f' source_alias="{_xml_attr(str(item["source_alias"]))}"'
            f' source_rank="{int(item["source_rank"])}"'
            f' fused_score="{float(item["fused_score"]):.6f}"'
            ">"
            f"{xml_escape(str(item['summary']))}"
            "</memory>"
        )
    parts.append("</federated_context>")
    return "".join(parts)


def _render_json(items: list[dict[str, Any]], *, budget: int, query: str) -> str:
    payload = {
        "format": "json",
        "query": query,
        "budget_tokens": budget,
        "memories": [
            {
                "id": item["memory_id"],
                "source_alias": item["source_alias"],
                "source_rank": item["source_rank"],
                "fused_score": item["fused_score"],
                "also_in_sources": list(item.get("also_in_sources") or []),
                "summary": item["summary"],
            }
            for item in items
        ],
    }
    return json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _render_pack(
    items: list[dict[str, Any]],
    *,
    fmt: str,
    budget: int,
    query: str,
) -> str:
    if fmt == "xml":
        return _render_xml(items, budget=budget, query=query)
    if fmt == "json":
        return _render_json(items, budget=budget, query=query)
    return _render_markdown(items, budget=budget, query=query)


def federated_pack(
    primary: MemoryService | str | Path | None,
    access: Access,
    query: str,
    sources: Sequence[FederatedSource | str] | None = None,
    *,
    include_primary: bool = True,
    limit: int = DEFAULT_LIMIT,
    fusion: str = DEFAULT_FUSION,
    dedup: bool = True,
    strict: bool = False,
    now: float | None = None,
    budget_tokens: int = DEFAULT_BUDGET_TOKENS,
    format: str = "markdown",
    sanitize_paths: bool = True,
    source_filter: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Pack federated L1 hits under a strict token budget with source attribution."""
    budget = _require_budget(budget_tokens)
    fmt = _require_format(format)
    report = federated_recall(
        primary,
        access,
        query,
        sources,
        include_primary=include_primary,
        limit=limit,
        fusion=fusion,
        dedup=dedup,
        strict=strict,
        now=now,
        sanitize_paths=sanitize_paths,
        source_filter=source_filter,
    )
    selected: list[dict[str, Any]] = []
    dropped_budget: list[str] = []
    for item in report["results"]:
        if not item.get("summary"):
            continue
        trial = selected + [item]
        rendered = _render_pack(trial, fmt=fmt, budget=budget, query=report["query"])
        if estimate_tokens(rendered) <= budget:
            selected = trial
        else:
            dropped_budget.append(f"{item['source_alias']}:{item['memory_id']}")

    rendered = _render_pack(selected, fmt=fmt, budget=budget, query=report["query"])
    used = estimate_tokens(rendered)
    truncated = False
    while selected and used > budget:
        dropped = selected.pop()
        dropped_budget.append(f"{dropped['source_alias']}:{dropped['memory_id']}")
        rendered = _render_pack(selected, fmt=fmt, budget=budget, query=report["query"])
        used = estimate_tokens(rendered)
    if used > budget:
        rendered = _truncate_to_budget(rendered, budget)
        used = estimate_tokens(rendered)
        truncated = True
        selected = []
    if used > budget:
        rendered = ""
        used = 0
        selected = []
        truncated = True

    packed = {
        "query": report["query"],
        "fusion": report["fusion"],
        "now": report["now"],
        "format": fmt,
        "budget_tokens": budget,
        "used_tokens": used,
        "truncated": truncated,
        "sources": report["sources"],
        "source_statuses": report["source_statuses"],
        "total_merged": report["total_merged"],
        "included": [
            {
                "memory_id": item["memory_id"],
                "source_alias": item["source_alias"],
                "source_rank": item["source_rank"],
                "fused_score": item["fused_score"],
                "also_in_sources": list(item.get("also_in_sources") or []),
                "summary": item["summary"],
                "estimated_tokens": estimate_tokens(str(item["summary"])),
            }
            for item in selected
        ],
        "dropped_budget": dropped_budget,
        "rendered": rendered,
        "results": report["results"],
    }
    json.dumps(packed, ensure_ascii=False, allow_nan=False)
    _assert_no_path_leak(packed, sanitize=sanitize_paths)
    return packed


def render_federated_markdown(report: Mapping[str, Any]) -> str:
    """Render a federated recall or pack report as operator Markdown."""
    if not isinstance(report, Mapping):
        raise ValueError("report must be a mapping")
    if "rendered" in report and report.get("format") == "markdown":
        text = str(report["rendered"])
        return text if text.endswith("\n") else text + "\n"
    lines = [
        "# Federated recall",
        f"query: {report.get('query', '')}",
        f"fusion: {report.get('fusion', DEFAULT_FUSION)}",
        f"now: {report.get('now', '')}",
        f"total_merged: {report.get('total_merged', 0)}",
        "",
        "## Sources",
    ]
    for source in report.get("sources") or []:
        status = "available" if source.get("available") else "unavailable"
        extra = f" error={source['error']}" if source.get("error") else ""
        lines.append(
            f"- {source.get('alias')} weight={source.get('weight')} "
            f"hits={source.get('hit_count')} {status}{extra}"
        )
    lines.append("")
    lines.append("## Results")
    results = list(report.get("results") or [])
    if not results:
        lines.append("_No federated hits._")
        return "\n".join(lines) + "\n"
    for item in results:
        also = item.get("also_in_sources") or []
        also_text = f" also_in={','.join(also)}" if also else ""
        lines.append(
            f"- **{item.get('memory_id')}** [{item.get('source_alias')}] "
            f"rank={item.get('source_rank')} fused={float(item.get('fused_score') or 0.0):.6f}"
            f"{also_text}"
        )
        if item.get("summary") is None:
            lines.append("  [L1 summary redacted]")
        else:
            summary = str(item.get("summary") or "").replace("\r\n", "\n").replace("\r", "\n")
            for part in summary.split("\n"):
                lines.append(f"  {part}")
    return "\n".join(lines).rstrip() + "\n"
