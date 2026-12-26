"""Deterministic token-budget context packer and prompt composer.

Read-only companion over a MemoryService database. Never writes memory rows
and never creates ``memory_links`` or ``memory_audit_log``. Visibility,
expiry, owner, scope, project, session, and L1 summary redaction always go
through public ``MemoryService`` APIs. Packed prompts contain summaries
only — never raw L2 field values or secrets.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import math
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from layered_memory.graph import GRAPH_TABLE, MAX_RECALL_HOPS, MemoryGraph
from layered_memory.service import (
    Access,
    Hit,
    MemoryService,
    bounded_int,
    stamp,
)


VALID_FORMATS = frozenset({"markdown", "xml", "json"})
MIN_BUDGET_TOKENS = 32
MAX_BUDGET_TOKENS = 1_000_000
DEFAULT_BUDGET_TOKENS = 800
DEFAULT_LIMIT = 50
MAX_LIMIT = 50
MAX_QUERY_BYTES = 4096
MAX_SCAN_MEMORIES = 500
LATIN_CHARS_PER_TOKEN = 4
SOURCE_DIRECT = "direct"
SOURCE_GRAPH = "graph"

_CJK_START = "\u3400"
_CJK_END = "\u9fff"


def estimate_tokens(text: str) -> int:
    """Estimate tokens for mixed CJK and English text.

    Empty or whitespace-only text is ``0``. Any other non-empty string
    returns at least ``1``. CJK characters count as one token each.
    Remaining non-whitespace characters count as one token per four
    characters (ceiling). The result is deterministic and uses only the
    standard library.
    """
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if text.strip() == "":
        return 0
    cjk = 0
    other = 0
    for char in text:
        if char.isspace():
            continue
        if _CJK_START <= char <= _CJK_END:
            cjk += 1
        else:
            other += 1
    latin = (other + LATIN_CHARS_PER_TOKEN - 1) // LATIN_CHARS_PER_TOKEN if other else 0
    total = cjk + latin
    return total if total >= 1 else 1


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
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


def _require_hops(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"max_hops must be an integer in [0, {MAX_RECALL_HOPS}]")
    return bounded_int(value, 0, MAX_RECALL_HOPS, "max_hops")


def _finite_score(value: Any) -> float:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(score):
        return 0.0
    return score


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


def _xml_attr(value: str) -> str:
    return xml_escape(value, {'"': "&quot;", "'": "&apos;"})


def _truncate_to_budget(text: str, budget: int) -> str:
    if budget <= 0 or not text:
        return ""
    if estimate_tokens(text) <= budget:
        return text
    low = 0
    high = len(text)
    best = ""
    while low <= high:
        mid = (low + high) // 2
        candidate = text[:mid]
        if estimate_tokens(candidate) <= budget:
            best = candidate
            low = mid + 1
        else:
            high = mid - 1
    return best


@dataclass(frozen=True)
class PackedItem:
    id: str
    key: str
    scope: str
    status: str
    score: float
    estimated_tokens: int
    source: str
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "key": self.key,
            "scope": self.scope,
            "status": self.status,
            "score": self.score,
            "estimated_tokens": self.estimated_tokens,
            "source": self.source,
        }


@dataclass(frozen=True)
class PackedContext:
    rendered: str
    format: str
    budget_tokens: int
    used_tokens: int
    included: tuple[PackedItem, ...]
    dropped_budget: tuple[str, ...]
    dropped_superseded: tuple[str, ...]
    truncated: bool

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "rendered": self.rendered,
            "format": self.format,
            "budget_tokens": self.budget_tokens,
            "used_tokens": self.used_tokens,
            "included": [item.to_dict() for item in self.included],
            "dropped_budget": list(self.dropped_budget),
            "dropped_superseded": list(self.dropped_superseded),
            "truncated": self.truncated,
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass
class _Candidate:
    memory_id: str
    key: str
    scope: str
    status: str
    score: float
    source: str
    summary: str | None
    started: float


class ContextPacker:
    """Access-scoped, read-only packer over a MemoryService database."""

    def __init__(self, service_or_path: MemoryService | str | Path) -> None:
        if isinstance(service_or_path, MemoryService):
            self.svc = service_or_path
        else:
            self.svc = MemoryService(service_or_path)
        if not self.svc.path:
            raise ValueError("ContextPacker requires a filesystem SQLite path")
        self.path = Path(self.svc.path)
        self.graph = MemoryGraph(self.svc)

    def pack_context(
        self,
        access: Access,
        query: str = "",
        *,
        budget_tokens: int = DEFAULT_BUDGET_TOKENS,
        format: str = "markdown",
        include_graph: bool = False,
        max_hops: int = 1,
        suppress_superseded: bool = True,
        limit: int = DEFAULT_LIMIT,
        now: float | None = None,
        allow_truncate: bool = False,
    ) -> PackedContext:
        query_text = _require_query(query)
        budget = _require_budget(budget_tokens)
        fmt = _require_format(format)
        graph_on = _require_bool(include_graph, "include_graph")
        hops = _require_hops(max_hops)
        suppress = _require_bool(suppress_superseded, "suppress_superseded")
        cap = _require_limit(limit)
        truncate_ok = _require_bool(allow_truncate, "allow_truncate")
        at = stamp(now)

        candidates = self._collect_candidates(
            access,
            query_text,
            include_graph=graph_on,
            max_hops=hops,
            limit=cap,
            now=at,
        )
        dropped_superseded: list[str] = []
        if suppress:
            candidates, dropped_superseded = self._suppress_superseded(
                access, candidates
            )

        packable = [item for item in candidates if item.summary]
        packable.sort(
            key=lambda item: (
                -item.score,
                0 if item.source == SOURCE_DIRECT else 1,
                item.memory_id,
            )
        )
        return self._select(
            packable,
            budget=budget,
            fmt=fmt,
            dropped_superseded=dropped_superseded,
            allow_truncate=truncate_ok,
        )

    def _meta_for(self, memory_id: str) -> dict[str, Any] | None:
        if not self.path.is_file():
            return None
        try:
            conn = _connect_ro(self.path)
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

    def _candidate_from_hit(
        self,
        hit: Hit,
        *,
        source: str,
        score: float | None = None,
    ) -> _Candidate | None:
        meta = self._meta_for(hit.memory_id)
        if meta is None:
            return None
        status = "permanent" if hit.permanent or meta["permanent"] else "active"
        return _Candidate(
            memory_id=hit.memory_id,
            key=str(meta["key"]),
            scope=str(meta["scope"]),
            status=status,
            score=_finite_score(hit.score if score is None else score),
            source=source,
            summary=hit.summary,
            started=float(meta["started"]),
        )

    def _recent_candidates(
        self,
        access: Access,
        *,
        limit: int,
        now: float,
    ) -> list[_Candidate]:
        if not self.path.is_file():
            return []
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return []
        try:
            rows = conn.execute(
                """SELECT id, started, permanent
                   FROM memories
                   WHERE owner = ? AND forgotten = 0
                   ORDER BY started DESC, id DESC
                   LIMIT ?""",
                (access.owner, MAX_SCAN_MEMORIES),
            ).fetchall()
        finally:
            conn.close()
        found: list[_Candidate] = []
        for row in rows:
            hit = self.svc.get_memory(access, str(row["id"]), now=now)
            if hit is None:
                continue
            item = self._candidate_from_hit(hit, source=SOURCE_DIRECT)
            if item is None:
                continue
            # Prefer permanent, then recency, then id.
            recency = float(row["started"] or 0.0)
            item.score = (1.0 if hit.permanent else 0.8) + min(recency, 1e12) * 1e-15
            found.append(item)
            if len(found) >= limit:
                break
        return found

    def _search_candidates(
        self,
        access: Access,
        query: str,
        *,
        limit: int,
        now: float,
    ) -> list[_Candidate]:
        search = self.svc.search(access, query, limit=limit, now=now)
        found: list[_Candidate] = []
        for hit in search.hits:
            item = self._candidate_from_hit(hit, source=SOURCE_DIRECT)
            if item is None:
                continue
            found.append(item)
        return found

    def _expand_graph(
        self,
        access: Access,
        seeds: list[_Candidate],
        query: str,
        *,
        max_hops: int,
        limit: int,
        now: float,
    ) -> list[_Candidate]:
        if max_hops <= 0 or not seeds:
            return []
        extras: dict[str, _Candidate] = {}
        if query.strip():
            recalled = self.graph.graph_recall(
                access,
                query,
                limit=limit,
                hops=max_hops,
                now=now,
            )
            seed_ids = {item.memory_id for item in seeds}
            for hit in recalled["hits"]:
                memory_id = str(hit["memory_id"])
                if memory_id in seed_ids:
                    continue
                visible = self.svc.get_memory(access, memory_id, now=now)
                if visible is None:
                    continue
                # Preserve L1 redaction from graph_recall seeds; neighbors
                # hydrate through get_memory and keep their live summary.
                summary = hit.get("summary")
                if summary is None and int(hit.get("hop") or 0) == 0:
                    visible_summary = None
                else:
                    visible_summary = visible.summary
                hop_hit = Hit(
                    visible.memory_id,
                    visible.version,
                    visible.level,
                    _finite_score(hit.get("score")),
                    visible_summary,
                    visible.permanent,
                )
                item = self._candidate_from_hit(
                    hop_hit,
                    source=SOURCE_GRAPH,
                    score=_finite_score(hit.get("score")),
                )
                if item is not None:
                    extras[item.memory_id] = item
            return list(extras.values())

        frontier = [item.memory_id for item in seeds]
        seen = set(frontier)
        for hop in range(1, max_hops + 1):
            next_frontier: list[str] = []
            for seed_id in frontier:
                try:
                    neighbors = self.graph.neighbors(
                        access,
                        seed_id,
                        direction="both",
                        limit=20,
                        now=now,
                    )["neighbors"]
                except LookupError:
                    continue
                for neighbor in neighbors:
                    nid = str(neighbor["memory_id"])
                    if nid in seen:
                        continue
                    visible = self.svc.get_memory(access, nid, now=now)
                    if visible is None:
                        continue
                    seen.add(nid)
                    decayed = _finite_score(neighbor.get("weight")) * (0.6 ** hop)
                    item = self._candidate_from_hit(
                        visible,
                        source=SOURCE_GRAPH,
                        score=decayed,
                    )
                    if item is None:
                        continue
                    extras[nid] = item
                    next_frontier.append(nid)
            frontier = next_frontier
        return list(extras.values())

    def _collect_candidates(
        self,
        access: Access,
        query: str,
        *,
        include_graph: bool,
        max_hops: int,
        limit: int,
        now: float,
    ) -> list[_Candidate]:
        if query.strip():
            direct = self._search_candidates(access, query, limit=limit, now=now)
        else:
            direct = self._recent_candidates(access, limit=limit, now=now)
        merged: dict[str, _Candidate] = {item.memory_id: item for item in direct}
        if include_graph:
            for item in self._expand_graph(
                access,
                direct,
                query,
                max_hops=max_hops,
                limit=limit,
                now=now,
            ):
                existing = merged.get(item.memory_id)
                if existing is None:
                    merged[item.memory_id] = item
                    continue
                if existing.source == SOURCE_DIRECT:
                    continue
                if item.score > existing.score:
                    merged[item.memory_id] = item
        ranked = sorted(
            merged.values(),
            key=lambda item: (
                -item.score,
                0 if item.source == SOURCE_DIRECT else 1,
                item.memory_id,
            ),
        )
        return ranked[:MAX_LIMIT]

    def _suppress_superseded(
        self,
        access: Access,
        candidates: list[_Candidate],
    ) -> tuple[list[_Candidate], list[str]]:
        if not candidates or not self.path.is_file():
            return candidates, []
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return candidates, []
        try:
            if not _table_exists(conn, GRAPH_TABLE):
                return candidates, []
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
                        (access.owner, *chunk),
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
            return candidates, []
        kept = [item for item in candidates if item.memory_id not in superseded]
        dropped = sorted(superseded)
        return kept, dropped

    def _render(
        self,
        items: list[PackedItem],
        *,
        fmt: str,
        budget: int,
    ) -> str:
        if fmt == "xml":
            return self._render_xml(items, budget=budget)
        if fmt == "json":
            return self._render_json(items, budget=budget)
        return self._render_markdown(items, budget=budget)

    def _render_markdown(self, items: list[PackedItem], *, budget: int) -> str:
        lines = [
            "# Memory context",
            f"budget_tokens: {budget}",
            "",
        ]
        grouped: dict[str, list[PackedItem]] = {}
        for item in items:
            grouped.setdefault(item.scope, []).append(item)
        if not items:
            lines.append("_No memories packed._")
            return "\n".join(lines) + "\n"
        for scope in sorted(grouped):
            lines.append(f"## {scope}")
            for item in grouped[scope]:
                lines.append(
                    f"- **{item.id}** (`{item.key}`, {item.status}, "
                    f"score={item.score:.4f}, source={item.source})"
                )
                summary = item.summary.replace("\r\n", "\n").replace("\r", "\n")
                for part in summary.split("\n"):
                    lines.append(f"  {part}")
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    def _render_xml(self, items: list[PackedItem], *, budget: int) -> str:
        parts = [
            f'<memory_context budget_tokens="{budget}">',
        ]
        for item in items:
            parts.append(
                "<memory"
                f' id="{_xml_attr(item.id)}"'
                f' key="{_xml_attr(item.key)}"'
                f' scope="{_xml_attr(item.scope)}"'
                f' status="{_xml_attr(item.status)}"'
                f' score="{item.score:.4f}"'
                f' source="{_xml_attr(item.source)}"'
                ">"
                f"{xml_escape(item.summary)}"
                "</memory>"
            )
        parts.append("</memory_context>")
        return "".join(parts)

    def _render_json(self, items: list[PackedItem], *, budget: int) -> str:
        payload = {
            "format": "json",
            "budget_tokens": budget,
            "memories": [
                {
                    "id": item.id,
                    "key": item.key,
                    "scope": item.scope,
                    "status": item.status,
                    "score": item.score,
                    "source": item.source,
                    "summary": item.summary,
                }
                for item in items
            ],
        }
        return json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))

    def _item_from_candidate(self, candidate: _Candidate, summary: str) -> PackedItem:
        snippet = summary
        return PackedItem(
            id=candidate.memory_id,
            key=candidate.key,
            scope=candidate.scope,
            status=candidate.status,
            score=candidate.score,
            estimated_tokens=estimate_tokens(snippet) if snippet else 0,
            source=candidate.source,
            summary=summary,
        )

    def _select(
        self,
        candidates: list[_Candidate],
        *,
        budget: int,
        fmt: str,
        dropped_superseded: list[str],
        allow_truncate: bool,
    ) -> PackedContext:
        selected: list[PackedItem] = []
        dropped_budget: list[str] = []
        truncated = False

        for candidate in candidates:
            summary = candidate.summary or ""
            item = self._item_from_candidate(candidate, summary)
            trial = selected + [item]
            rendered = self._render(trial, fmt=fmt, budget=budget)
            if estimate_tokens(rendered) <= budget:
                selected = trial
            else:
                dropped_budget.append(candidate.memory_id)

        if not selected and allow_truncate and candidates:
            candidate = candidates[0]
            summary = candidate.summary or ""
            # Leave room for wrapper tokens, then shrink until the document fits.
            wrapper = self._render([], fmt=fmt, budget=budget)
            wrapper_tokens = estimate_tokens(wrapper)
            remaining = max(0, budget - wrapper_tokens)
            clipped = _truncate_to_budget(summary, remaining)
            while clipped:
                item = self._item_from_candidate(candidate, clipped)
                rendered = self._render([item], fmt=fmt, budget=budget)
                if estimate_tokens(rendered) <= budget:
                    selected = [item]
                    truncated = True
                    dropped_budget = [
                        other.memory_id
                        for other in candidates
                        if other.memory_id != candidate.memory_id
                    ]
                    break
                clipped = clipped[:-1]
            if not selected:
                dropped_budget = [item.memory_id for item in candidates]

        rendered = self._render(selected, fmt=fmt, budget=budget)
        used = estimate_tokens(rendered)
        # Wrapper growth should already be counted; drop from the tail if needed.
        while selected and used > budget:
            dropped_budget.append(selected[-1].id)
            selected = selected[:-1]
            truncated = False
            rendered = self._render(selected, fmt=fmt, budget=budget)
            used = estimate_tokens(rendered)
        if used > budget:
            rendered = _truncate_to_budget(rendered, budget)
            used = estimate_tokens(rendered)
            truncated = True
        if used > budget:
            rendered = ""
            used = 0
            selected = []
            truncated = True

        included = tuple(
            PackedItem(
                id=item.id,
                key=item.key,
                scope=item.scope,
                status=item.status,
                score=item.score,
                estimated_tokens=item.estimated_tokens,
                source=item.source,
                summary=item.summary,
            )
            for item in selected
        )
        return PackedContext(
            rendered=rendered,
            format=fmt,
            budget_tokens=budget,
            used_tokens=used,
            included=included,
            dropped_budget=tuple(dropped_budget),
            dropped_superseded=tuple(dropped_superseded),
            truncated=truncated,
        )


def pack_context(
    service: MemoryService | str | Path,
    access: Access,
    query: str = "",
    *,
    budget_tokens: int = DEFAULT_BUDGET_TOKENS,
    format: str = "markdown",
    include_graph: bool = False,
    max_hops: int = 1,
    suppress_superseded: bool = True,
    limit: int = DEFAULT_LIMIT,
    now: float | None = None,
    allow_truncate: bool = False,
) -> PackedContext:
    """Pack visible summaries into a budgeted prompt for ``access``."""
    return ContextPacker(service).pack_context(
        access,
        query,
        budget_tokens=budget_tokens,
        format=format,
        include_graph=include_graph,
        max_hops=max_hops,
        suppress_superseded=suppress_superseded,
        limit=limit,
        now=now,
        allow_truncate=allow_truncate,
    )
