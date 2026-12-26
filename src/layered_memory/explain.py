"""Explainable recall debugger and retrieval score breakdown engine.

Zero-dependency, strictly read-only companion over a MemoryService database.
Never writes memory rows and never creates ``memory_links`` or
``memory_audit_log``. Visibility, expiry, owner, scope, project, session,
and L1 summary access always go through public ``MemoryService`` helpers
plus the same ``tokens`` / ``relevance`` scoring used by search. Reports
contain L1 summaries only — never raw L2 field values or secrets.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import math
import sqlite3
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from layered_memory.graph import GRAPH_TABLE, MAX_RECALL_HOPS, MemoryGraph
from layered_memory.service import (
    DAY,
    Access,
    MemoryService,
    bounded_int,
    clean,
    relevance,
    stamp,
    tokens,
)


DEFAULT_LIMIT = 10
MAX_LIMIT = 50
MAX_QUERY_BYTES = 4096
MAX_SCAN_MEMORIES = 2000
DEFAULT_HOPS = 1
DEFAULT_GRAPH_DECAY = 0.6
DEFAULT_MAX_NEIGHBORS_PER_SEED = 5
RELEVANCE_FLOOR = 0.30
LEXICAL_WEIGHT = 0.70
RETENTION_WEIGHT = 0.15
SCORE_BIAS = 0.15
RETENTION_LADDER: tuple[tuple[int, float], ...] = (
    (30, 1.0),
    (45, 0.8),
    (60, 0.65),
    (75, 0.4),
    (90, 0.2),
)
NOT_FOUND_STATUS = "not_found_or_inaccessible"

REASON_HINTS: dict[str, str] = {
    "expired": "The memory is outside its live summary window at this clock.",
    "forgotten": "The memory is forgotten for this owner.",
    "project_mismatch": "The memory belongs to a different project scope.",
    "session_mismatch": "The memory belongs to a different session scope.",
    "kind_filtered": "The memory kind is not in the requested kind filter.",
    "unconfirmed": "Unconfirmed memories are excluded by include_unconfirmed=false.",
    "below_confidence": "Derived confidence is below min_confidence.",
    "superseded": "A visible supersedes edge points at this memory.",
    "no_lexical_match": "Query relevance is below the 0.30 search floor.",
    "below_rank_cutoff": "The memory matched but ranked outside the result limit.",
    "constraint": "Permanent constraints are returned on the constraint channel, not recall hits.",
}

EXCLUSION_ORDER: tuple[str, ...] = (
    "forgotten",
    "project_mismatch",
    "session_mismatch",
    "expired",
    "kind_filtered",
    "unconfirmed",
    "below_confidence",
    "superseded",
    "no_lexical_match",
    "below_rank_cutoff",
    "constraint",
)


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
            raise ValueError("explain requires a filesystem SQLite path")
        return service
    path = Path(service)
    if not path.is_file():
        raise ValueError("database does not exist")
    return MemoryService(path, read_only=True)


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


def _require_hops(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"hops must be an integer in [0, {MAX_RECALL_HOPS}]")
    return bounded_int(value, 0, MAX_RECALL_HOPS, "hops")


def _require_confidence(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("min_confidence must be a finite number in [0, 1]")
    number = float(value)
    if not math.isfinite(number) or number < 0.0 or number > 1.0:
        raise ValueError("min_confidence must be a finite number in [0, 1]")
    return number


def _require_kinds(value: Any) -> tuple[str, ...] | None:
    if value is None:
        return None
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        items = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("kinds must be a sequence of nonempty strings")
            items.append(item.strip())
    else:
        raise ValueError("kinds must be a sequence of nonempty strings")
    if not items:
        return None
    cleaned = tuple(dict.fromkeys(clean(item, "kind", 64) for item in items))
    return cleaned


def _require_memory_id(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("memory_id is required")
    memory_id = value.strip()
    if len(memory_id.encode("utf-8")) > 256:
        raise ValueError("memory_id exceeds 256 UTF-8 bytes")
    return memory_id


def _require_max_excluded(value: Any, *, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"max_excluded must be an integer in [0, {MAX_LIMIT}]")
    return bounded_int(value, 0, MAX_LIMIT, "max_excluded")


def _finite_now(value: Any) -> float:
    if value is None:
        return stamp(None)
    if isinstance(value, bool):
        raise ValueError("now must be a finite number")
    try:
        return stamp(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("now must be a finite number") from exc


def normalized_terms(query: str) -> list[str]:
    """Return deterministic EN/CJK tokens using the search tokenizer."""
    return sorted(tokens(query.lower()))


def _retention_factor(age_days: float, permanent: bool) -> float:
    if permanent:
        return 1.0
    for day, value in RETENTION_LADDER:
        if age_days < day:
            return value
    return 0.2


def _search_score(rel: float, retention: float) -> float:
    return LEXICAL_WEIGHT * rel + RETENTION_WEIGHT * retention + SCORE_BIAS


def _confidence_for(*, permanent: bool, verified_at: float | None) -> float:
    if permanent:
        return 1.0
    if verified_at is not None:
        return 0.9
    return 0.5


def _scope_pair(access: Access, scope: str) -> tuple[str, str] | None:
    if scope == "user":
        return access.owner, ""
    if scope == "project" and access.project is not None:
        return access.project, ""
    if scope == "session":
        return access.session, access.project or ""
    return None


def _scope_reasons(access: Access, row: Mapping[str, Any]) -> list[str]:
    reasons: list[str] = []
    scope = str(row["scope"])
    expected = _scope_pair(access, scope)
    actual = (str(row["scope_ref"]), str(row["session_project"]))
    if scope == "session":
        if expected is None or actual != expected:
            reasons.append("session_mismatch")
        return reasons
    if scope == "project":
        if access.project is None or expected is None or actual != expected:
            reasons.append("project_mismatch")
        return reasons
    if expected is None or actual != expected:
        reasons.append("project_mismatch")
    return reasons


def _allows(access: Access, permission: Any) -> bool:
    return permission is None or str(permission) in access.permissions


def _summary_live(access: Access, row: Mapping[str, Any], at: float) -> bool:
    if int(row["forgotten"] or 0):
        return False
    if str(row["owner"]) != access.owner:
        return False
    if _scope_reasons(access, row):
        return False
    started = float(row["started"])
    if started > at:
        return False
    if row["valid_from"] is not None and float(row["valid_from"]) > at:
        return False
    if row["valid_to"] is not None and at > float(row["valid_to"]):
        return False
    if row["summary"] is None:
        return False
    if not _allows(access, row["permission"]):
        return False
    if row["expires"] is not None and not (at < float(row["expires"])):
        return False
    if not int(row["permanent"] or 0) and not (at < started + 90 * DAY):
        return False
    return True


def _expired_reason(row: Mapping[str, Any], at: float) -> bool:
    started = float(row["started"] or 0.0)
    if started > at:
        return True
    if row["valid_from"] is not None and float(row["valid_from"]) > at:
        return True
    if row["valid_to"] is not None and at > float(row["valid_to"]):
        return True
    if row["summary"] is None:
        return True
    if row["expires"] is not None and not (at < float(row["expires"])):
        return True
    if not int(row["permanent"] or 0) and not (at < started + 90 * DAY):
        return True
    return False


def _matched_terms(query: str, summary: str) -> list[str]:
    query_tokens = tokens(query.lower())
    summary_tokens = tokens(summary.lower())
    return sorted(query_tokens & summary_tokens)


def _state_time(row: Mapping[str, Any]) -> float:
    if row["verified_at"] is not None:
        return float(row["verified_at"])
    if row["observed"] is not None:
        return float(row["observed"])
    return float("-inf")


def _breakdown(
    *,
    rel: float,
    retention: float,
    age_days: float,
    confidence: float,
    confirmed: bool,
    graph_hop: int,
    graph_boost: float,
    superseded: bool,
    base_score: float,
    final_score: float,
    source: str,
) -> dict[str, Any]:
    payload = {
        "lexical": rel,
        "relevance": rel,
        "text_match": rel,
        "retention": retention,
        "recency_factor": retention,
        "age_days": age_days,
        "confidence": confidence,
        "confidence_factor": confidence,
        "confirmed": confirmed,
        "confirmation_factor": 1.0 if confirmed else 0.5,
        "graph_hop": graph_hop,
        "graph_boost": graph_boost,
        "superseded": superseded,
        "source": source,
        "formula": "0.70*relevance + 0.15*retention + 0.15",
        "base_score": base_score,
        "final_score": final_score,
        "lexical_weight": LEXICAL_WEIGHT,
        "retention_weight": RETENTION_WEIGHT,
        "score_bias": SCORE_BIAS,
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload


def _reason_objects(codes: Sequence[str]) -> list[dict[str, str]]:
    ordered = [code for code in EXCLUSION_ORDER if code in codes]
    extras = [code for code in codes if code not in EXCLUSION_ORDER]
    result: list[dict[str, str]] = []
    for code in ordered + extras:
        result.append({
            "code": code,
            "hint": REASON_HINTS.get(code, "The memory was excluded from recall."),
        })
    return result


class RecallExplainer:
    """Access-scoped, read-only recall explainer over a MemoryService database."""

    def __init__(self, service_or_path: MemoryService | str | Path) -> None:
        self.svc = _as_service(service_or_path)
        self.path = Path(self.svc.path)
        self.graph = MemoryGraph(self.svc)

    def explain_recall(
        self,
        access: Access,
        query: str,
        *,
        limit: int = DEFAULT_LIMIT,
        kinds: Sequence[str] | str | None = None,
        min_confidence: float = 0.0,
        include_unconfirmed: bool = True,
        now: float | None = None,
        include_graph: bool = False,
        hops: int = DEFAULT_HOPS,
        exclude_superseded: bool = False,
        max_excluded: int | None = None,
    ) -> dict[str, Any]:
        query_text = _require_query(query)
        cap = _require_limit(limit)
        kind_filter = _require_kinds(kinds)
        floor = _require_confidence(min_confidence)
        unconfirmed_ok = _require_bool(include_unconfirmed, "include_unconfirmed")
        graph_on = _require_bool(include_graph, "include_graph")
        hop_cap = _require_hops(hops)
        suppress = _require_bool(exclude_superseded, "exclude_superseded")
        excluded_cap = _require_max_excluded(max_excluded, default=cap)
        at = _finite_now(now)
        report = self._build_report(
            access,
            query_text,
            limit=cap,
            kinds=kind_filter,
            min_confidence=floor,
            include_unconfirmed=unconfirmed_ok,
            now=at,
            include_graph=graph_on,
            hops=hop_cap,
            exclude_superseded=suppress,
            max_excluded=excluded_cap,
        )
        json.dumps(report, ensure_ascii=False, allow_nan=False)
        return report

    def why_not(
        self,
        access: Access,
        memory_id: str,
        query: str,
        *,
        limit: int = DEFAULT_LIMIT,
        kinds: Sequence[str] | str | None = None,
        min_confidence: float = 0.0,
        include_unconfirmed: bool = True,
        now: float | None = None,
        include_graph: bool = False,
        hops: int = DEFAULT_HOPS,
        exclude_superseded: bool = False,
    ) -> dict[str, Any]:
        mid = _require_memory_id(memory_id)
        query_text = _require_query(query)
        cap = _require_limit(limit)
        kind_filter = _require_kinds(kinds)
        floor = _require_confidence(min_confidence)
        unconfirmed_ok = _require_bool(include_unconfirmed, "include_unconfirmed")
        graph_on = _require_bool(include_graph, "include_graph")
        hop_cap = _require_hops(hops)
        suppress = _require_bool(exclude_superseded, "exclude_superseded")
        at = _finite_now(now)

        visible = self.svc.get_memory(access, mid, now=at)
        if visible is None or visible.summary is None:
            payload = {
                "found": False,
                "status": NOT_FOUND_STATUS,
                "memory_id": mid,
                "query": query_text,
            }
            json.dumps(payload, ensure_ascii=False, allow_nan=False)
            return payload

        report = self._build_report(
            access,
            query_text,
            limit=cap,
            kinds=kind_filter,
            min_confidence=floor,
            include_unconfirmed=unconfirmed_ok,
            now=at,
            include_graph=graph_on,
            hops=hop_cap,
            exclude_superseded=suppress,
            max_excluded=MAX_LIMIT,
        )
        included_row = next(
            (item for item in report["results"] if item["memory_id"] == mid),
            None,
        )
        analysis = self._analyze_one(
            access,
            mid,
            query_text,
            now=at,
            kinds=kind_filter,
            min_confidence=floor,
            include_unconfirmed=unconfirmed_ok,
            include_graph=graph_on,
            hops=hop_cap,
            exclude_superseded=suppress,
            limit=cap,
            report=report,
        )
        if included_row is not None:
            payload = {
                "found": True,
                "status": "included",
                "included": True,
                "memory_id": mid,
                "query": query_text,
                "rank": included_row["rank"],
                "score": included_row["score"],
                "breakdown": included_row["breakdown"],
                "matched_terms": included_row["matched_terms"],
                "exclusion_reasons": [],
                "summary": included_row["summary"],
                "kind": included_row["kind"],
                "confirmed": included_row["confirmed"],
                "confidence": included_row["confidence"],
            }
        else:
            payload = {
                "found": True,
                "status": "excluded",
                "included": False,
                "memory_id": mid,
                "query": query_text,
                "rank": None,
                "score": analysis["score"],
                "breakdown": analysis["breakdown"],
                "matched_terms": analysis["matched_terms"],
                "exclusion_reasons": _reason_objects(analysis["reasons"]),
                "summary": visible.summary,
                "kind": analysis["kind"],
                "confirmed": analysis["confirmed"],
                "confidence": analysis["confidence"],
            }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload

    def _load_owner_rows(self, owner: str, at: float) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return []
        try:
            rows = conn.execute(
                """SELECT m.id, m.owner, m.scope, m.scope_ref, m.session_project,
                          m.fact_key, m.canonical_key, m.kind, m.summary, m.permission,
                          m.expires, m.valid_from, m.valid_to, m.started, m.observed,
                          m.confirmed_at, m.confirmed_seq, m.permanent, m.forgotten,
                          m.version, m.summary_revision,
                          (SELECT MAX(a.observed) FROM attestations a
                           WHERE a.memory_id = m.id
                             AND a.revision = m.summary_revision
                             AND a.recorded <= ?
                             AND a.observed <= ?) AS verified_at
                   FROM memories m
                   WHERE m.owner = ?
                   ORDER BY m.id
                   LIMIT ?""",
                (at, at, owner, MAX_SCAN_MEMORIES),
            ).fetchall()
        finally:
            conn.close()
        return [dict(row) for row in rows]

    def _superseded_ids(self, owner: str, visible_ids: set[str]) -> set[str]:
        if not visible_ids or not self.path.is_file():
            return set()
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return set()
        try:
            if not _table_exists(conn, GRAPH_TABLE):
                return set()
            ids = sorted(visible_ids)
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
        superseded: set[str] = set()
        for row in rows:
            src = str(row["src_id"])
            dst = str(row["dst_id"])
            if src in visible_ids and dst in visible_ids and src != dst:
                superseded.add(dst)
        return superseded

    def _graph_hits(
        self,
        access: Access,
        query: str,
        *,
        limit: int,
        hops: int,
        now: float,
    ) -> dict[str, dict[str, Any]]:
        recalled = self.graph.graph_recall(
            access,
            query,
            limit=limit,
            hops=hops,
            max_neighbors_per_seed=DEFAULT_MAX_NEIGHBORS_PER_SEED,
            decay_factor=DEFAULT_GRAPH_DECAY,
            now=now,
        )
        found: dict[str, dict[str, Any]] = {}
        for hit in recalled["hits"]:
            found[str(hit["memory_id"])] = dict(hit)
        return found

    def _evaluate_row(
        self,
        access: Access,
        row: dict[str, Any],
        query: str,
        *,
        now: float,
        kinds: tuple[str, ...] | None,
        min_confidence: float,
        include_unconfirmed: bool,
        superseded_ids: set[str],
        exclude_superseded: bool,
        graph_hit: dict[str, Any] | None,
    ) -> dict[str, Any]:
        memory_id = str(row["id"])
        confirmed = bool(int(row["permanent"] or 0))
        verified_at = None if row["verified_at"] is None else float(row["verified_at"])
        confidence = _confidence_for(permanent=confirmed, verified_at=verified_at)
        summary = None if row["summary"] is None else str(row["summary"])
        reasons: list[str] = []

        if int(row["forgotten"] or 0):
            reasons.append("forgotten")
        reasons.extend(_scope_reasons(access, row))
        live = _summary_live(access, row, now)
        if not live and "forgotten" not in reasons and not _scope_reasons(access, row):
            if _expired_reason(row, now) or not _allows(access, row["permission"]):
                reasons.append("expired")
        if kinds is not None and str(row["kind"]) not in kinds:
            reasons.append("kind_filtered")
        if not include_unconfirmed and not confirmed:
            reasons.append("unconfirmed")
        if confidence < min_confidence:
            reasons.append("below_confidence")
        superseded = memory_id in superseded_ids
        if exclude_superseded and superseded:
            reasons.append("superseded")

        rel = 0.0
        matched: list[str] = []
        if summary is not None and live:
            rel = float(relevance(query, summary))
            matched = _matched_terms(query, summary)
        age_days = (now - float(row["started"] or 0.0)) / DAY
        retention = _retention_factor(age_days, confirmed)
        base_score = _search_score(rel, retention)
        graph_hop = 0
        graph_boost = 0.0
        source = "direct"
        final_score = base_score
        lexical_ok = rel >= RELEVANCE_FLOOR
        if graph_hit is not None and int(graph_hit.get("hop") or 0) > 0:
            graph_hop = int(graph_hit.get("hop") or 0)
            graph_score = float(graph_hit.get("score") or 0.0)
            if math.isfinite(graph_score):
                graph_boost = graph_score
                if not lexical_ok:
                    final_score = graph_score
                    source = "graph"
                    lexical_ok = True
        if live and not lexical_ok and "no_lexical_match" not in reasons:
            reasons.append("no_lexical_match")
        if live and confirmed and str(row["kind"]) == "constraint":
            reasons.append("constraint")

        eligible = live and not reasons
        return {
            "memory_id": memory_id,
            "row": row,
            "live": live,
            "eligible": eligible,
            "reasons": reasons,
            "summary": summary if live else None,
            "kind": str(row["kind"]),
            "confirmed": confirmed,
            "confidence": confidence,
            "matched_terms": matched if live else [],
            "relevance": rel,
            "retention": retention,
            "age_days": age_days,
            "base_score": base_score,
            "score": final_score,
            "graph_hop": graph_hop,
            "graph_boost": graph_boost,
            "superseded": superseded,
            "source": source,
            "permanent": confirmed,
            "canonical_key": row["canonical_key"],
            "scope": str(row["scope"]),
            "scope_ref": str(row["scope_ref"]),
            "session_project": str(row["session_project"]),
            "verified_at": verified_at,
            "observed": row["observed"],
            "confirmed_seq": row["confirmed_seq"],
            "version": int(row["version"] or 1),
        }

    def _select_winners(self, eligible: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], set[str]]:
        winners: list[dict[str, Any]] = []
        groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        losers: set[str] = set()
        for item in eligible:
            if item["canonical_key"] is None:
                winners.append(item)
                continue
            key = (
                item["scope"],
                item["scope_ref"],
                item["session_project"],
                item["kind"],
                item["canonical_key"],
            )
            groups.setdefault(key, []).append(item)

        for members in groups.values():
            permanent = [item for item in members if item["permanent"]]
            if permanent:
                preferred = max(
                    permanent,
                    key=lambda item: (
                        item["confirmed_seq"] or 0,
                        _state_time(item),
                        item["score"],
                    ),
                )
                preferred_time = _state_time(preferred)
                newer_verified = [
                    item
                    for item in members
                    if not item["permanent"]
                    and item["summary"] is not None
                    and item["verified_at"] is not None
                    and _state_time(item) > preferred_time
                ]
                if newer_verified:
                    preferred = max(
                        newer_verified,
                        key=lambda item: (_state_time(item), item["score"]),
                    )
            else:
                preferred = max(
                    members,
                    key=lambda item: (
                        item["summary"] is not None,
                        _state_time(item),
                        item["score"],
                    ),
                )
            winners.append(preferred)
            for item in members:
                if item["memory_id"] != preferred["memory_id"]:
                    losers.add(item["memory_id"])

        winners.sort(
            key=lambda item: (
                item["summary"] is not None,
                item["permanent"],
                item["score"],
                item["memory_id"],
            ),
            reverse=True,
        )
        return winners, losers

    def _build_report(
        self,
        access: Access,
        query: str,
        *,
        limit: int,
        kinds: tuple[str, ...] | None,
        min_confidence: float,
        include_unconfirmed: bool,
        now: float,
        include_graph: bool,
        hops: int,
        exclude_superseded: bool,
        max_excluded: int,
    ) -> dict[str, Any]:
        rows = self._load_owner_rows(access.owner, now)
        graph_hits: dict[str, dict[str, Any]] = {}
        if include_graph:
            graph_hits = self._graph_hits(
                access, query, limit=limit, hops=hops, now=now
            )

        live_ids = {
            str(row["id"])
            for row in rows
            if _summary_live(access, row, now)
        }
        superseded_ids = self._superseded_ids(access.owner, live_ids)

        evaluated = [
            self._evaluate_row(
                access,
                row,
                query,
                now=now,
                kinds=kinds,
                min_confidence=min_confidence,
                include_unconfirmed=include_unconfirmed,
                superseded_ids=superseded_ids,
                exclude_superseded=exclude_superseded,
                graph_hit=graph_hits.get(str(row["id"])),
            )
            for row in rows
        ]

        in_scope = [
            item
            for item in evaluated
            if "forgotten" not in item["reasons"]
            and "project_mismatch" not in item["reasons"]
            and "session_mismatch" not in item["reasons"]
        ]
        eligible = [item for item in evaluated if item["eligible"]]
        winners, losers = self._select_winners(eligible)
        for item in evaluated:
            if item["memory_id"] in losers and "below_rank_cutoff" not in item["reasons"]:
                item["reasons"].append("below_rank_cutoff")
                item["eligible"] = False

        selected = winners[:limit]
        selected_ids = {item["memory_id"] for item in selected}
        for item in winners[limit:]:
            if "below_rank_cutoff" not in item["reasons"]:
                item["reasons"].append("below_rank_cutoff")

        results: list[dict[str, Any]] = []
        for rank, item in enumerate(selected, start=1):
            breakdown = _breakdown(
                rel=float(item["relevance"]),
                retention=float(item["retention"]),
                age_days=float(item["age_days"]),
                confidence=float(item["confidence"]),
                confirmed=bool(item["confirmed"]),
                graph_hop=int(item["graph_hop"]),
                graph_boost=float(item["graph_boost"]),
                superseded=bool(item["superseded"]),
                base_score=float(item["base_score"]),
                final_score=float(item["score"]),
                source=str(item["source"]),
            )
            results.append({
                "memory_id": item["memory_id"],
                "rank": rank,
                "score": float(item["score"]),
                "summary": item["summary"],
                "kind": item["kind"],
                "confirmed": bool(item["confirmed"]),
                "confidence": float(item["confidence"]),
                "matched_terms": list(item["matched_terms"]),
                "breakdown": breakdown,
            })

        excluded_summary: Counter[str] = Counter()
        excluded_samples: list[dict[str, Any]] = []
        for item in evaluated:
            if item["memory_id"] in selected_ids:
                continue
            reasons = [code for code in EXCLUSION_ORDER if code in item["reasons"]]
            extras = [code for code in item["reasons"] if code not in EXCLUSION_ORDER]
            reasons.extend(extras)
            if not reasons:
                continue
            # Permission-gated summaries stay indistinguishable from expiry and
            # never appear with content. Same-owner ids may still be counted.
            if (
                item["live"] is False
                and "forgotten" not in reasons
                and "project_mismatch" not in reasons
                and "session_mismatch" not in reasons
                and "expired" not in reasons
            ):
                continue
            for code in reasons:
                excluded_summary[code] += 1
            if len(excluded_samples) < max_excluded:
                excluded_samples.append({
                    "memory_id": item["memory_id"],
                    "reasons": reasons,
                })

        return {
            "query": query,
            "normalized_terms": normalized_terms(query),
            "scope": {
                "owner": access.owner,
                "project": access.project,
                "session": access.session,
            },
            "now": now,
            "limit": limit,
            "kinds": None if kinds is None else list(kinds),
            "min_confidence": min_confidence,
            "include_unconfirmed": include_unconfirmed,
            "include_graph": include_graph,
            "hops": hops,
            "exclude_superseded": exclude_superseded,
            "total_candidates_in_scope": len(in_scope),
            "returned_count": len(results),
            "excluded_summary": {
                key: int(excluded_summary[key])
                for key in EXCLUSION_ORDER
                if excluded_summary.get(key)
            },
            "results": results,
            "excluded_samples": excluded_samples,
        }

    def _analyze_one(
        self,
        access: Access,
        memory_id: str,
        query: str,
        *,
        now: float,
        kinds: tuple[str, ...] | None,
        min_confidence: float,
        include_unconfirmed: bool,
        include_graph: bool,
        hops: int,
        exclude_superseded: bool,
        limit: int,
        report: dict[str, Any],
    ) -> dict[str, Any]:
        rows = {str(row["id"]): row for row in self._load_owner_rows(access.owner, now)}
        row = rows.get(memory_id)
        if row is None:
            return {
                "score": 0.0,
                "breakdown": {},
                "matched_terms": [],
                "reasons": ["no_lexical_match"],
                "kind": "",
                "confirmed": False,
                "confidence": 0.0,
            }
        live_ids = {
            mid
            for mid, item in rows.items()
            if _summary_live(access, item, now)
        }
        superseded_ids = self._superseded_ids(access.owner, live_ids)
        graph_hit = None
        if include_graph:
            graph_hit = self._graph_hits(
                access, query, limit=limit, hops=hops, now=now
            ).get(memory_id)
        item = self._evaluate_row(
            access,
            row,
            query,
            now=now,
            kinds=kinds,
            min_confidence=min_confidence,
            include_unconfirmed=include_unconfirmed,
            superseded_ids=superseded_ids,
            exclude_superseded=exclude_superseded,
            graph_hit=graph_hit,
        )
        sample = next(
            (
                entry
                for entry in report["excluded_samples"]
                if entry["memory_id"] == memory_id
            ),
            None,
        )
        reasons = list(item["reasons"])
        if sample is not None:
            for code in sample["reasons"]:
                if code not in reasons:
                    reasons.append(code)
        if not reasons and item["memory_id"] not in {
            result["memory_id"] for result in report["results"]
        }:
            reasons.append("below_rank_cutoff")
        breakdown = _breakdown(
            rel=float(item["relevance"]),
            retention=float(item["retention"]),
            age_days=float(item["age_days"]),
            confidence=float(item["confidence"]),
            confirmed=bool(item["confirmed"]),
            graph_hop=int(item["graph_hop"]),
            graph_boost=float(item["graph_boost"]),
            superseded=bool(item["superseded"]),
            base_score=float(item["base_score"]),
            final_score=float(item["score"]),
            source=str(item["source"]),
        )
        return {
            "score": float(item["score"]),
            "breakdown": breakdown,
            "matched_terms": list(item["matched_terms"]),
            "reasons": reasons,
            "kind": item["kind"],
            "confirmed": bool(item["confirmed"]),
            "confidence": float(item["confidence"]),
        }


def explain_recall(
    service: MemoryService | str | Path,
    access: Access,
    query: str,
    *,
    limit: int = DEFAULT_LIMIT,
    kinds: Sequence[str] | str | None = None,
    min_confidence: float = 0.0,
    include_unconfirmed: bool = True,
    now: float | None = None,
    include_graph: bool = False,
    hops: int = DEFAULT_HOPS,
    exclude_superseded: bool = False,
    max_excluded: int | None = None,
) -> dict[str, Any]:
    """Return a structured, L1-safe recall explanation for ``access``."""
    return RecallExplainer(service).explain_recall(
        access,
        query,
        limit=limit,
        kinds=kinds,
        min_confidence=min_confidence,
        include_unconfirmed=include_unconfirmed,
        now=now,
        include_graph=include_graph,
        hops=hops,
        exclude_superseded=exclude_superseded,
        max_excluded=max_excluded,
    )


def why_not(
    service: MemoryService | str | Path,
    access: Access,
    memory_id: str,
    query: str,
    *,
    limit: int = DEFAULT_LIMIT,
    kinds: Sequence[str] | str | None = None,
    min_confidence: float = 0.0,
    include_unconfirmed: bool = True,
    now: float | None = None,
    include_graph: bool = False,
    hops: int = DEFAULT_HOPS,
    exclude_superseded: bool = False,
) -> dict[str, Any]:
    """Explain why ``memory_id`` was or was not returned for ``query``."""
    return RecallExplainer(service).why_not(
        access,
        memory_id,
        query,
        limit=limit,
        kinds=kinds,
        min_confidence=min_confidence,
        include_unconfirmed=include_unconfirmed,
        now=now,
        include_graph=include_graph,
        hops=hops,
        exclude_superseded=exclude_superseded,
    )


def render_explain_markdown(report: Mapping[str, Any]) -> str:
    """Render an explain_recall or why_not report as operator Markdown."""
    if not isinstance(report, Mapping):
        raise ValueError("report must be a mapping")
    if report.get("found") is False:
        lines = [
            "# Why not",
            "",
            f"status: {report.get('status', NOT_FOUND_STATUS)}",
            "found: false",
            "",
            "_Memory is missing or not accessible as an L1 summary._",
            "",
        ]
        return "\n".join(lines)
    if "included" in report and "results" not in report:
        lines = [
            "# Why not",
            "",
            f"memory_id: {report.get('memory_id', '')}",
            f"query: {report.get('query', '')}",
            f"included: {str(bool(report.get('included'))).lower()}",
        ]
        if report.get("rank") is not None:
            lines.append(f"rank: {report.get('rank')}")
        if report.get("score") is not None:
            lines.append(f"score: {float(report['score']):.4f}")
        matched = report.get("matched_terms") or []
        lines.append("matched_terms: " + (", ".join(str(term) for term in matched) or "(none)"))
        reasons = report.get("exclusion_reasons") or []
        if reasons:
            lines.append("")
            lines.append("## Exclusion reasons")
            for item in reasons:
                if isinstance(item, Mapping):
                    lines.append(f"- `{item.get('code', '')}`: {item.get('hint', '')}")
                else:
                    lines.append(f"- `{item}`")
        breakdown = report.get("breakdown") or {}
        if isinstance(breakdown, Mapping) and breakdown:
            lines.append("")
            lines.append("## Score breakdown")
            for key in (
                "lexical",
                "retention",
                "confidence",
                "graph_hop",
                "graph_boost",
                "superseded",
                "final_score",
            ):
                if key in breakdown:
                    lines.append(f"- {key}: {breakdown[key]}")
        lines.append("")
        return "\n".join(lines)

    scope = report.get("scope") or {}
    lines = [
        "# Recall explanation",
        "",
        f"query: {report.get('query', '')}",
        "normalized_terms: "
        + (", ".join(str(term) for term in (report.get("normalized_terms") or [])) or "(none)"),
        f"owner: {scope.get('owner', '')}",
        f"project: {scope.get('project')}",
        f"session: {scope.get('session', '')}",
        f"now: {report.get('now')}",
        f"total_candidates_in_scope: {report.get('total_candidates_in_scope', 0)}",
        f"returned_count: {report.get('returned_count', 0)}",
        "",
        "## Results",
    ]
    results = report.get("results") or []
    if not results:
        lines.append("_No memories returned._")
    for item in results:
        if not isinstance(item, Mapping):
            continue
        lines.append(
            f"- #{item.get('rank')} `{item.get('memory_id')}` "
            f"score={float(item.get('score') or 0.0):.4f} "
            f"kind={item.get('kind')} confirmed={item.get('confirmed')}"
        )
        summary = item.get("summary")
        if summary:
            lines.append(f"  {summary}")
        matched = item.get("matched_terms") or []
        if matched:
            lines.append("  matched: " + ", ".join(str(term) for term in matched))
        breakdown = item.get("breakdown") or {}
        if isinstance(breakdown, Mapping):
            lines.append(
                "  breakdown: "
                f"lexical={breakdown.get('lexical')} "
                f"retention={breakdown.get('retention')} "
                f"confidence={breakdown.get('confidence')} "
                f"graph_hop={breakdown.get('graph_hop')}"
            )
    excluded_summary = report.get("excluded_summary") or {}
    lines.extend(["", "## Excluded summary"])
    if not excluded_summary:
        lines.append("_None._")
    elif isinstance(excluded_summary, Mapping):
        for key, count in excluded_summary.items():
            lines.append(f"- {key}: {count}")
    samples = report.get("excluded_samples") or []
    if samples:
        lines.extend(["", "## Excluded samples"])
        for sample in samples:
            if not isinstance(sample, Mapping):
                continue
            reasons = sample.get("reasons") or []
            lines.append(
                f"- `{sample.get('memory_id')}`: " + ", ".join(str(code) for code in reasons)
            )
    lines.append("")
    return "\n".join(lines)
