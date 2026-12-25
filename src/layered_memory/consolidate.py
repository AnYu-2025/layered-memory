"""Deterministic memory deduplication, conflict detection, and guarded consolidation.

Read-only by default. Visibility, expiry, owner, scope, project, and session
isolation always go through public ``MemoryService`` APIs. Plans and audit
events store ids, scores, reason codes, and counts only — never raw L2 text
or secrets. Schema v4 and ``service.py`` stay untouched.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import math
import re
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from layered_memory.audit import AuditLog
from layered_memory.graph import GRAPH_TABLE, MemoryGraph
from layered_memory.service import (
    Access,
    MemoryService,
    bounded_int,
    stamp,
)


DEFAULT_SIMILARITY_THRESHOLD = 0.75
DEFAULT_PLAN_LIMIT = 50
MAX_PLAN_LIMIT = 200
MAX_SCAN_MEMORIES = 500
SHORT_CJK_LEN = 2

_EN_WORD = re.compile(r"[a-z0-9]+")
_CJK_RUN = re.compile(r"[\u3400-\u9fff]+")
_KEY_SPLIT = re.compile(r"[:./|=_\-\s]+")
_NEGATION_EN = frozenset({
    "not",
    "no",
    "never",
    "none",
    "without",
    "cannot",
    "cant",
    "don't",
    "dont",
    "isn't",
    "isnt",
    "aren't",
    "arent",
    "won't",
    "wont",
})
_NEGATION_CJK = ("不", "没", "无", "非", "别", "未", "否")
_TOPIC_PREFIXES = frozenset({"topic", "preference", "pref", "喜欢", "偏好", "主题"})

ACTION_LINK = "link_supersedes"
ACTION_FORGET = "forget_duplicate"
SOURCE_GRAPH = "graph"
SOURCE_HEURISTIC = "heuristic"


def _finite_threshold(value: Any) -> float:
    if isinstance(value, bool) or value is None:
        raise ValueError("similarity_threshold must be a finite number in (0.0, 1.0]")
    try:
        threshold = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("similarity_threshold must be a finite number in (0.0, 1.0]") from exc
    if not math.isfinite(threshold) or threshold <= 0.0 or threshold > 1.0:
        raise ValueError("similarity_threshold must be a finite number in (0.0, 1.0]")
    return threshold


def _plan_limit(value: Any) -> int:
    if value is None:
        return DEFAULT_PLAN_LIMIT
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"limit must be an integer in [1, {MAX_PLAN_LIMIT}]")
    return bounded_int(value, 1, MAX_PLAN_LIMIT, "limit")


def _as_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def tokenize_memory_text(text: str) -> tuple[str, ...]:
    """Tokenize English words and CJK unigrams/bigrams deterministically."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    lowered = text.lower()
    tokens: list[str] = []
    tokens.extend(_EN_WORD.findall(lowered))
    for phrase in _CJK_RUN.findall(text):
        if len(phrase) <= SHORT_CJK_LEN:
            tokens.extend(phrase)
        tokens.extend(phrase[i:i + 2] for i in range(len(phrase) - 1))
    return tuple(tokens)


def similarity_score(left: str, right: str) -> float:
    """Return Jaccard + cosine TF overlap in ``[0.0, 1.0]``."""
    left_tokens = tokenize_memory_text(left)
    right_tokens = tokenize_memory_text(right)
    if not left_tokens and not right_tokens:
        return 1.0
    if not left_tokens or not right_tokens:
        return 0.0
    left_set = set(left_tokens)
    right_set = set(right_tokens)
    union = left_set | right_set
    jaccard = (len(left_set & right_set) / len(union)) if union else 0.0
    left_tf = Counter(left_tokens)
    right_tf = Counter(right_tokens)
    keys = set(left_tf) | set(right_tf)
    dot = sum(left_tf[key] * right_tf[key] for key in keys)
    left_norm = math.sqrt(sum(value * value for value in left_tf.values()))
    right_norm = math.sqrt(sum(value * value for value in right_tf.values()))
    cosine = 0.0 if left_norm == 0.0 or right_norm == 0.0 else dot / (left_norm * right_norm)
    score = 0.5 * jaccard + 0.5 * cosine
    if score < 0.0:
        return 0.0
    if score > 1.0:
        return 1.0
    return score


def _normalize_key(value: str | None) -> str:
    if not value:
        return ""
    return " ".join(_KEY_SPLIT.split(value.strip().lower()))


def _normalize_value(value: str | None) -> str:
    if not value:
        return ""
    return " ".join(tokenize_memory_text(value))


def _has_negation(text: str) -> bool:
    lowered = text.lower()
    words = set(_EN_WORD.findall(lowered))
    if words & _NEGATION_EN:
        return True
    return any(marker in text for marker in _NEGATION_CJK)


def _topic_prefix(key: str) -> str:
    parts = [part for part in _KEY_SPLIT.split(key.strip().lower()) if part]
    if not parts:
        return ""
    if parts[0] in _TOPIC_PREFIXES:
        return parts[0]
    return ""


@dataclass(frozen=True)
class VisibleMemory:
    memory_id: str
    owner: str
    scope: str
    scope_ref: str
    session_project: str
    fact_key: str
    canonical_key: str
    summary: str
    confirmed: bool
    evidence_count: int
    created_at: float
    updated_at: float
    version: int

    @property
    def scope_key(self) -> str:
        return "|".join((self.owner, self.scope, self.scope_ref, self.session_project))

    @property
    def match_text(self) -> str:
        parts = [self.summary]
        if self.fact_key:
            parts.append(self.fact_key)
        if self.canonical_key and self.canonical_key != self.fact_key:
            parts.append(self.canonical_key)
        return " ".join(parts)

    @property
    def normalized_key(self) -> str:
        return _normalize_key(self.canonical_key or self.fact_key)


@dataclass(frozen=True)
class DuplicateCluster:
    winner_id: str
    duplicate_ids: tuple[str, ...]
    similarity_scores: dict[str, float]
    scope_key: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "winner_id": self.winner_id,
            "duplicate_ids": list(self.duplicate_ids),
            "similarity_scores": {
                key: self.similarity_scores[key] for key in sorted(self.similarity_scores)
            },
            "scope_key": self.scope_key,
        }


@dataclass(frozen=True)
class ConflictCandidate:
    memory_a: str
    memory_b: str
    reason: str
    source: str

    def to_dict(self) -> dict[str, Any]:
        left, right = sorted((self.memory_a, self.memory_b))
        return {
            "memory_a": left,
            "memory_b": right,
            "reason": self.reason,
            "source": self.source,
        }


@dataclass(frozen=True)
class RecommendedAction:
    action: str
    winner_id: str
    duplicate_id: str
    scope_key: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "winner_id": self.winner_id,
            "duplicate_id": self.duplicate_id,
            "scope_key": self.scope_key,
        }


@dataclass(frozen=True)
class ConsolidationPlan:
    now: float
    similarity_threshold: float
    limit: int
    duplicate_clusters: tuple[DuplicateCluster, ...]
    conflicts: tuple[ConflictCandidate, ...]
    recommended_actions: tuple[RecommendedAction, ...]
    summary: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "now": self.now,
            "similarity_threshold": self.similarity_threshold,
            "limit": self.limit,
            "duplicate_clusters": [item.to_dict() for item in self.duplicate_clusters],
            "conflicts": [item.to_dict() for item in self.conflicts],
            "recommended_actions": [item.to_dict() for item in self.recommended_actions],
            "summary": dict(self.summary),
        }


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


def _winner_key(item: VisibleMemory) -> tuple[Any, ...]:
    return (
        0 if item.confirmed else 1,
        -int(item.evidence_count),
        -float(item.updated_at),
        -float(item.created_at),
        item.memory_id,
    )


class _UnionFind:
    def __init__(self, ids: Iterable[str]) -> None:
        self.parent = {item: item for item in ids}

    def find(self, item: str) -> str:
        parent = self.parent[item]
        if parent != item:
            self.parent[item] = self.find(parent)
        return self.parent[item]

    def union(self, left: str, right: str) -> None:
        root_l = self.find(left)
        root_r = self.find(right)
        if root_l == root_r:
            return
        if root_l < root_r:
            self.parent[root_r] = root_l
        else:
            self.parent[root_l] = root_r


class ConsolidationAdvisor:
    """Owner- and scope-isolated consolidation planner over a MemoryService DB."""

    def __init__(self, service_or_path: MemoryService | str | Path) -> None:
        if isinstance(service_or_path, MemoryService):
            self.svc = service_or_path
        else:
            self.svc = MemoryService(service_or_path)
        if not self.svc.path:
            raise ValueError("ConsolidationAdvisor requires a filesystem SQLite path")
        self.path = Path(self.svc.path)
        self.graph = MemoryGraph(self.svc)

    def _visible_memories(self, access: Access, now: float) -> list[VisibleMemory]:
        if not self.path.is_file():
            return []
        conn = _connect_ro(self.path)
        try:
            rows = conn.execute(
                """SELECT id, owner, scope, scope_ref, session_project,
                          fact_key, canonical_key, summary, confirmed_at,
                          permanent, started, observed, version
                   FROM memories
                   WHERE owner = ? AND forgotten = 0
                   ORDER BY id ASC
                   LIMIT ?""",
                (access.owner, MAX_SCAN_MEMORIES),
            ).fetchall()
            evidence: dict[str, int] = defaultdict(int)
            if rows:
                for row in conn.execute(
                    """SELECT memory_id, COUNT(*) AS n
                       FROM attestations
                       GROUP BY memory_id"""
                ):
                    evidence[str(row["memory_id"])] = int(row["n"])
        finally:
            conn.close()

        visible: list[VisibleMemory] = []
        for row in rows:
            memory_id = str(row["id"])
            hit = self.svc.get_memory(access, memory_id, now=now)
            if hit is None or hit.summary is None:
                continue
            started = float(row["started"])
            observed = row["observed"]
            confirmed_at = row["confirmed_at"]
            updated_candidates = [started]
            if observed is not None:
                updated_candidates.append(float(observed))
            if confirmed_at is not None:
                updated_candidates.append(float(confirmed_at))
            visible.append(
                VisibleMemory(
                    memory_id=memory_id,
                    owner=str(row["owner"]),
                    scope=str(row["scope"]),
                    scope_ref=str(row["scope_ref"]),
                    session_project=str(row["session_project"]),
                    fact_key="" if row["fact_key"] is None else str(row["fact_key"]),
                    canonical_key=(
                        "" if row["canonical_key"] is None else str(row["canonical_key"])
                    ),
                    summary=str(hit.summary),
                    confirmed=bool(row["permanent"]) or confirmed_at is not None,
                    evidence_count=int(evidence.get(memory_id, 0)),
                    created_at=started,
                    updated_at=max(updated_candidates),
                    version=int(row["version"]),
                )
            )
        visible.sort(key=lambda item: item.memory_id)
        return visible

    def find_duplicates(
        self,
        access: Access,
        *,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        now: float | None = None,
        limit: int = DEFAULT_PLAN_LIMIT,
    ) -> list[DuplicateCluster]:
        threshold = _finite_threshold(similarity_threshold)
        cap = _plan_limit(limit)
        at = stamp(now)
        memories = self._visible_memories(access, at)
        by_scope: dict[str, list[VisibleMemory]] = defaultdict(list)
        for item in memories:
            by_scope[item.scope_key].append(item)

        clusters: list[DuplicateCluster] = []
        for scope_key in sorted(by_scope):
            group = by_scope[scope_key]
            if len(group) < 2:
                continue
            index = {item.memory_id: item for item in group}
            uf = _UnionFind(index)
            pair_scores: dict[tuple[str, str], float] = {}
            ids = [item.memory_id for item in group]
            for i, left_id in enumerate(ids):
                left = index[left_id]
                for right_id in ids[i + 1:]:
                    right = index[right_id]
                    score = max(
                        similarity_score(left.summary, right.summary),
                        similarity_score(left.match_text, right.match_text),
                    )
                    if score >= threshold:
                        uf.union(left_id, right_id)
                        pair_scores[(left_id, right_id)] = score
            grouped: dict[str, list[str]] = defaultdict(list)
            for memory_id in ids:
                grouped[uf.find(memory_id)].append(memory_id)
            for members in grouped.values():
                if len(members) < 2:
                    continue
                ranked = sorted((index[mid] for mid in members), key=_winner_key)
                winner = ranked[0]
                duplicates = tuple(sorted(item.memory_id for item in ranked[1:]))
                scores: dict[str, float] = {}
                for dup_id in duplicates:
                    pair = tuple(sorted((winner.memory_id, dup_id)))
                    if pair in pair_scores:
                        scores[dup_id] = pair_scores[pair]
                    else:
                        scores[dup_id] = max(
                            similarity_score(winner.summary, index[dup_id].summary),
                            similarity_score(winner.match_text, index[dup_id].match_text),
                        )
                clusters.append(
                    DuplicateCluster(
                        winner_id=winner.memory_id,
                        duplicate_ids=duplicates,
                        similarity_scores=scores,
                        scope_key=scope_key,
                    )
                )
        clusters.sort(key=lambda item: (item.scope_key, item.winner_id, item.duplicate_ids))
        return clusters[:cap]

    def _graph_conflicts(
        self,
        access: Access,
        visible: Mapping[str, VisibleMemory],
    ) -> list[ConflictCandidate]:
        if not self.path.is_file():
            return []
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return []
        try:
            if not _table_exists(conn, GRAPH_TABLE):
                return []
            rows = conn.execute(
                """SELECT src_id, dst_id FROM memory_links
                   WHERE owner = ? AND relation = 'contradicts'
                   ORDER BY src_id, dst_id""",
                (access.owner,),
            ).fetchall()
        finally:
            conn.close()
        found: dict[tuple[str, str], ConflictCandidate] = {}
        for row in rows:
            src = str(row["src_id"])
            dst = str(row["dst_id"])
            if src not in visible or dst not in visible:
                continue
            if visible[src].scope_key != visible[dst].scope_key:
                continue
            left, right = sorted((src, dst))
            found[(left, right)] = ConflictCandidate(
                memory_a=left,
                memory_b=right,
                reason="explicit_contradicts",
                source=SOURCE_GRAPH,
            )
        return [found[key] for key in sorted(found)]

    def _heuristic_conflicts(
        self,
        visible: Iterable[VisibleMemory],
    ) -> list[ConflictCandidate]:
        items = list(visible)
        found: dict[tuple[str, str, str], ConflictCandidate] = {}
        for i, left in enumerate(items):
            for right in items[i + 1:]:
                if left.scope_key != right.scope_key:
                    continue
                pair = tuple(sorted((left.memory_id, right.memory_id)))
                left_key = left.normalized_key
                right_key = right.normalized_key
                left_val = _normalize_value(left.summary)
                right_val = _normalize_value(right.summary)
                if left_key and left_key == right_key and left_val != right_val:
                    reason = "key_value_clash"
                    if _has_negation(left.summary) != _has_negation(right.summary):
                        reason = "polarity_clash"
                    found[(pair[0], pair[1], reason)] = ConflictCandidate(
                        memory_a=pair[0],
                        memory_b=pair[1],
                        reason=reason,
                        source=SOURCE_HEURISTIC,
                    )
                    continue
                left_prefix = _topic_prefix(left.fact_key or left.canonical_key)
                right_prefix = _topic_prefix(right.fact_key or right.canonical_key)
                if left_prefix and left_prefix == right_prefix:
                    left_topic = left_key[len(left_prefix):].strip()
                    right_topic = right_key[len(right_prefix):].strip()
                    if left_topic and left_topic == right_topic and left_val != right_val:
                        reason = "topic_value_clash"
                        if _has_negation(left.summary) != _has_negation(right.summary):
                            reason = "polarity_clash"
                        found[(pair[0], pair[1], reason)] = ConflictCandidate(
                            memory_a=pair[0],
                            memory_b=pair[1],
                            reason=reason,
                            source=SOURCE_HEURISTIC,
                        )
                        continue
                if (
                    left_val
                    and right_val
                    and _has_negation(left.summary) != _has_negation(right.summary)
                    and similarity_score(left.summary, right.summary) >= 0.45
                ):
                    found[(pair[0], pair[1], "polarity_clash")] = ConflictCandidate(
                        memory_a=pair[0],
                        memory_b=pair[1],
                        reason="polarity_clash",
                        source=SOURCE_HEURISTIC,
                    )
        return [found[key] for key in sorted(found)]

    def find_conflicts(
        self,
        access: Access,
        *,
        now: float | None = None,
        limit: int = DEFAULT_PLAN_LIMIT,
    ) -> list[ConflictCandidate]:
        cap = _plan_limit(limit)
        at = stamp(now)
        memories = self._visible_memories(access, at)
        visible = {item.memory_id: item for item in memories}
        merged: dict[tuple[str, str, str, str], ConflictCandidate] = {}
        for item in self._graph_conflicts(access, visible) + self._heuristic_conflicts(memories):
            payload = item.to_dict()
            key = (
                str(payload["memory_a"]),
                str(payload["memory_b"]),
                item.reason,
                item.source,
            )
            merged[key] = ConflictCandidate(
                memory_a=str(payload["memory_a"]),
                memory_b=str(payload["memory_b"]),
                reason=item.reason,
                source=item.source,
            )
        ordered = [merged[key] for key in sorted(merged)]
        return ordered[:cap]

    def plan_consolidation(
        self,
        access: Access,
        *,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        now: float | None = None,
        limit: int = DEFAULT_PLAN_LIMIT,
    ) -> ConsolidationPlan:
        threshold = _finite_threshold(similarity_threshold)
        cap = _plan_limit(limit)
        at = stamp(now)
        clusters = tuple(
            self.find_duplicates(
                access,
                similarity_threshold=threshold,
                now=at,
                limit=cap,
            )
        )
        conflicts = tuple(self.find_conflicts(access, now=at, limit=cap))
        actions: list[RecommendedAction] = []
        for cluster in clusters:
            for dup_id in cluster.duplicate_ids:
                actions.append(
                    RecommendedAction(
                        action=ACTION_LINK,
                        winner_id=cluster.winner_id,
                        duplicate_id=dup_id,
                        scope_key=cluster.scope_key,
                    )
                )
                actions.append(
                    RecommendedAction(
                        action=ACTION_FORGET,
                        winner_id=cluster.winner_id,
                        duplicate_id=dup_id,
                        scope_key=cluster.scope_key,
                    )
                )
        actions.sort(key=lambda item: (item.action, item.winner_id, item.duplicate_id))
        summary = {
            "visible_count": len(self._visible_memories(access, at)),
            "cluster_count": len(clusters),
            "duplicate_count": sum(len(item.duplicate_ids) for item in clusters),
            "conflict_count": len(conflicts),
            "action_count": len(actions),
        }
        return ConsolidationPlan(
            now=at,
            similarity_threshold=threshold,
            limit=cap,
            duplicate_clusters=clusters,
            conflicts=conflicts,
            recommended_actions=tuple(actions),
            summary=summary,
        )

    def apply_consolidation(
        self,
        access: Access,
        *,
        dry_run: bool = True,
        link_supersedes: bool = True,
        forget_duplicates: bool = False,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        now: float | None = None,
        limit: int = DEFAULT_PLAN_LIMIT,
        surface: str = "api",
        actor: str = "",
    ) -> dict[str, Any]:
        dry = _as_bool(dry_run, "dry_run")
        do_link = _as_bool(link_supersedes, "link_supersedes")
        do_forget = _as_bool(forget_duplicates, "forget_duplicates")
        plan = self.plan_consolidation(
            access,
            similarity_threshold=similarity_threshold,
            now=now,
            limit=limit,
        )
        preview_actions: list[dict[str, Any]] = []
        for cluster in plan.duplicate_clusters:
            for dup_id in cluster.duplicate_ids:
                if do_link:
                    preview_actions.append({
                        "action": ACTION_LINK,
                        "winner_id": cluster.winner_id,
                        "duplicate_id": dup_id,
                    })
                if do_forget:
                    preview_actions.append({
                        "action": ACTION_FORGET,
                        "winner_id": cluster.winner_id,
                        "duplicate_id": dup_id,
                    })
        result: dict[str, Any] = {
            "dry_run": dry,
            "link_supersedes": do_link,
            "forget_duplicates": do_forget,
            "now": plan.now,
            "similarity_threshold": plan.similarity_threshold,
            "limit": plan.limit,
            "duplicate_clusters": [item.to_dict() for item in plan.duplicate_clusters],
            "conflicts": [item.to_dict() for item in plan.conflicts],
            "actions": preview_actions,
            "summary": {
                **plan.summary,
                "clusters": len(plan.duplicate_clusters),
                "links_created": 0,
                "forgotten": 0,
            },
        }
        if dry:
            return result

        if "memory:write" not in access.permissions:
            raise PermissionError("memory:write is required")
        if do_forget and "memory:forget" not in access.permissions:
            raise PermissionError("memory:forget is required")

        links_created = 0
        forgotten = 0
        applied: list[dict[str, Any]] = []
        for cluster in plan.duplicate_clusters:
            winner_hit = self.svc.get_memory(access, cluster.winner_id, now=plan.now)
            if winner_hit is None:
                continue
            for dup_id in cluster.duplicate_ids:
                loser_hit = self.svc.get_memory(access, dup_id, now=plan.now)
                if loser_hit is None:
                    continue
                if do_link:
                    linked = self.graph.link(
                        access,
                        cluster.winner_id,
                        dup_id,
                        "supersedes",
                        now=plan.now,
                    )
                    if linked.get("upserted"):
                        links_created += 1
                    applied.append({
                        "action": ACTION_LINK,
                        "winner_id": cluster.winner_id,
                        "duplicate_id": dup_id,
                    })
                if do_forget:
                    if self.svc.get_memory(access, dup_id, now=plan.now) is None:
                        continue
                    if self.svc.forget_memory(access, dup_id, now=plan.now):
                        forgotten += 1
                        applied.append({
                            "action": ACTION_FORGET,
                            "winner_id": cluster.winner_id,
                            "duplicate_id": dup_id,
                        })
        result["actions"] = applied
        result["summary"]["links_created"] = links_created
        result["summary"]["forgotten"] = forgotten
        AuditLog(self.svc).record(
            access.owner,
            "consolidate",
            actor=actor or access.session,
            surface=surface,
            target_id="",
            scope=access,
            outcome="ok",
            detail={
                "clusters": len(plan.duplicate_clusters),
                "links_created": links_created,
                "forgotten": forgotten,
                "dry_run": False,
            },
            now=plan.now,
        )
        return result


def find_duplicates(
    service_or_path: MemoryService | str | Path,
    access: Access,
    *,
    similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
    now: float | None = None,
    limit: int = DEFAULT_PLAN_LIMIT,
) -> list[DuplicateCluster]:
    return ConsolidationAdvisor(service_or_path).find_duplicates(
        access,
        similarity_threshold=similarity_threshold,
        now=now,
        limit=limit,
    )


def find_conflicts(
    service_or_path: MemoryService | str | Path,
    access: Access,
    *,
    now: float | None = None,
    limit: int = DEFAULT_PLAN_LIMIT,
) -> list[ConflictCandidate]:
    return ConsolidationAdvisor(service_or_path).find_conflicts(
        access, now=now, limit=limit
    )


def plan_consolidation(
    service_or_path: MemoryService | str | Path,
    access: Access,
    *,
    similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
    now: float | None = None,
    limit: int = DEFAULT_PLAN_LIMIT,
) -> ConsolidationPlan:
    return ConsolidationAdvisor(service_or_path).plan_consolidation(
        access,
        similarity_threshold=similarity_threshold,
        now=now,
        limit=limit,
    )


def apply_consolidation(
    service_or_path: MemoryService | str | Path,
    access: Access,
    *,
    dry_run: bool = True,
    link_supersedes: bool = True,
    forget_duplicates: bool = False,
    similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
    now: float | None = None,
    limit: int = DEFAULT_PLAN_LIMIT,
    surface: str = "api",
    actor: str = "",
) -> dict[str, Any]:
    return ConsolidationAdvisor(service_or_path).apply_consolidation(
        access,
        dry_run=dry_run,
        link_supersedes=link_supersedes,
        forget_duplicates=forget_duplicates,
        similarity_threshold=similarity_threshold,
        now=now,
        limit=limit,
        surface=surface,
        actor=actor,
    )
