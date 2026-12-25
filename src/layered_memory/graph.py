"""Typed memory links and bounded multi-hop recall.

Companion SQLite table in the same MemoryService database. Schema v4 and
``service.py`` stay untouched: links live in ``memory_links``, created
idempotently on first write. Visibility, expiry, scope, and L1 summary
redaction always go through public ``MemoryService`` APIs.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import math
import sqlite3
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from layered_memory.service import (
    Access,
    Hit,
    MemoryService,
    bounded_int,
    clean,
    number,
    stamp,
)


VALID_RELATIONS = frozenset({
    "supports",
    "contradicts",
    "supersedes",
    "relates_to",
    "derived_from",
})
VALID_DIRECTIONS = frozenset({"out", "in", "both"})
MAX_PATH_HOPS = 4
MAX_RECALL_HOPS = 2
MAX_NOTE_BYTES = 1024
MAX_NEIGHBOR_LIMIT = 50
MAX_NEIGHBORS_PER_SEED = 20

GRAPH_TABLE = "memory_links"
GRAPH_INDEXES = (
    "idx_memory_links_src",
    "idx_memory_links_dst",
    "idx_memory_links_owner",
)

GRAPH_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory_links (
    owner TEXT NOT NULL,
    src_id TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    weight REAL NOT NULL DEFAULT 1.0,
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (owner, src_id, dst_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_memory_links_src
    ON memory_links(owner, src_id);
CREATE INDEX IF NOT EXISTS idx_memory_links_dst
    ON memory_links(owner, dst_id);
CREATE INDEX IF NOT EXISTS idx_memory_links_owner
    ON memory_links(owner);
"""

_NOT_VISIBLE = "memory is not visible"


def _finite_weight(value: Any) -> float:
    if isinstance(value, bool) or value is None:
        raise ValueError("weight must be a finite number")
    try:
        weight = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("weight must be a finite number") from exc
    if not math.isfinite(weight):
        raise ValueError("weight must be a finite number")
    return weight


def _finite_decay(value: Any) -> float:
    if isinstance(value, bool) or value is None:
        raise ValueError("decay_factor must be a finite number")
    try:
        decay = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("decay_factor must be a finite number") from exc
    if not math.isfinite(decay) or decay < 0.0:
        raise ValueError("decay_factor must be a finite number >= 0")
    return decay


def _relation(value: Any, *, required: bool) -> str | None:
    if value is None:
        if required:
            raise ValueError("relation is required")
        return None
    if not isinstance(value, str):
        raise ValueError("relation must be a string")
    relation = value.strip()
    if relation not in VALID_RELATIONS:
        raise ValueError(
            f"invalid relation {value!r}; allowed={sorted(VALID_RELATIONS)}"
        )
    return relation


def _note(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("note must be a string")
    if len(value.encode("utf-8")) > MAX_NOTE_BYTES:
        raise ValueError(f"note exceeds {MAX_NOTE_BYTES} UTF-8 bytes")
    return value


def _memory_id(value: Any, name: str) -> str:
    return clean(value, name, 256)


def _hit_payload(hit: Hit, *, score: float | None = None) -> dict[str, Any]:
    return {
        "memory_id": hit.memory_id,
        "version": hit.version,
        "level": hit.level,
        "score": hit.score if score is None else score,
        "summary": hit.summary,
        "permanent": hit.permanent,
        "summary_redacted_l1": hit.level == "L1" and hit.summary is None,
    }


@dataclass(frozen=True)
class GraphLink:
    owner: str
    src_id: str
    dst_id: str
    relation: str
    weight: float
    note: str
    created_at: float
    updated_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "src_id": self.src_id,
            "dst_id": self.dst_id,
            "relation": self.relation,
            "weight": self.weight,
            "note": self.note,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class MemoryGraph:
    """Owner-scoped typed links over a MemoryService database."""

    def __init__(self, service_or_path: MemoryService | str | Path) -> None:
        if isinstance(service_or_path, MemoryService):
            self.svc = service_or_path
        else:
            self.svc = MemoryService(service_or_path)
        if not self.svc.path:
            raise ValueError("MemoryGraph requires a filesystem SQLite path")
        self.path = Path(self.svc.path)

    def _connect(self, *, write: bool) -> sqlite3.Connection:
        if write and getattr(self.svc, "_read_only", False):
            raise PermissionError("read-only service cannot write to the database")
        if write:
            conn = sqlite3.connect(str(self.path), timeout=10.0)
        else:
            uri = self.path.resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=10.0)
        conn.execute("PRAGMA busy_timeout = 10000;")
        conn.row_factory = sqlite3.Row
        return conn

    def _table_exists(self, conn: sqlite3.Connection) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (GRAPH_TABLE,),
        ).fetchone()
        return row is not None

    def _ensure_schema(self) -> None:
        conn = self._connect(write=True)
        try:
            conn.executescript(GRAPH_SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def _require_write(self, access: Access) -> None:
        if "memory:write" not in access.permissions:
            raise PermissionError("memory:write is required")

    def _visible_hit(self, access: Access, memory_id: str, now: float | None) -> Hit | None:
        return self.svc.get_memory(access, memory_id, now=now)

    def _require_visible(self, access: Access, memory_id: str, now: float | None) -> Hit:
        hit = self._visible_hit(access, memory_id, now)
        if hit is None:
            raise LookupError(_NOT_VISIBLE)
        return hit

    def _row_to_link(self, row: sqlite3.Row) -> GraphLink:
        return GraphLink(
            owner=str(row["owner"]),
            src_id=str(row["src_id"]),
            dst_id=str(row["dst_id"]),
            relation=str(row["relation"]),
            weight=float(row["weight"]),
            note=str(row["note"]),
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
        )

    def link(
        self,
        access: Access,
        src_id: str,
        dst_id: str,
        relation: str,
        *,
        weight: float = 1.0,
        note: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Create or update a typed edge between two currently visible memories."""
        self._require_write(access)
        src = _memory_id(src_id, "src_id")
        dst = _memory_id(dst_id, "dst_id")
        rel = _relation(relation, required=True)
        assert rel is not None
        if src == dst:
            raise ValueError("self-loops are not allowed")
        edge_weight = _finite_weight(weight)
        edge_note = _note(note)
        at = stamp(now)
        self._require_visible(access, src, at)
        self._require_visible(access, dst, at)
        self._ensure_schema()
        conn = self._connect(write=True)
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                """SELECT created_at FROM memory_links
                   WHERE owner = ? AND src_id = ? AND dst_id = ? AND relation = ?""",
                (access.owner, src, dst, rel),
            ).fetchone()
            created_at = float(existing["created_at"]) if existing is not None else at
            conn.execute(
                """INSERT INTO memory_links (
                       owner, src_id, dst_id, relation, weight, note, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(owner, src_id, dst_id, relation) DO UPDATE SET
                       weight = excluded.weight,
                       note = excluded.note,
                       updated_at = excluded.updated_at""",
                (access.owner, src, dst, rel, edge_weight, edge_note, created_at, at),
            )
            row = conn.execute(
                """SELECT * FROM memory_links
                   WHERE owner = ? AND src_id = ? AND dst_id = ? AND relation = ?""",
                (access.owner, src, dst, rel),
            ).fetchone()
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()
        assert row is not None
        payload = self._row_to_link(row).to_dict()
        payload["upserted"] = True
        payload["created"] = existing is None
        return payload

    def unlink(
        self,
        access: Access,
        src_id: str,
        dst_id: str,
        relation: str | None = None,
    ) -> dict[str, Any]:
        """Remove owner-scoped edges. Missing tables or edges are a no-op."""
        self._require_write(access)
        src = _memory_id(src_id, "src_id")
        dst = _memory_id(dst_id, "dst_id")
        rel = _relation(relation, required=False)
        conn = self._connect(write=True)
        try:
            if not self._table_exists(conn):
                return {
                    "removed": 0,
                    "src_id": src,
                    "dst_id": dst,
                    "relation": rel,
                }
            conn.execute("BEGIN IMMEDIATE")
            if rel is None:
                cursor = conn.execute(
                    """DELETE FROM memory_links
                       WHERE owner = ? AND src_id = ? AND dst_id = ?""",
                    (access.owner, src, dst),
                )
            else:
                cursor = conn.execute(
                    """DELETE FROM memory_links
                       WHERE owner = ? AND src_id = ? AND dst_id = ? AND relation = ?""",
                    (access.owner, src, dst, rel),
                )
            removed = int(cursor.rowcount)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()
        return {
            "removed": removed,
            "src_id": src,
            "dst_id": dst,
            "relation": rel,
        }

    def _edge_rows(
        self,
        conn: sqlite3.Connection,
        owner: str,
        memory_id: str,
        *,
        direction: str,
        relation: str | None,
    ) -> list[sqlite3.Row]:
        clauses = ["owner = ?"]
        params: list[Any] = [owner]
        if direction == "out":
            clauses.append("src_id = ?")
            params.append(memory_id)
        elif direction == "in":
            clauses.append("dst_id = ?")
            params.append(memory_id)
        else:
            clauses.append("(src_id = ? OR dst_id = ?)")
            params.extend((memory_id, memory_id))
        if relation is not None:
            clauses.append("relation = ?")
            params.append(relation)
        sql = (
            "SELECT * FROM memory_links WHERE "
            + " AND ".join(clauses)
            + " ORDER BY relation, src_id, dst_id"
        )
        return list(conn.execute(sql, params).fetchall())

    def neighbors(
        self,
        access: Access,
        memory_id: str,
        *,
        direction: str = "both",
        relation: str | None = None,
        limit: int = 20,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Return currently visible neighbors of a visible memory."""
        mid = _memory_id(memory_id, "memory_id")
        if direction not in VALID_DIRECTIONS:
            raise ValueError("direction must be out, in, or both")
        rel = _relation(relation, required=False)
        cap = bounded_int(limit, 1, MAX_NEIGHBOR_LIMIT, "limit")
        at = stamp(now)
        origin = self._require_visible(access, mid, at)
        items: list[dict[str, Any]] = []
        try:
            conn = self._connect(write=False)
        except sqlite3.Error:
            conn = None
        if conn is not None:
            try:
                if self._table_exists(conn):
                    seen: set[tuple[str, str, str]] = set()
                    for row in self._edge_rows(
                        conn, access.owner, mid, direction=direction, relation=rel
                    ):
                        src = str(row["src_id"])
                        dst = str(row["dst_id"])
                        outgoing = src == mid
                        neighbor_id = dst if outgoing else src
                        if neighbor_id == mid:
                            continue
                        key = (neighbor_id, str(row["relation"]), "out" if outgoing else "in")
                        if key in seen:
                            continue
                        hit = self._visible_hit(access, neighbor_id, at)
                        if hit is None:
                            continue
                        seen.add(key)
                        payload = _hit_payload(hit)
                        payload.update({
                            "relation": str(row["relation"]),
                            "weight": float(row["weight"]),
                            "direction": "out" if outgoing else "in",
                            "src_id": src,
                            "dst_id": dst,
                        })
                        items.append(payload)
            finally:
                conn.close()
        items.sort(key=lambda item: (item["relation"], item["direction"], item["memory_id"]))
        return {
            "memory_id": origin.memory_id,
            "direction": direction,
            "relation": rel,
            "neighbors": items[:cap],
            "count": min(len(items), cap),
        }

    def _visible_neighbors(
        self,
        access: Access,
        memory_id: str,
        *,
        now: float,
        relation: str | None,
        limit: int,
    ) -> list[tuple[str, float, str]]:
        result = self.neighbors(
            access,
            memory_id,
            direction="both",
            relation=relation,
            limit=limit,
            now=now,
        )
        out: list[tuple[str, float, str]] = []
        seen: set[str] = set()
        for item in result["neighbors"]:
            nid = str(item["memory_id"])
            if nid in seen:
                continue
            seen.add(nid)
            out.append((nid, float(item["weight"]), str(item["relation"])))
        return out

    def find_path(
        self,
        access: Access,
        src_id: str,
        dst_id: str,
        *,
        max_hops: int = 3,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Bounded, cycle-safe BFS over currently visible edges."""
        src = _memory_id(src_id, "src_id")
        dst = _memory_id(dst_id, "dst_id")
        hops_cap = bounded_int(max_hops, 1, MAX_PATH_HOPS, "max_hops")
        at = stamp(now)
        if self._visible_hit(access, src, at) is None or self._visible_hit(access, dst, at) is None:
            return None
        if src == dst:
            return {"path": [src], "hops": 0, "found": True}
        queue: deque[tuple[str, tuple[str, ...]]] = deque([(src, (src,))])
        visited: set[str] = {src}
        while queue:
            node, path = queue.popleft()
            if len(path) - 1 >= hops_cap:
                continue
            try:
                neighbors = self._visible_neighbors(
                    access,
                    node,
                    now=at,
                    relation=None,
                    limit=MAX_NEIGHBOR_LIMIT,
                )
            except LookupError:
                continue
            for neighbor_id, _weight, _relation_name in neighbors:
                if neighbor_id in visited:
                    continue
                visited.add(neighbor_id)
                next_path = path + (neighbor_id,)
                if neighbor_id == dst:
                    return {
                        "path": list(next_path),
                        "hops": len(next_path) - 1,
                        "found": True,
                    }
                queue.append((neighbor_id, next_path))
        return None

    def graph_recall(
        self,
        access: Access,
        query: str,
        *,
        limit: int = 10,
        hops: int = 1,
        max_neighbors_per_seed: int = 5,
        decay_factor: float = 0.6,
        relation: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Search seeds, then expand a bounded number of visible hops with decay."""
        if not isinstance(query, str) or len(query.encode("utf-8")) > 4096:
            raise ValueError("query must be text of at most 4096 bytes")
        cap = bounded_int(limit, 1, 50, "limit")
        hop_cap = bounded_int(hops, 0, MAX_RECALL_HOPS, "hops")
        per_seed = bounded_int(
            max_neighbors_per_seed, 1, MAX_NEIGHBORS_PER_SEED, "max_neighbors_per_seed"
        )
        decay = _finite_decay(decay_factor)
        rel = _relation(relation, required=False)
        at = stamp(now)
        search = self.svc.search(access, query, limit=cap, now=at)
        best: dict[str, dict[str, Any]] = {}
        frontier: list[tuple[str, float, int]] = []
        for hit in search.hits:
            payload = _hit_payload(hit)
            payload.update({
                "hop": 0,
                "via": None,
                "relation": None,
                "seed_id": hit.memory_id,
            })
            best[hit.memory_id] = payload
            frontier.append((hit.memory_id, float(hit.score), 0))

        for hop in range(1, hop_cap + 1):
            next_frontier: list[tuple[str, float, int]] = []
            for seed_id, seed_score, _prev_hop in frontier:
                if self._visible_hit(access, seed_id, at) is None:
                    continue
                try:
                    neighbors = self.neighbors(
                        access,
                        seed_id,
                        direction="both",
                        relation=rel,
                        limit=per_seed,
                        now=at,
                    )["neighbors"]
                except LookupError:
                    continue
                for item in neighbors:
                    nid = str(item["memory_id"])
                    weight = float(item["weight"])
                    score = seed_score * weight * (decay ** hop)
                    if not math.isfinite(score):
                        continue
                    existing = best.get(nid)
                    if existing is not None and int(existing["hop"]) == 0:
                        # Keep the original search seed, including L1 redaction.
                        continue
                    if existing is not None and float(existing["score"]) >= score:
                        continue
                    hit = self._visible_hit(access, nid, at)
                    if hit is None:
                        continue
                    payload = _hit_payload(hit, score=score)
                    payload.update({
                        "hop": hop,
                        "via": seed_id,
                        "relation": item["relation"],
                        "seed_id": seed_id,
                    })
                    best[nid] = payload
                    next_frontier.append((nid, score, hop))
            frontier = next_frontier

        ranked = sorted(
            best.values(),
            key=lambda item: (-float(item["score"]), int(item["hop"]), str(item["memory_id"])),
        )
        trimmed = ranked[:cap]
        return {
            "query": query,
            "limit": cap,
            "hops": hop_cap,
            "decay_factor": decay,
            "relation": rel,
            "point_ids": list(search.point_ids),
            "hits": trimmed,
            "count": len(trimmed),
        }

    def prune_orphans(
        self,
        access: Access,
        *,
        dry_run: bool = True,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Count or delete owner edges whose endpoints are missing or forgotten."""
        self._require_write(access)
        if not isinstance(dry_run, bool):
            raise ValueError("dry_run must be a boolean")
        at = stamp(now)
        orphan_ids: list[tuple[str, str, str]] = []
        try:
            conn = self._connect(write=not dry_run)
        except sqlite3.Error:
            return {
                "dry_run": dry_run,
                "orphan_count": 0,
                "removed": 0,
                "now": at,
            }
        try:
            if not self._table_exists(conn):
                return {
                    "dry_run": dry_run,
                    "orphan_count": 0,
                    "removed": 0,
                    "now": at,
                }
            rows = conn.execute(
                "SELECT src_id, dst_id, relation FROM memory_links WHERE owner = ?",
                (access.owner,),
            ).fetchall()
            live_ids = {
                str(row[0])
                for row in conn.execute(
                    "SELECT id FROM memories WHERE owner = ? AND forgotten = 0",
                    (access.owner,),
                ).fetchall()
            }
            for row in rows:
                src = str(row["src_id"])
                dst = str(row["dst_id"])
                if src not in live_ids or dst not in live_ids:
                    orphan_ids.append((src, dst, str(row["relation"])))
            removed = 0
            if not dry_run and orphan_ids:
                conn.execute("BEGIN IMMEDIATE")
                for src, dst, rel in orphan_ids:
                    cursor = conn.execute(
                        """DELETE FROM memory_links
                           WHERE owner = ? AND src_id = ? AND dst_id = ? AND relation = ?""",
                        (access.owner, src, dst, rel),
                    )
                    removed += int(cursor.rowcount)
                conn.commit()
        except BaseException:
            if not dry_run:
                conn.rollback()
            raise
        finally:
            conn.close()
        return {
            "dry_run": dry_run,
            "orphan_count": len(orphan_ids),
            "removed": 0 if dry_run else removed,
            "now": at,
        }


def graph_table_present(db_path: str | Path) -> bool:
    """Return True when the companion graph table already exists."""
    path = Path(db_path)
    if not path.is_file():
        return False
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    try:
        conn.execute("PRAGMA query_only = ON")
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (GRAPH_TABLE,),
        ).fetchone()
        return row is not None
    except sqlite3.Error:
        return False
    finally:
        conn.close()


def inspect_graph_counts(
    db_path: str | Path,
    *,
    owner: str | None = None,
) -> dict[str, int]:
    """Privacy-safe edge and orphan counts. Never returns notes or memory text."""
    path = Path(db_path)
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only = ON")
        if owner is None:
            edge_count = int(
                conn.execute("SELECT COUNT(*) FROM memory_links").fetchone()[0]
            )
            orphan_count = int(
                conn.execute(
                    """SELECT COUNT(*) FROM memory_links AS e
                       WHERE NOT EXISTS (
                           SELECT 1 FROM memories AS m
                           WHERE m.id = e.src_id AND m.owner = e.owner AND m.forgotten = 0
                       ) OR NOT EXISTS (
                           SELECT 1 FROM memories AS m
                           WHERE m.id = e.dst_id AND m.owner = e.owner AND m.forgotten = 0
                       )"""
                ).fetchone()[0]
            )
        else:
            edge_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM memory_links WHERE owner = ?",
                    (owner,),
                ).fetchone()[0]
            )
            orphan_count = int(
                conn.execute(
                    """SELECT COUNT(*) FROM memory_links AS e
                       WHERE e.owner = ?
                         AND (
                           NOT EXISTS (
                               SELECT 1 FROM memories AS m
                               WHERE m.id = e.src_id AND m.owner = e.owner AND m.forgotten = 0
                           ) OR NOT EXISTS (
                               SELECT 1 FROM memories AS m
                               WHERE m.id = e.dst_id AND m.owner = e.owner AND m.forgotten = 0
                           )
                         )""",
                    (owner,),
                ).fetchone()[0]
            )
        return {"edge_count": edge_count, "orphan_count": orphan_count}
    finally:
        conn.close()


def known_graph_objects() -> tuple[frozenset[str], frozenset[str]]:
    """Companion table and index names that doctor should treat as expected."""
    return frozenset({GRAPH_TABLE}), frozenset(GRAPH_INDEXES)
