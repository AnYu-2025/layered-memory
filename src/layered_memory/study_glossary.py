"""Course glossary normalization, explainable hybrid search, and relay bundles.

Stores course-scoped bilingual/domain terminology mappings in a separate sidecar
SQLite database. Course imports share a transaction marker with the primary.
Hybrid search delegates strictly to MemoryService.search with the caller's
Access object, preserving scope, permission checks, expiry, and L1 summary
redaction (Hit.summary is None).
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import io
import json
import re
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from layered_memory.batch import _audit_connect, export_memory, import_jsonl
from layered_memory.service import DAY, Access, Hit, MemoryService, stamp
from layered_memory.study_transaction import paired_transaction


_CONCEPT_SPLIT_RE = re.compile(r"[\s,，。；;、:：()（）\[\]【】\"'“”‘’/\\+\-_=]+")


def _clean_concepts(concepts: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in concepts:
        c = str(raw).strip()
        if not c:
            continue
        k = c.lower()
        if k not in seen:
            seen.add(k)
            out.append(c)
    return out


def _fallback_concepts_from_summary(summary: str) -> list[str]:
    parts = [p.strip() for p in _CONCEPT_SPLIT_RE.split(summary) if len(p.strip()) >= 2]
    return _clean_concepts(parts[:5])


def _has_table(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def write_stdout_utf8(text: str) -> None:
    """Write UTF-8 safely even on non-UTF-8 Windows consoles without breaking StringIO mocks."""
    stream = sys.stdout
    try:
        stream.write(text + "\n")
    except UnicodeEncodeError:
        buf = getattr(stream, "buffer", None)
        if buf is not None:
            buf.write((text + "\n").encode("utf-8", errors="replace"))
            buf.flush()
        else:
            stream.write(text.encode("ascii", errors="replace").decode("ascii") + "\n")


def _public_field_keys_batch(
    db_path: Path | str, memory_ids: Iterable[str], *, now: float, max_depth: int = 10,
) -> dict[str, tuple[list[str], list[str]]]:
    """Select transfer candidates per card. Values still require public service calls.

    Filter expired siblings before all-or-nothing reads, even before decay runs.
    Each pair lists pinned keys first, then ordinary keys.
    """
    ids = list(dict.fromkeys(memory_ids))
    out: dict[str, tuple[list[str], list[str]]] = {mid: ([], []) for mid in ids}
    if not ids:
        return out
    db = _audit_connect(db_path)
    try:
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = db.execute(
                f"""SELECT memory_id, key, permanent FROM fields
                    WHERE memory_id IN ({placeholders}) AND deleted IS NULL
                      AND permission IS NULL AND key != 'reflection'
                      AND depth <= ? AND (expires IS NULL OR expires > ?)
                    ORDER BY memory_id, depth, key""",
                (*chunk, max_depth, now),
            )
            for row in rows:
                pinned, ordinary = out[row["memory_id"]]
                (pinned if row["permanent"] else ordinary).append(row["key"])
        return out
    finally:
        db.close()


def _list_course_memory_ids(db_path: Path | str, owner: str, course_id: str | None) -> list[str]:
    """Discover non-forgotten memory ids strictly matching the target course scope."""
    db = _audit_connect(db_path)
    try:
        if course_id:
            rows = db.execute(
                """SELECT id FROM memories
                   WHERE owner = ? AND forgotten = 0 AND scope = 'project' AND scope_ref = ?
                   ORDER BY started, id""",
                (owner, course_id),
            ).fetchall()
        else:
            rows = db.execute(
                """SELECT id FROM memories
                   WHERE owner = ? AND forgotten = 0 AND scope = 'user'
                   ORDER BY started, id""",
                (owner,),
            ).fetchall()
        return [str(r["id"]) for r in rows]
    finally:
        db.close()


_Term = tuple[str, str, Iterable[str], str]


def _validate_bundle_term(item: Any) -> _Term:
    if not isinstance(item, dict):
        raise ValueError("each glossary term must be an object")
    canonical_key = item.get("canonical_key")
    if not isinstance(canonical_key, str) or not canonical_key.strip():
        raise ValueError("glossary term canonical_key must be a non-empty string")
    term = item.get("term")
    if not isinstance(term, str) or not term.strip():
        raise ValueError("glossary term must be a non-empty string")
    aliases_raw = item.get("aliases")
    if aliases_raw is None:
        aliases: list[str] = []
    elif isinstance(aliases_raw, list) and all(isinstance(a, str) for a in aliases_raw):
        aliases = [a.strip() for a in aliases_raw if a.strip()]
    else:
        raise ValueError("glossary term aliases must be a list of strings")
    hint_raw = item.get("definition_hint")
    if hint_raw is None:
        hint = ""
    elif isinstance(hint_raw, str):
        hint = hint_raw
    else:
        raise ValueError("glossary term definition_hint must be a string")
    return canonical_key.strip(), term.strip(), aliases, hint


def _validate_bundle_op(op: Any, expected_scope: str) -> dict[str, Any]:
    if not isinstance(op, dict):
        raise ValueError("each import_op must be a JSON object")
    if op.get("op") != "record":
        raise ValueError(f"disallowed import_op {op.get('op')!r}; course bundles only allow 'record'")
    if "erase_text" in op:
        raise ValueError("destructive field 'erase_text' is not allowed in course bundle import_ops")
    if "permission" in op and op["permission"] is not None:
        raise ValueError("permission escalation field is not allowed in course bundle import_ops")
    if "scope" in op and op["scope"] != expected_scope:
        raise ValueError(
            f"import_op scope {op['scope']!r} does not match target course scope {expected_scope!r}"
        )
    sanitized = dict(op)
    sanitized["scope"] = expected_scope
    return sanitized


def _prepare_import(
    payload: dict[str, Any], access: Access,
) -> tuple[list[_Term], list[dict[str, Any]], io.StringIO]:
    """Validate the whole transfer and serialize its record stream before locking."""
    raw_terms = payload.get("glossary_terms")
    if raw_terms is None:
        raw_terms = []
    if not isinstance(raw_terms, list):
        raise ValueError("glossary_terms must be a list")
    terms = [_validate_bundle_term(item) for item in raw_terms]

    raw_ops = payload.get("import_ops")
    if raw_ops is None:
        raw_ops = []
    if not isinstance(raw_ops, list):
        raise ValueError("import_ops must be a list")
    expected_scope = "project" if access.project else "user"
    ops = [_validate_bundle_op(op, expected_scope) for op in raw_ops]
    return terms, ops, io.StringIO("\n".join(json.dumps(op, ensure_ascii=False) for op in ops))


GLOBAL_COURSE = "__global__"
COURSE_BUNDLE_FORMAT = "studyledger.course_bundle.v1"

_GLOSSARY_SCHEMA = """
CREATE TABLE IF NOT EXISTS study_terms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    course_id TEXT NOT NULL,
    canonical_key TEXT NOT NULL,
    term TEXT NOT NULL,
    aliases_json TEXT NOT NULL,
    definition_hint TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(owner, course_id, canonical_key)
);
CREATE INDEX IF NOT EXISTS idx_study_terms_lookup
    ON study_terms(owner, course_id);
"""


def default_sidecar_path(db_path: Path | str) -> Path:
    """Derive the default StudyLedger sidecar SQLite path next to MemoryService DB."""
    p = Path(db_path)
    if p.suffix:
        return p.with_name(f"{p.stem}.study.db")
    return p.with_name(f"{p.name}.study.db")


def _normalize_course_id(course_id: str | None) -> str:
    if course_id is None:
        return GLOBAL_COURSE
    cleaned = course_id.strip()
    return cleaned if cleaned else GLOBAL_COURSE


def _dedupe_strs(values: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in values:
        item = str(raw).strip()
        if not item:
            continue
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return tuple(out)


def _write_terms(
    conn: sqlite3.Connection, owner: str, course_id: str, terms: Iterable[_Term],
    now: float, *, attached: bool,
) -> None:
    """Write validated terms without taking ownership of the caller's transaction."""
    table = "study.study_terms" if attached else "study_terms"
    for key, term, aliases, hint in terms:
        clean_aliases = _dedupe_strs(a for a in aliases if str(a).strip().lower() != term.lower())
        saved = conn.execute(
            f"""INSERT INTO {table}
                   (owner, course_id, canonical_key, term, aliases_json, definition_hint, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(owner, course_id, canonical_key) DO UPDATE SET
                   term = excluded.term,
                   aliases_json = excluded.aliases_json,
                   definition_hint = excluded.definition_hint,
                   updated_at = excluded.updated_at""",
            (owner, course_id, key, term, json.dumps(clean_aliases, ensure_ascii=False), hint.strip(), now, now),
        )
        if saved.rowcount != 1:
            raise sqlite3.IntegrityError("glossary term was not saved")


def _register_imported_cards(
    conn: sqlite3.Connection, access: Access, ops: list[dict[str, Any]],
    results: list[dict[str, Any]], now: float, *, relay_ref: str | None = None,
) -> int:
    """Register the successful admissions on the attached StudyLedger sidecar."""
    if relay_ref is None:
        # StudyGlossary can be used independently, without the StudyLedger tables.
        tables = conn.execute(
            """SELECT name FROM study.sqlite_master WHERE type = 'table'
               AND name IN ('study_cards', 'review_schedule')"""
        ).fetchall()
        if not tables:
            return 0
        if len(tables) != 2:
            raise sqlite3.IntegrityError("incomplete StudyLedger card/schedule schema")

    cid = _normalize_course_id(access.project)
    source_type = "relay_import" if relay_ref else "bundle_import"
    registered = 0
    for result in results:
        admission = result.get("admission")
        if "error" in result or not admission or not admission.get("memory_id"):
            continue
        mid = admission["memory_id"]
        op = ops[result["line"] - 1]
        key = str(op.get("canonical_key") or mid[:12]).strip() or mid[:12]
        summary = str(op["summary"])
        concepts = json.dumps(_fallback_concepts_from_summary(summary), ensure_ascii=False)
        inserted = conn.execute(
            """INSERT INTO study.study_cards (
                   memory_id, owner, session, project, course_id, lecture_id,
                   canonical_key, point_id, source_key, source_type, source_ref,
                   raw_question, raw_answer, key_concepts_json, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(memory_id) DO NOTHING""",
            (mid, access.owner, access.session, access.project, cid, access.session,
             key, result["point_id"], op["source_key"], source_type, relay_ref or source_type,
             op["question"], summary, concepts, now, now),
        )
        registered += inserted.rowcount
        scheduled = conn.execute(
            """INSERT INTO study.review_schedule (memory_id, owner, course_id, stage_index, next_review_at)
               VALUES (?, ?, ?, 0, ?) ON CONFLICT(memory_id) DO NOTHING""",
            (mid, access.owner, cid, now + DAY),
        )
        # Only tolerate a skipped insert for an existing, matching card and schedule.
        if not inserted.rowcount or not scheduled.rowcount:
            pair = conn.execute(
                """SELECT 1 FROM study.study_cards c JOIN study.review_schedule
                   USING (memory_id, owner, course_id)
                   WHERE c.memory_id = ? AND c.owner = ? AND c.course_id = ?""",
                (mid, access.owner, cid),
            ).fetchone()
            if pair is None:
                raise sqlite3.IntegrityError("missing or mismatched imported card and schedule")
    return registered


@dataclass(frozen=True)
class GlossaryEntry:
    owner: str
    course_id: str
    canonical_key: str
    term: str
    aliases: tuple[str, ...]
    definition_hint: str
    created_at: float
    updated_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "course_id": self.course_id,
            "canonical_key": self.canonical_key,
            "term": self.term,
            "aliases": list(self.aliases),
            "definition_hint": self.definition_hint,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class HybridHit:
    hit: Hit
    matched_via: str  # "direct" | "glossary_expansion" | "both"
    matched_queries: tuple[str, ...]
    matched_terms: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "memory_id": self.hit.memory_id,
            "level": self.hit.level,
            "score": round(self.hit.score, 4),
            "version": self.hit.version,
            "summary": self.hit.summary,
            "permanent": self.hit.permanent,
            "summary_redacted_l1": self.hit.level == "L1" and self.hit.summary is None,
            "matched_via": self.matched_via,
            "matched_queries": list(self.matched_queries),
            "matched_terms": list(self.matched_terms),
        }


@dataclass(frozen=True)
class HybridSearchResult:
    original_query: str
    expanded_queries: tuple[str, ...]
    matched_entries: tuple[GlossaryEntry, ...]
    point_ids: tuple[int, ...]
    direct_hit_count: int
    expanded_only_count: int
    hits: tuple[HybridHit, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "original_query": self.original_query,
            "expanded_queries": list(self.expanded_queries),
            "matched_entries": [e.to_dict() for e in self.matched_entries],
            "point_ids": list(self.point_ids),
            "direct_hit_count": self.direct_hit_count,
            "expanded_only_count": self.expanded_only_count,
            "hits": [h.to_dict() for h in self.hits],
        }


class StudyGlossary:
    """Course-scoped bilingual terminology index backed by a sidecar SQLite DB."""

    def __init__(self, sidecar_path: Path | str) -> None:
        self.path = Path(sidecar_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._terms_cache: dict[
            tuple[str, str | None, bool],
            tuple[bytes, list[GlossaryEntry]],
        ] = {}
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=10.0)
        conn.execute("PRAGMA busy_timeout = 10000;")
        conn.row_factory = sqlite3.Row
        return conn

    def _stat_sig(self) -> bytes | None:
        """Content signature so same-length WAL/in-place updates invalidate cache.

        mtime/size/header counters can stay unchanged across a same-length
        rewrite, especially when WAL files checkpoint quickly. Hashing the
        sidecar bytes (and WAL sidecar, if present) makes cache hits safe.
        """
        try:
            digest = hashlib.sha256()
            digest.update(self.path.read_bytes())
            wal_path = self.path.with_name(f"{self.path.name}-wal")
            try:
                digest.update(wal_path.read_bytes())
            except OSError:
                pass
            return digest.digest()
        except OSError:
            return None

    def _invalidate_cache(self) -> None:
        self._terms_cache.clear()

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_GLOSSARY_SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def _row_to_entry(self, row: sqlite3.Row) -> GlossaryEntry:
        aliases_raw = json.loads(row["aliases_json"])
        aliases = tuple(str(a) for a in aliases_raw) if isinstance(aliases_raw, list) else ()
        return GlossaryEntry(
            owner=str(row["owner"]),
            course_id=str(row["course_id"]),
            canonical_key=str(row["canonical_key"]),
            term=str(row["term"]),
            aliases=aliases,
            definition_hint=str(row["definition_hint"]),
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
        )

    def upsert_term(
        self,
        owner: str,
        course_id: str | None,
        canonical_key: str,
        term: str,
        aliases: Iterable[str] = (),
        *,
        definition_hint: str = "",
        now: float | None = None,
    ) -> GlossaryEntry:
        owner_clean = owner.strip()
        if not owner_clean:
            raise ValueError("owner must not be empty")
        ckey = canonical_key.strip()
        term_clean = term.strip()
        if not ckey:
            raise ValueError("canonical_key must not be empty")
        if not term_clean:
            raise ValueError("term must not be empty")
        cid = _normalize_course_id(course_id)
        conn = self._connect()
        try:
            _write_terms(
                conn, owner_clean, cid, [(ckey, term_clean, aliases, definition_hint)],
                stamp(now), attached=False,
            )
            row = conn.execute(
                """SELECT * FROM study_terms
                   WHERE owner = ? AND course_id = ? AND canonical_key = ?""",
                (owner_clean, cid, ckey),
            ).fetchone()
            conn.commit()
            assert row is not None
            self._invalidate_cache()
            return self._row_to_entry(row)
        finally:
            conn.close()

    def _list_terms_on(
        self,
        conn: sqlite3.Connection,
        owner: str,
        course_id: str | None = None,
        *,
        include_global: bool = True,
        attached: bool = False,
    ) -> list[GlossaryEntry]:
        """Read the caller's transaction snapshot without consulting the process cache."""
        table = "study.study_terms" if attached else "study_terms"
        if course_id is None:
            rows = conn.execute(
                f"""SELECT * FROM {table}
                   WHERE owner = ?
                   ORDER BY course_id, canonical_key""",
                (owner,),
            ).fetchall()
        else:
            cid = _normalize_course_id(course_id)
            if include_global and cid != GLOBAL_COURSE:
                rows = conn.execute(
                    f"""SELECT * FROM {table}
                       WHERE owner = ? AND course_id IN (?, ?)
                       ORDER BY CASE WHEN course_id = ? THEN 0 ELSE 1 END, canonical_key""",
                    (owner, cid, GLOBAL_COURSE, cid),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"""SELECT * FROM {table}
                       WHERE owner = ? AND course_id = ?
                       ORDER BY canonical_key""",
                    (owner, cid),
                ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def list_terms(
        self,
        owner: str,
        course_id: str | None = None,
        *,
        include_global: bool = True,
    ) -> list[GlossaryEntry]:
        cache_key = (owner, course_id, bool(include_global))
        sig_before = self._stat_sig()
        if sig_before is not None:
            cached = self._terms_cache.get(cache_key)
            if cached is not None and cached[0] == sig_before:
                return list(cached[1])
        conn = self._connect()
        try:
            entries = self._list_terms_on(conn, owner, course_id, include_global=include_global)
        finally:
            conn.close()
        sig_after = self._stat_sig()
        if sig_after is not None and sig_before == sig_after:
            self._terms_cache[cache_key] = (sig_after, entries)
        return list(entries)

    def delete_term(self, owner: str, course_id: str | None, canonical_key: str) -> bool:
        cid = _normalize_course_id(course_id)
        conn = self._connect()
        try:
            cur = conn.execute(
                """DELETE FROM study_terms
                   WHERE owner = ? AND course_id = ? AND canonical_key = ?""",
                (owner, cid, canonical_key.strip()),
            )
            conn.commit()
            if cur.rowcount > 0:
                self._invalidate_cache()
            return cur.rowcount > 0
        finally:
            conn.close()

    def expand_query(
        self,
        owner: str,
        course_id: str | None,
        query: str,
        *,
        max_terms: int = 4,
    ) -> tuple[tuple[str, ...], tuple[GlossaryEntry, ...]]:
        """Deterministically expand a query using course + global bilingual terms."""
        q = query.strip()
        if not q:
            return ((), ())
        q_low = q.lower()
        entries = self.list_terms(owner, course_id, include_global=True)
        matched_entries: list[GlossaryEntry] = []
        expansion_candidates: list[str] = []
        seen_q: set[str] = {q_low}
        seen_ck: set[str] = set()

        for entry in entries:
            if entry.canonical_key in seen_ck:
                continue
            forms = (entry.term,) + entry.aliases
            matched = False
            for form in forms:
                f_low = form.lower()
                if not f_low:
                    continue
                if f_low in q_low or (len(q_low) >= 2 and q_low in f_low):
                    matched = True
                    break
            if not matched:
                continue
            seen_ck.add(entry.canonical_key)
            matched_entries.append(entry)
            for candidate in forms:
                c_clean = candidate.strip()
                c_low = c_clean.lower()
                if c_clean and c_low not in seen_q:
                    seen_q.add(c_low)
                    expansion_candidates.append(c_clean)
                if len(expansion_candidates) >= max(0, max_terms):
                    break
            if len(expansion_candidates) >= max(0, max_terms):
                break

        expanded = (q,) + tuple(expansion_candidates[: max(0, max_terms)])
        return expanded, tuple(matched_entries)

    def hybrid_search(
        self,
        svc: MemoryService,
        access: Access,
        query: str,
        *,
        limit: int = 10,
        now: float | None = None,
        max_expansions: int = 4,
    ) -> HybridSearchResult:
        """Run direct + glossary-expanded search strictly under caller's Access.

        Never widens scope, never bypasses permissions, and preserves L1
        redaction (Hit.summary is None) returned by MemoryService.search.
        """
        q = query.strip()
        expanded_queries, matched_entries = self.expand_query(
            access.owner,
            access.project,
            q,
            max_terms=max_expansions,
        )
        if not expanded_queries:
            direct = svc.search(access, q, limit=limit, now=now)
            return HybridSearchResult(
                original_query=q,
                expanded_queries=(),
                matched_entries=(),
                point_ids=tuple(direct.point_ids),
                direct_hit_count=len(direct.hits),
                expanded_only_count=0,
                hits=tuple(
                    HybridHit(
                        hit=h,
                        matched_via="direct",
                        matched_queries=(q,),
                        matched_terms=(),
                    )
                    for h in direct.hits
                ),
            )

        best_hit: dict[str, Hit] = {}
        hit_queries: dict[str, list[str]] = {}
        hit_terms: dict[str, list[str]] = {}
        direct_ids: set[str] = set()
        expanded_ids: set[str] = set()
        all_point_ids: list[int] = []
        seen_pids: set[int] = set()

        entry_forms: list[tuple[GlossaryEntry, set[str]]] = [
            (e, {f.lower() for f in (e.term,) + e.aliases}) for e in matched_entries
        ]

        for idx, sub_q in enumerate(expanded_queries):
            res = svc.search(access, sub_q, limit=max(limit, 10), now=now)
            for pid in res.point_ids:
                if pid not in seen_pids:
                    seen_pids.add(pid)
                    all_point_ids.append(pid)
            sub_low = sub_q.lower()
            sub_terms = [e.term for e, forms in entry_forms if sub_low in forms]
            for h in res.hits:
                mid = h.memory_id
                if idx == 0:
                    direct_ids.add(mid)
                else:
                    expanded_ids.add(mid)
                prev = best_hit.get(mid)
                if prev is None or h.score > prev.score:
                    best_hit[mid] = h
                q_list = hit_queries.setdefault(mid, [])
                if sub_q not in q_list:
                    q_list.append(sub_q)
                t_list = hit_terms.setdefault(mid, [])
                for t in sub_terms:
                    if t not in t_list:
                        t_list.append(t)

        via_rank = {"both": 0, "direct": 1, "glossary_expansion": 2}
        combined: list[HybridHit] = []
        for mid, h in best_hit.items():
            in_d = mid in direct_ids
            in_e = mid in expanded_ids
            if in_d and in_e:
                via = "both"
            elif in_d:
                via = "direct"
            else:
                via = "glossary_expansion"
            combined.append(
                HybridHit(
                    hit=h,
                    matched_via=via,
                    matched_queries=tuple(hit_queries[mid]),
                    matched_terms=tuple(hit_terms[mid]),
                )
            )
        combined.sort(key=lambda item: (-item.hit.score, via_rank[item.matched_via], item.hit.memory_id))
        trimmed = tuple(combined[: max(1, limit)])
        expanded_only_count = sum(1 for item in trimmed if item.matched_via == "glossary_expansion")
        return HybridSearchResult(
            original_query=q,
            expanded_queries=expanded_queries,
            matched_entries=matched_entries,
            point_ids=tuple(all_point_ids),
            direct_hit_count=len(direct_ids),
            expanded_only_count=expanded_only_count,
            hits=trimmed,
        )

    def export_course_bundle(
        self,
        svc: MemoryService,
        access: Access,
        *,
        now: float | None = None,
        field_keys: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Export a bundle strictly scoped to the active course (project or user)."""
        course_ids = _list_course_memory_ids(svc.path, access.owner, access.project)
        at = stamp(now)
        keys_by_id = _public_field_keys_batch(svc.path, course_ids, now=at, max_depth=1)
        requested = tuple(dict.fromkeys(str(k).strip() for k in field_keys))
        visible_rows: list[dict[str, Any]] = []
        skipped = 0
        import_ops: list[dict[str, Any]] = []
        scope = "project" if access.project else "user"
        cid_norm = _normalize_course_id(access.project)
        ckey_map: dict[str, str] = {}
        conn_ck = self._connect()
        try:
            if _has_table(conn_ck, "study_cards"):
                for crow in conn_ck.execute(
                    "SELECT memory_id, canonical_key FROM study_cards WHERE owner = ? AND course_id = ?",
                    (access.owner, cid_norm),
                ).fetchall():
                    ck = str(crow["canonical_key"] or "").strip()
                    if ck:
                        ckey_map[str(crow["memory_id"])] = ck
        finally:
            conn_ck.close()
        for mid in course_ids:
            pinned, ordinary = keys_by_id[mid]
            wanted = [k for k in requested if k in ordinary]
            clean_row = export_memory(svc, access, mid, field_keys=wanted, now=at)
            if clean_row is None:
                skipped += 1
                continue
            clean_fields = clean_row["fields"]
            clean_perm_fields = {
                k: v for k, v in clean_row["permanent_fields"].items() if k in pinned
            }
            clean_row["permanent_fields"] = clean_perm_fields
            if "permanent_catalog" in clean_row:
                clean_row["permanent_catalog"] = [
                    entry for entry in clean_row["permanent_catalog"] if entry["key"] in clean_perm_fields
                ]
            visible_rows.append(clean_row)
            summary = clean_row.get("summary")
            if summary:
                merged_fields: dict[str, str] = {**clean_fields, **clean_perm_fields}
                op: dict[str, Any] = {
                    "op": "record",
                    "question": f"relay:{clean_row['memory_id']}",
                    "answer": str(summary),
                    "source_key": f"relay-{clean_row['memory_id']}-v{clean_row['version']}",
                    "summary": str(summary),
                    "scope": scope,
                }
                if mid in ckey_map:
                    op["canonical_key"] = ckey_map[mid]
                if merged_fields:
                    op["fields"] = merged_fields
                import_ops.append(op)
        terms = [
            e.to_dict()
            for e in self.list_terms(
                access.owner,
                access.project,
                include_global=(access.project is None),
            )
        ]
        return {
            "format": COURSE_BUNDLE_FORMAT,
            "owner": access.owner,
            "course_id": access.project,
            "exported_at": at,
            "glossary_terms": terms,
            "memories": visible_rows,
            "skipped_not_visible": skipped,
            "import_ops": import_ops,
        }

    def import_course_bundle(
        self,
        svc: MemoryService,
        access: Access,
        bundle: dict[str, Any],
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Import a portable course bundle using a strict record-only allowlist."""
        if not isinstance(bundle, dict):
            raise ValueError("bundle must be a JSON object")
        fmt = bundle.get("format")
        if fmt != COURSE_BUNDLE_FORMAT:
            raise ValueError(f"Unsupported bundle format {fmt!r}; expected {COURSE_BUNDLE_FORMAT!r}")
        if "course_id" in bundle:
            bundle_course = bundle.get("course_id")
            if bundle_course is not None and not isinstance(bundle_course, str):
                raise ValueError("course bundle course_id must be a string or null")
            if _normalize_course_id(bundle_course) != _normalize_course_id(access.project):
                raise ValueError(
                    f"course bundle course_id mismatch: bundle={bundle_course!r}, target={access.project!r}"
                )

        terms, ops, stream = _prepare_import(bundle, access)
        at = stamp(now)
        with paired_transaction(svc, self.path) as (tx, conn):
            _write_terms(conn, access.owner, _normalize_course_id(access.project), terms, at, attached=True)
            results = import_jsonl(tx, access, stream, now=at, stop_on_error=False)
            registered_cards = _register_imported_cards(conn, access, ops, results, at)
        if terms:
            self._invalidate_cache()
        errors = [r for r in results if "error" in r]
        return {
            "imported_terms": len(terms),
            "replayed_ops": len(results) - len(errors),
            "registered_cards": registered_cards,
            "errors": errors,
        }
