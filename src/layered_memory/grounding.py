"""Deterministic memory provenance and claim grounding engine.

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
import re
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from layered_memory.audit import AUDIT_TABLE
from layered_memory.graph import GRAPH_TABLE
from layered_memory.service import (
    Access,
    MemoryService,
    bounded_int,
    relevance,
    stamp,
    tokens,
)


DEFAULT_LIMIT = 5
MAX_LIMIT = 50
MAX_CLAIM_BYTES = 4096
MAX_TEXT_BYTES = 65536
MAX_CLAIMS = 100
MAX_SCAN_MEMORIES = 2000
MAX_MEMORY_ID_BYTES = 256
STRONG_COVERAGE = 0.85
PARTIAL_COVERAGE = 0.35
RELEVANCE_FLOOR = 0.30
STRONG_RELEVANCE = 0.70

_SENTENCE_SPLIT = re.compile(r"[.!?。！？\n]+")
_EN_WORD = re.compile(r"[a-z0-9_]+")
_LITERAL = re.compile(
    r"\b\d{4}-\d{2}-\d{2}\b"
    r"|\b\d{4}/\d{2}/\d{2}\b"
    r"|\bv?\d+(?:\.\d+){1,3}\b"
    r"|\b\d+\b",
    re.IGNORECASE,
)
_STOPWORDS = frozenset({
    "a",
    "an",
    "the",
    "is",
    "are",
    "was",
    "were",
    "be",
    "been",
    "being",
    "to",
    "of",
    "and",
    "or",
    "in",
    "on",
    "for",
    "with",
    "at",
    "by",
    "from",
    "that",
    "this",
    "it",
    "as",
    "its",
})
_NEGATION_EN = frozenset({
    "not",
    "never",
    "no",
    "disabled",
    "none",
    "without",
    "cannot",
})
_NEGATION_CJK = ("不是", "不要", "禁止", "取消")

REASON_HINTS: dict[str, str] = {
    "strong_coverage": "A confirmed in-scope L1 memory covers the claim terms.",
    "confirmed_support": "Support comes from at least one confirmed memory.",
    "partial_coverage": "In-scope L1 memories cover only part of the claim.",
    "unconfirmed_only": "Support comes only from unconfirmed memories.",
    "polarity_conflict": "A topically matching memory flips claim polarity.",
    "numeric_conflict": "A topically matching memory disagrees on a numeric, version, port, or date literal.",
    "insufficient_overlap": "No in-scope active L1 memory has enough lexical overlap.",
    "no_candidates": "No active in-scope L1 memories were available to ground the claim.",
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


def _as_service(service: MemoryService | str | Path) -> MemoryService:
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("grounding requires a filesystem SQLite path")
        return service
    path = Path(service)
    if not path.is_file():
        raise ValueError("database does not exist")
    return MemoryService(path, read_only=True)


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _require_limit(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"limit must be an integer in [1, {MAX_LIMIT}]")
    return bounded_int(value, 1, MAX_LIMIT, "limit")


def _finite_now(value: Any) -> float:
    if value is None:
        return stamp(None)
    if isinstance(value, bool):
        raise ValueError("now must be a finite number")
    try:
        return stamp(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("now must be a finite number") from exc


def _require_text(value: Any, name: str, max_bytes: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if "\x00" in value:
        raise ValueError(f"{name} must not contain NUL bytes")
    text = value.strip()
    if not text:
        raise ValueError(f"{name} is required")
    if len(text.encode("utf-8")) > max_bytes:
        raise ValueError(f"{name} exceeds {max_bytes} UTF-8 bytes")
    return text


def _require_memory_id(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("memory_id is required")
    memory_id = value.strip()
    if "\x00" in memory_id:
        raise ValueError("memory_id must not contain NUL bytes")
    if len(memory_id.encode("utf-8")) > MAX_MEMORY_ID_BYTES:
        raise ValueError(f"memory_id exceeds {MAX_MEMORY_ID_BYTES} UTF-8 bytes")
    return memory_id


def split_claims(text: str) -> list[str]:
    """Split English and Chinese multi-sentence text into trimmed claims."""
    raw = _require_text(text, "text", MAX_TEXT_BYTES)
    parts = [part.strip() for part in _SENTENCE_SPLIT.split(raw)]
    claims = [part for part in parts if part]
    if not claims:
        raise ValueError("text produced no claims")
    if len(claims) > MAX_CLAIMS:
        raise ValueError(f"text exceeds {MAX_CLAIMS} claims")
    for claim in claims:
        if len(claim.encode("utf-8")) > MAX_CLAIM_BYTES:
            raise ValueError(f"claim exceeds {MAX_CLAIM_BYTES} UTF-8 bytes")
    return claims


def _content_terms(text: str) -> set[str]:
    found = tokens(text.lower())
    return {term for term in found if term not in _STOPWORDS and term not in _NEGATION_EN}


def _matched_terms(claim: str, summary: str) -> list[str]:
    return sorted(_content_terms(claim) & _content_terms(summary))


def _coverage(claim: str, summary: str) -> float:
    claim_terms = _content_terms(claim)
    if not claim_terms:
        return 0.0
    matched = claim_terms & _content_terms(summary)
    return len(matched) / len(claim_terms)


def _has_negation(text: str) -> bool:
    words = set(_EN_WORD.findall(text.lower()))
    if words & _NEGATION_EN:
        return True
    return any(marker in text for marker in _NEGATION_CJK)


def _literals(text: str) -> set[str]:
    return {item.lower() for item in _LITERAL.findall(text)}


def _subject_overlap(claim: str, summary: str) -> set[str]:
    claim_terms = _content_terms(claim) - _literals(claim)
    summary_terms = _content_terms(summary) - _literals(summary)
    return claim_terms & summary_terms


def _conflict_signals(claim: str, summary: str) -> list[str]:
    shared = _subject_overlap(claim, summary)
    topical = bool(shared) or relevance(claim, summary) >= RELEVANCE_FLOOR
    if not topical:
        return []
    signals: list[str] = []
    if _has_negation(claim) != _has_negation(summary) and (len(shared) >= 1 or topical):
        signals.append("polarity_conflict")
    claim_lits = _literals(claim)
    memory_lits = _literals(summary)
    if claim_lits and memory_lits and claim_lits != memory_lits and shared:
        signals.append("numeric_conflict")
    return signals


def _support_score(claim: str, summary: str) -> float:
    rel = relevance(claim, summary)
    cov = _coverage(claim, summary)
    score = max(rel, cov)
    if score < 0.0:
        return 0.0
    if score > 1.0:
        return 1.0
    return score


def _round4(value: float) -> float:
    return round(float(value), 4)


def _reason_objects(codes: Sequence[str]) -> list[dict[str, str]]:
    seen: list[str] = []
    for code in codes:
        if code not in seen:
            seen.append(code)
    return [
        {"code": code, "hint": REASON_HINTS.get(code, "Grounding observation.")}
        for code in seen
    ]


def _scope_pair(access: Access, scope: str) -> tuple[str, str] | None:
    if scope == "user":
        return access.owner, ""
    if scope == "project" and access.project is not None:
        return access.project, ""
    if scope == "session":
        return access.session, access.project or ""
    return None


def _in_scope(access: Access, row: Mapping[str, Any]) -> bool:
    scope = str(row["scope"])
    expected = _scope_pair(access, scope)
    actual = (str(row["scope_ref"]), str(row["session_project"]))
    if expected is None:
        return False
    return actual == expected


class GroundingEngine:
    """Access-scoped, read-only claim grounding and provenance over a MemoryService."""

    def __init__(self, service_or_path: MemoryService | str | Path) -> None:
        self.svc = _as_service(service_or_path)
        self.path = Path(self.svc.path)

    def ground_claim(
        self,
        claim: str,
        access: Access,
        *,
        limit: int = DEFAULT_LIMIT,
        now: float | None = None,
        include_unconfirmed: bool = False,
    ) -> dict[str, Any]:
        claim_text = _require_text(claim, "claim", MAX_CLAIM_BYTES)
        cap = _require_limit(limit)
        unconfirmed_ok = _require_bool(include_unconfirmed, "include_unconfirmed")
        at = _finite_now(now)
        payload = self._ground_one(
            claim_text,
            access,
            limit=cap,
            now=at,
            include_unconfirmed=unconfirmed_ok,
        )
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload

    def ground_claims(
        self,
        access: Access,
        *,
        claims: Sequence[str] | None = None,
        text: str | None = None,
        limit: int = DEFAULT_LIMIT,
        now: float | None = None,
        include_unconfirmed: bool = False,
    ) -> dict[str, Any]:
        cap = _require_limit(limit)
        unconfirmed_ok = _require_bool(include_unconfirmed, "include_unconfirmed")
        at = _finite_now(now)
        items = self._normalize_claim_batch(claims=claims, text=text)
        results = [
            self._ground_one(
                item,
                access,
                limit=cap,
                now=at,
                include_unconfirmed=unconfirmed_ok,
            )
            for item in items
        ]
        summary: dict[str, Any] = {
            "total": len(results),
            "supported": sum(1 for item in results if item["verdict"] == "supported"),
            "weakly_supported": sum(
                1 for item in results if item["verdict"] == "weakly_supported"
            ),
            "contradicted": sum(1 for item in results if item["verdict"] == "contradicted"),
            "ungrounded": sum(1 for item in results if item["verdict"] == "ungrounded"),
        }
        grounded = summary["supported"] + summary["weakly_supported"]
        summary["grounded_ratio"] = (
            0.0 if summary["total"] == 0 else _round4(grounded / summary["total"])
        )
        payload = {"claims": results, "summary": summary}
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload

    def memory_provenance(
        self,
        memory_id: str,
        access: Access,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        mid = _require_memory_id(memory_id)
        at = _finite_now(now)
        missing = {"found": False, "memory_id": mid}
        visible = self.svc.get_memory(access, mid, now=at)
        if visible is None or visible.summary is None:
            json.dumps(missing, ensure_ascii=False, allow_nan=False)
            return missing
        row = self._load_memory_row(mid)
        if row is None or str(row["owner"]) != access.owner or not _in_scope(access, row):
            json.dumps(missing, ensure_ascii=False, allow_nan=False)
            return missing
        evidence = self._evidence_metadata(mid)
        graph_links = self._graph_links(access, mid, at)
        audit_count = self._audit_event_count(access.owner, mid)
        created_at = float(row["started"])
        updated_candidates = [created_at]
        if row["observed"] is not None:
            updated_candidates.append(float(row["observed"]))
        if row["confirmed_at"] is not None:
            updated_candidates.append(float(row["confirmed_at"]))
        payload = {
            "found": True,
            "memory_id": mid,
            "kind": str(row["kind"]),
            "summary": visible.summary,
            "confirmed": bool(visible.permanent),
            "created_at": created_at,
            "updated_at": max(updated_candidates),
            "expires_at": None if row["expires"] is None else float(row["expires"]),
            "evidence_count": len(evidence),
            "evidence": evidence,
            "graph_links": graph_links,
            "audit_event_count": audit_count,
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload

    def _normalize_claim_batch(
        self,
        *,
        claims: Sequence[str] | None,
        text: str | None,
    ) -> list[str]:
        if claims is None and text is None:
            raise ValueError("claims or text is required")
        if claims is not None and text is not None:
            raise ValueError("pass claims or text, not both")
        if text is not None:
            return split_claims(text)
        if isinstance(claims, (str, bytes, bytearray)) or not isinstance(claims, Sequence):
            raise ValueError("claims must be a sequence of strings")
        if not claims:
            raise ValueError("claims is required")
        if len(claims) > MAX_CLAIMS:
            raise ValueError(f"claims exceeds {MAX_CLAIMS} items")
        items: list[str] = []
        for item in claims:
            items.append(_require_text(item, "claim", MAX_CLAIM_BYTES))
        return items

    def _ground_one(
        self,
        claim: str,
        access: Access,
        *,
        limit: int,
        now: float,
        include_unconfirmed: bool,
    ) -> dict[str, Any]:
        candidates = self._visible_memories(
            access, now=now, include_unconfirmed=include_unconfirmed
        )
        scored: list[dict[str, Any]] = []
        for item in candidates:
            summary = str(item["summary"])
            matched = _matched_terms(claim, summary)
            score = _support_score(claim, summary)
            coverage = _coverage(claim, summary)
            conflicts = _conflict_signals(claim, summary)
            if score < PARTIAL_COVERAGE and coverage < PARTIAL_COVERAGE and not conflicts:
                if relevance(claim, summary) < RELEVANCE_FLOOR:
                    continue
            scored.append({
                "memory_id": item["memory_id"],
                "kind": item["kind"],
                "confirmed": item["confirmed"],
                "support_score": _round4(score),
                "coverage": coverage,
                "matched_terms": matched,
                "summary": summary,
                "conflict_signals": conflicts,
            })
        scored.sort(
            key=lambda item: (
                0 if item["conflict_signals"] else 1,
                -float(item["support_score"]),
                0 if item["confirmed"] else 1,
                str(item["memory_id"]),
            )
        )
        citations = [
            {
                "memory_id": item["memory_id"],
                "kind": item["kind"],
                "confirmed": item["confirmed"],
                "support_score": item["support_score"],
                "matched_terms": item["matched_terms"],
                "summary": item["summary"],
                "conflict_signals": item["conflict_signals"],
            }
            for item in scored[:limit]
        ]
        verdict, confidence, reasons, matched, missing = self._verdict(
            claim, scored, include_unconfirmed=include_unconfirmed
        )
        return {
            "claim": claim,
            "verdict": verdict,
            "confidence": _round4(confidence),
            "matched_terms": matched,
            "missing_terms": missing,
            "reasons": _reason_objects(reasons),
            "citations": citations,
        }

    def _verdict(
        self,
        claim: str,
        scored: Sequence[Mapping[str, Any]],
        *,
        include_unconfirmed: bool,
    ) -> tuple[str, float, list[str], list[str], list[str]]:
        claim_terms = sorted(_content_terms(claim))
        if not scored:
            return "ungrounded", 0.0, ["no_candidates", "insufficient_overlap"], [], claim_terms

        conflicts = [item for item in scored if item["conflict_signals"]]
        if conflicts:
            top = conflicts[0]
            matched = list(top["matched_terms"])
            missing = [term for term in claim_terms if term not in set(matched)]
            reasons = list(top["conflict_signals"])
            confidence = min(1.0, 0.55 + 0.4 * float(top["support_score"]))
            return "contradicted", confidence, reasons, matched, missing

        confirmed = [item for item in scored if item["confirmed"]]
        unconfirmed = [item for item in scored if not item["confirmed"]]
        best_confirmed = confirmed[0] if confirmed else None
        best_any = scored[0]

        def _strong(item: Mapping[str, Any]) -> bool:
            return (
                float(item["coverage"]) >= STRONG_COVERAGE
                or relevance(claim, str(item["summary"])) >= STRONG_RELEVANCE
            )

        def _partial(item: Mapping[str, Any]) -> bool:
            return (
                float(item["coverage"]) >= PARTIAL_COVERAGE
                or relevance(claim, str(item["summary"])) >= RELEVANCE_FLOOR
            )

        if best_confirmed is not None and _strong(best_confirmed):
            matched = list(best_confirmed["matched_terms"])
            missing = [term for term in claim_terms if term not in set(matched)]
            confidence = min(1.0, 0.70 + 0.30 * float(best_confirmed["coverage"]))
            return (
                "supported",
                confidence,
                ["strong_coverage", "confirmed_support"],
                matched,
                missing,
            )

        support_pool = confirmed if confirmed else (unconfirmed if include_unconfirmed else [])
        best_support = None
        for item in support_pool:
            if _partial(item) or _strong(item):
                best_support = item
                break
        if best_support is None and support_pool:
            best_support = support_pool[0] if _partial(support_pool[0]) else None

        if best_support is not None:
            matched = list(best_support["matched_terms"])
            missing = [term for term in claim_terms if term not in set(matched)]
            reasons = ["partial_coverage"]
            if not best_support["confirmed"]:
                reasons.append("unconfirmed_only")
            confidence = min(0.74, 0.35 + 0.35 * float(best_support["coverage"]))
            return "weakly_supported", confidence, reasons, matched, missing

        matched = list(best_any["matched_terms"]) if best_any["matched_terms"] else []
        missing = [term for term in claim_terms if term not in set(matched)]
        return "ungrounded", 0.0, ["insufficient_overlap"], matched, missing

    def _visible_memories(
        self,
        access: Access,
        *,
        now: float,
        include_unconfirmed: bool,
    ) -> list[dict[str, Any]]:
        rows = self._load_owner_rows(access.owner)
        visible: list[dict[str, Any]] = []
        for row in rows:
            if str(row["owner"]) != access.owner:
                continue
            if not _in_scope(access, row):
                continue
            hit = self.svc.get_memory(access, str(row["id"]), now=now)
            if hit is None or hit.summary is None:
                continue
            confirmed = bool(hit.permanent)
            if not include_unconfirmed and not confirmed:
                continue
            visible.append({
                "memory_id": str(row["id"]),
                "kind": str(row["kind"]),
                "summary": hit.summary,
                "confirmed": confirmed,
            })
        visible.sort(key=lambda item: str(item["memory_id"]))
        return visible

    def _load_owner_rows(self, owner: str) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return []
        try:
            if not _table_exists(conn, "memories"):
                return []
            rows = conn.execute(
                """SELECT id, owner, scope, scope_ref, session_project, kind, summary,
                          forgotten, started, observed, confirmed_at, expires, permanent
                   FROM memories
                   WHERE owner = ?
                   ORDER BY id
                   LIMIT ?""",
                (owner, MAX_SCAN_MEMORIES),
            ).fetchall()
        finally:
            conn.close()
        return [dict(row) for row in rows]

    def _load_memory_row(self, memory_id: str) -> dict[str, Any] | None:
        if not self.path.is_file():
            return None
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return None
        try:
            if not _table_exists(conn, "memories"):
                return None
            row = conn.execute(
                """SELECT id, owner, scope, scope_ref, session_project, kind, summary,
                          forgotten, started, observed, confirmed_at, expires, permanent
                   FROM memories WHERE id = ?""",
                (memory_id,),
            ).fetchone()
        finally:
            conn.close()
        return None if row is None else dict(row)

    def _evidence_metadata(self, memory_id: str) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return []
        try:
            if not _table_exists(conn, "attestations"):
                return []
            rows = conn.execute(
                """SELECT revision, observed, recorded
                   FROM attestations
                   WHERE memory_id = ?
                   ORDER BY recorded, revision""",
                (memory_id,),
            ).fetchall()
        finally:
            conn.close()
        return [
            {
                "type": "attestation",
                "revision": int(row["revision"]),
                "observed": float(row["observed"]),
                "recorded": float(row["recorded"]),
            }
            for row in rows
        ]

    def _graph_links(
        self,
        access: Access,
        memory_id: str,
        now: float,
    ) -> dict[str, Any]:
        empty = {
            "incoming_count": 0,
            "outgoing_count": 0,
            "links": [],
        }
        if not self.path.is_file():
            return empty
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return empty
        try:
            if not _table_exists(conn, GRAPH_TABLE):
                return empty
            rows = conn.execute(
                """SELECT src_id, dst_id, relation
                   FROM memory_links
                   WHERE owner = ? AND (src_id = ? OR dst_id = ?)
                   ORDER BY relation, src_id, dst_id""",
                (access.owner, memory_id, memory_id),
            ).fetchall()
        finally:
            conn.close()
        links: list[dict[str, str]] = []
        incoming = 0
        outgoing = 0
        seen: set[tuple[str, str, str]] = set()
        for row in rows:
            src = str(row["src_id"])
            dst = str(row["dst_id"])
            relation = str(row["relation"])
            outgoing_edge = src == memory_id
            neighbor = dst if outgoing_edge else src
            if neighbor == memory_id:
                continue
            hit = self.svc.get_memory(access, neighbor, now=now)
            if hit is None:
                continue
            direction = "out" if outgoing_edge else "in"
            key = (neighbor, relation, direction)
            if key in seen:
                continue
            seen.add(key)
            links.append({
                "memory_id": neighbor,
                "relation": relation,
                "direction": direction,
            })
            if outgoing_edge:
                outgoing += 1
            else:
                incoming += 1
        return {
            "incoming_count": incoming,
            "outgoing_count": outgoing,
            "links": links,
        }

    def _audit_event_count(self, owner: str, memory_id: str) -> int | None:
        if not self.path.is_file():
            return None
        try:
            conn = _connect_ro(self.path)
        except sqlite3.Error:
            return None
        try:
            if not _table_exists(conn, AUDIT_TABLE):
                return None
            row = conn.execute(
                """SELECT COUNT(*) AS n
                   FROM memory_audit_log
                   WHERE owner = ? AND target_id = ?""",
                (owner, memory_id),
            ).fetchone()
        finally:
            conn.close()
        return 0 if row is None else int(row["n"])


def ground_claim(
    service: MemoryService | str | Path,
    claim: str,
    access: Access,
    *,
    limit: int = DEFAULT_LIMIT,
    now: float | None = None,
    include_unconfirmed: bool = False,
) -> dict[str, Any]:
    """Ground one claim against Access-scoped active L1 memories."""
    return GroundingEngine(service).ground_claim(
        claim,
        access,
        limit=limit,
        now=now,
        include_unconfirmed=include_unconfirmed,
    )


def ground_claims(
    service: MemoryService | str | Path,
    *,
    claims: Sequence[str] | None = None,
    text: str | None = None,
    access: Access,
    limit: int = DEFAULT_LIMIT,
    now: float | None = None,
    include_unconfirmed: bool = False,
) -> dict[str, Any]:
    """Ground a claim list or multi-sentence text and return an aggregate summary."""
    return GroundingEngine(service).ground_claims(
        access,
        claims=claims,
        text=text,
        limit=limit,
        now=now,
        include_unconfirmed=include_unconfirmed,
    )


def memory_provenance(
    service: MemoryService | str | Path,
    memory_id: str,
    access: Access,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Return L1-safe provenance for one in-scope memory id."""
    return GroundingEngine(service).memory_provenance(memory_id, access, now=now)
