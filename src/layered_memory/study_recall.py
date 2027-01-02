"""StudyLedger active-recall quiz, confirmation gate, ticket reveal, and decay forecast."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import math
import re
import sqlite3
from contextlib import closing
from copy import copy
from pathlib import Path
from typing import Any, Iterable

from layered_memory.batch import _audit_connect
from layered_memory.service import DAY, Access, MemoryService, stamp
from layered_memory.study_schema import (
    DECAY_MILESTONE_DAYS,
    DEFAULT_PASS_THRESHOLD,
    REVIEW_INTERVAL_DAYS,
    _normalize_match_text,
    _review_concepts,
    _safe_prefix_hint,
)
from layered_memory.study_transaction import paired_reader, paired_transaction


def get_recall_quiz_impl(
    svc: MemoryService,
    sidecar_path: Path,
    access: Access,
    memory_id: str,
    *,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Return a spoiler-free pedagogical guardrail prompt (never leaks full summary)."""
    eff_now = stamp(now)
    with paired_reader(svc, sidecar_path) as conn:
        # Reuse MemoryService's visibility checks against this snapshot
        # without rebinding the shared service or opening a new reader.
        reader = copy(svc)
        reader._bound_db = conn
        reader._read_only = True
        live = reader.get_memory(access, memory_id, now=eff_now)
        if live is None:
            return None
        card_row = conn.execute(
            "SELECT * FROM study.study_cards WHERE owner = ? AND memory_id = ?",
            (access.owner, memory_id),
        ).fetchone()
        sched_row = conn.execute(
            "SELECT * FROM study.review_schedule WHERE owner = ? AND memory_id = ?",
            (access.owner, memory_id),
        ).fetchone()

    if card_row is None:
        return None

    concepts = _review_concepts(card_row, live.summary)
    hints = [
        f"要点 {i + 1}：{_safe_prefix_hint(c)}（{len(c)} 字/字符）"
        for i, c in enumerate(concepts[:4])
    ]
    sched = {
        "stage_index": int(sched_row["stage_index"]) if sched_row else 0,
        "next_review_at": float(sched_row["next_review_at"]) if sched_row else eff_now,
        "mastered": bool(sched_row["mastered"]) if sched_row else False,
        "attempt_count": int(sched_row["attempt_count"]) if sched_row else 0,
        "pass_count": int(sched_row["pass_count"]) if sched_row else 0,
        "last_passed": bool(sched_row["last_passed"]) if (sched_row and sched_row["last_passed"] is not None) else None,
    }
    return {
        "memory_id": memory_id,
        "version": live.version,
        "permanent": live.permanent,
        "course_id": str(card_row["course_id"]),
        "lecture_id": str(card_row["lecture_id"]),
        "canonical_key": str(card_row["canonical_key"]),
        "source_type": str(card_row["source_type"]),
        "source_ref": str(card_row["source_ref"]),
        "recall_prompt": str(card_row["raw_question"]),
        "concept_count": len(concepts),
        "hints": hints,
        "guardrail_active": True,
        "answer_hidden": True,
        "has_sensitive_reflection": bool(card_row["has_sensitive_reflection"]),
        "is_demo": bool(card_row["is_demo"]),
        "schedule": sched,
    }


def load_glossary_equiv_groups(
    conn: sqlite3.Connection,
    owner: str,
    course_id: str,
    *,
    attached: bool = True,
) -> list[list[tuple[str, str]]]:
    """Load owner/course bilingual synonym groups from study_terms if present."""
    schema_prefix = "study." if attached else ""
    exists = conn.execute(
        f"SELECT 1 FROM {schema_prefix}sqlite_master WHERE type = 'table' AND name = 'study_terms'",
    ).fetchone()
    if exists is None:
        return []
    rows = conn.execute(
        f"""SELECT term, aliases_json FROM {schema_prefix}study_terms
            WHERE owner = ? AND course_id IN (?, '__global__')""",
        (owner, course_id),
    ).fetchall()
    groups: list[list[tuple[str, str]]] = []
    for row in rows:
        entries: list[tuple[str, str]] = []
        seen: set[str] = set()
        raw_items: list[str] = [str(row["term"] or "")]
        try:
            aliases = json.loads(row["aliases_json"])
            if isinstance(aliases, list):
                raw_items.extend(str(a) for a in aliases)
        except (json.JSONDecodeError, TypeError, ValueError):
            pass
        for item in raw_items:
            display = item.strip()
            norm = _normalize_match_text(display)
            if not norm or norm in seen:
                continue
            seen.add(norm)
            entries.append((norm, display))
        if len(entries) >= 2:
            groups.append(entries)
    return groups


_SHORT_ASCII_ALNUM_ALIAS_RE = re.compile(r"^[a-z0-9]{2,4}$")


def _glossary_alias_matches(alt_norm: str, resp_norm: str, response_text: str) -> bool:
    """Match one glossary alias against a student response.

    Pure ASCII alphanumeric aliases of length 2..4 use word-boundary matching on
    the lowercased original response so whitespace still separates tokens after
    ``_normalize_match_text`` would otherwise glue them together. CJK and other
    non-ASCII aliases keep substring matching; 1-character aliases stay exact.
    """
    if not alt_norm:
        return False
    if len(alt_norm) < 2:
        return resp_norm == alt_norm
    if _SHORT_ASCII_ALNUM_ALIAS_RE.fullmatch(alt_norm):
        haystack = response_text.strip().lower()
        pattern = r"(?<![a-z0-9])" + re.escape(alt_norm) + r"(?![a-z0-9])"
        return re.search(pattern, haystack) is not None
    return alt_norm in resp_norm


def match_concept_with_glossary(
    concept: str,
    resp_norm: str,
    equiv_groups: list[list[tuple[str, str]]],
    *,
    response_text: str | None = None,
) -> tuple[bool, str | None]:
    """Return ``(matched, matched_alias_or_none)`` with course-scoped glossary equivalence."""
    c_norm = _normalize_match_text(concept)
    if not resp_norm or not c_norm:
        return False, None
    if c_norm in resp_norm:
        return True, None
    haystack_src = response_text if response_text is not None else resp_norm
    for group in equiv_groups:
        if not any(norm == c_norm for norm, _ in group):
            continue
        for alt_norm, alt_display in group:
            if alt_norm == c_norm:
                continue
            if _glossary_alias_matches(alt_norm, resp_norm, haystack_src):
                return True, alt_display
    return False, None


def submit_recall_attempt_impl(
    svc: MemoryService,
    sidecar_path: Path,
    access: Access,
    memory_id: str,
    response_text: str,
    *,
    now: float | None = None,
    auto_confirm: bool = False,
    version: int | None = None,
    pass_threshold: float = DEFAULT_PASS_THRESHOLD,
) -> dict[str, Any]:
    """Grade a recall attempt deterministically, update 1d/3d/7d schedule, then reveal."""
    if isinstance(pass_threshold, bool):
        raise ValueError("pass_threshold must be a finite number between 0.0 and 1.0")
    thr = float(pass_threshold)
    if not math.isfinite(thr) or thr < 0.0 or thr > 1.0:
        raise ValueError(f"pass_threshold must be within [0.0, 1.0]; got {pass_threshold!r}")
    eff_now = stamp(now)
    with paired_transaction(svc, sidecar_path) as (tx, conn):
        live = tx.get_memory(access, memory_id, now=eff_now)
        if live is None:
            raise ValueError(f"Memory {memory_id!r} is not live for this access")

        if version is not None and (isinstance(version, bool) or version != live.version):
            raise ValueError("Quiz version changed. Restart the quiz before submitting.")
        card_row = conn.execute(
            "SELECT * FROM study.study_cards WHERE owner = ? AND memory_id = ?",
            (access.owner, memory_id),
        ).fetchone()
        sched_row = conn.execute(
            "SELECT * FROM study.review_schedule WHERE owner = ? AND memory_id = ?",
            (access.owner, memory_id),
        ).fetchone()

        if card_row is None:
            raise ValueError(f"Study card not found for memory {memory_id!r}")

        concepts = _review_concepts(card_row, live.summary)
        equiv_groups = load_glossary_equiv_groups(
            conn, access.owner, str(card_row["course_id"]), attached=True
        )
        resp_norm = _normalize_match_text(response_text)
        matched: list[str] = []
        missing: list[str] = []
        glossary_matches: list[dict[str, str]] = []
        for c in concepts:
            is_hit, alias_used = match_concept_with_glossary(
                c, resp_norm, equiv_groups, response_text=response_text
            )
            if is_hit:
                matched.append(c)
                if alias_used is not None:
                    glossary_matches.append({"concept": c, "matched_alias": alias_used})
            else:
                missing.append(c)
        if not concepts:
            score = 1.0 if resp_norm else 0.0
        else:
            score = len(matched) / len(concepts)
        passed = score >= float(pass_threshold)

        cur_stage = int(sched_row["stage_index"]) if sched_row else 0
        attempts = (int(sched_row["attempt_count"]) if sched_row else 0) + 1
        passes = (int(sched_row["pass_count"]) if sched_row else 0) + (1 if passed else 0)
        mastered = bool(sched_row["mastered"]) if sched_row else False

        if passed:
            next_stage = min(len(REVIEW_INTERVAL_DAYS) - 1, cur_stage + 1)
            if cur_stage >= len(REVIEW_INTERVAL_DAYS) - 1:
                mastered = True
            next_review_at = eff_now + REVIEW_INTERVAL_DAYS[next_stage] * DAY
        else:
            next_stage = cur_stage
            next_review_at = eff_now + REVIEW_INTERVAL_DAYS[0] * DAY

        conn.execute(
            """INSERT INTO study.review_attempts (
                   owner, memory_id, memory_version, response_text, score, passed,
                   matched_concepts_json, missing_concepts_json, grader, created_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                access.owner,
                memory_id,
                live.version,
                response_text,
                round(score, 4),
                1 if passed else 0,
                json.dumps(matched, ensure_ascii=False),
                json.dumps(missing, ensure_ascii=False),
                "deterministic_concept_coverage",
                eff_now,
            ),
        )
        conn.execute(
            """INSERT INTO study.review_schedule (
                   memory_id, owner, course_id, stage_index, next_review_at,
                   last_attempt_at, last_passed, last_score, mastered, attempt_count, pass_count
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(memory_id) DO UPDATE SET
                   stage_index = excluded.stage_index,
                   next_review_at = excluded.next_review_at,
                   last_attempt_at = excluded.last_attempt_at,
                   last_passed = excluded.last_passed,
                   last_score = excluded.last_score,
                   mastered = excluded.mastered,
                   attempt_count = excluded.attempt_count,
                   pass_count = excluded.pass_count""",
            (
                memory_id,
                access.owner,
                str(card_row["course_id"]),
                next_stage,
                next_review_at,
                eff_now,
                1 if passed else 0,
                round(score, 4),
                1 if mastered else 0,
                attempts,
                passes,
            ),
        )

        confirmed = False
        new_version = live.version
        blocked_reason: str | None = None
        if auto_confirm:
            if passed:
                v = tx.confirm_memory(
                    access,
                    memory_id,
                    live.version,
                    include_summary=True,
                    now=eff_now,
                )
                if v is not None:
                    confirmed = True
                    new_version = int(v)
                else:
                    blocked_reason = "confirm_rejected_by_service"
            else:
                blocked_reason = "recall_check_not_passed"

    return {
        "memory_id": memory_id,
        "score": round(score, 4),
        "pass_threshold": float(pass_threshold),
        "passed": passed,
        "grader": "deterministic_concept_coverage",
        "matched_concepts": matched,
        "missing_concepts": missing,
        "glossary_matches": glossary_matches,
        "verified_summary": live.summary,
        "summary_redacted_l1": live.level == "L1" and live.summary is None,
        "version": new_version,
        "confirmed": confirmed,
        "confirm_blocked_reason": blocked_reason,
        "schedule": {
            "stage_index": next_stage,
            "next_interval_days": REVIEW_INTERVAL_DAYS[next_stage] if passed else REVIEW_INTERVAL_DAYS[0],
            "next_review_at": next_review_at,
            "mastered": mastered,
            "attempt_count": attempts,
            "pass_count": passes,
        },
    }


def confirm_after_recall_impl(
    svc: MemoryService,
    sidecar_path: Path,
    access: Access,
    memory_id: str,
    version: int,
    *,
    field_keys: Iterable[str] = (),
    now: float | None = None,
    force_unverified: bool = False,
) -> dict[str, Any]:
    """Confirm a memory as permanent only after a passing recall check (unless forced)."""
    eff_now = stamp(now)
    with paired_transaction(svc, sidecar_path) as (tx, conn):
        passed_row = conn.execute(
            """SELECT id FROM study.review_attempts
               WHERE owner = ? AND memory_id = ? AND memory_version = ? AND passed = 1
               LIMIT 1""",
            (access.owner, memory_id, int(version)),
        ).fetchone()

        has_passed = passed_row is not None
        if not has_passed and not force_unverified:
            return {
                "confirmed": False,
                "memory_id": memory_id,
                "version": None,
                "recall_verified": False,
                "confirm_blocked_reason": "recall_check_not_passed",
            }
        new_v = tx.confirm_memory(
            access,
            memory_id,
            int(version),
            include_summary=True,
            field_keys=tuple(field_keys),
            now=eff_now,
        )
    return {
        "confirmed": new_v is not None,
        "memory_id": memory_id,
        "version": int(new_v) if new_v is not None else None,
        "recall_verified": has_passed,
        "forced": bool(force_unverified and not has_passed),
        "confirm_blocked_reason": None if new_v is not None else "confirm_rejected_by_service",
    }


def reveal_reflection_ticket_impl(
    svc: MemoryService,
    access: Access,
    memory_id: str,
    version: int,
    *,
    query: str = "",
    field_keys: Iterable[str] = ("reflection",),
    now: float | None = None,
) -> dict[str, Any]:
    """Issue an in-process 5s monotonic ticket and open sensitive reflection fields."""
    eff_now = stamp(now)
    keys = [str(k) for k in field_keys if str(k).strip()]
    if not keys:
        return {"issued": False, "reason": "no_field_keys", "values": {}}

    live = svc.get_memory(access, memory_id, now=eff_now)
    if live is None:
        return {"issued": False, "reason": "memory_not_live", "values": {}}
    eff_query = query.strip() or (live.summary or "")
    try:
        catalogued = svc.field_catalog(
            access,
            eff_query,
            memory_id,
            int(version),
            max_depth=10,
            now=eff_now,
        )
    except PermissionError as exc:
        return {"issued": False, "reason": f"permission_denied:{exc}", "values": {}}

    if catalogued is None:
        return {"issued": False, "reason": "catalog_unavailable", "values": {}}

    _search, token = catalogued
    expires_in = 5.0
    values = svc.open_details(access, token, keys, now=eff_now)
    if values is None:
        return {
            "issued": True,
            "opened": False,
            "reason": "ticket_open_failed",
            "expires_in_seconds": expires_in,
            "values": {},
        }
    return {
        "issued": True,
        "opened": True,
        "expires_in_seconds": expires_in,
        "token_ttl_note": "5-second monotonic in-process ticket; expires automatically",
        "available_keys": list(values.keys()),
        "values": dict(values),
    }


def forecast_decay_on(db: sqlite3.Connection, access: Access, eff_now: float) -> list[dict[str, Any]]:
    """Read-only forecast against MemoryService's 30/45/60/75/90d decay ladder."""
    if access.project:
        rows = db.execute(
            """SELECT * FROM main.memories
               WHERE owner = ? AND forgotten = 0
                 AND ((scope = 'project' AND scope_ref = ?) OR scope = 'user')
               ORDER BY started ASC, id ASC""",
            (access.owner, access.project),
        ).fetchall()
    else:
        rows = db.execute(
            """SELECT * FROM main.memories
               WHERE owner = ? AND forgotten = 0 AND scope = 'user'
               ORDER BY started ASC, id ASC""",
            (access.owner,),
        ).fetchall()
    mids = [str(r["id"]) for r in rows]
    non_perm_counts: dict[str, int] = {}
    for start in range(0, len(mids), 500):
        chunk = mids[start : start + 500]
        placeholders = ",".join("?" for _ in chunk)
        for f_row in db.execute(
            f"""SELECT memory_id, COUNT(*) AS cnt FROM main.fields
                WHERE memory_id IN ({placeholders}) AND deleted IS NULL AND permanent = 0
                GROUP BY memory_id""",
            chunk,
        ).fetchall():
            non_perm_counts[str(f_row["memory_id"])] = int(f_row["cnt"])
    out: list[dict[str, Any]] = []
    for r in rows:
        mid = str(r["id"])
        started = float(r["started"])
        age_days = max(0.0, (eff_now - started) / DAY)
        next_m: int | None = None
        for mark in DECAY_MILESTONE_DAYS:
            if age_days < mark:
                next_m = mark
                break
        non_perm_fields = non_perm_counts.get(mid, 0)
        perm = bool(r["permanent"])
        summary_live = bool(r["summary"])
        status = "permanent_pinned" if perm else ("summary_cleared" if not summary_live else "aging")
        out.append({
            "memory_id": mid,
            "scope": str(r["scope"]),
            "canonical_key": str(r["canonical_key"] or r["fact_key"] or ""),
            "summary_preview": (str(r["summary"])[:48] if r["summary"] else None),
            "age_days": round(age_days, 1),
            "next_milestone_day": next_m,
            "days_until_next": round(next_m - age_days, 1) if next_m is not None else None,
            "non_permanent_fields": non_perm_fields,
            "permanent": perm,
            "status": status,
            "forecast_only": True,
        })
    return out


def forecast_decay_impl(
    svc: MemoryService,
    access: Access,
    *,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Open a read-only transaction on the primary DB and forecast decay."""
    eff_now = stamp(now)
    with closing(_audit_connect(svc.path)) as db:
        db.execute("BEGIN")
        return forecast_decay_on(db, access, eff_now)


def _table_exists(db: sqlite3.Connection, schema_prefix: str, table_name: str) -> bool:
    row = db.execute(
        f"SELECT 1 FROM {schema_prefix}sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def get_study_analytics(
    conn: sqlite3.Connection,
    owner: str,
    course_id: str,
    eff_now: float,
    *,
    days: int = 84,
) -> dict[str, Any]:
    """Strictly read-only study activity, streak, weak-concept, and lecture analytics.

    Works on either a ``paired_reader`` connection (with ``study`` attached) or
    a standalone sidecar connection. Never reads ``response_text`` or
    ``reflection``, and never mutates the database.
    """
    if isinstance(days, bool) or type(days) is not int or days < 7 or days > 365:
        raise ValueError(f"days must be an integer within [7, 365]; got {days!r}")
    if isinstance(eff_now, bool) or not isinstance(eff_now, (int, float)) or not math.isfinite(float(eff_now)):
        raise ValueError("eff_now must be a finite number")
    now_ts = float(eff_now)
    today_day = int(math.floor(now_ts / DAY))
    start_day = today_day - (days - 1)

    attached = any(row[1] == "study" for row in conn.execute("PRAGMA database_list").fetchall())
    p = "study." if attached else ""
    has_cards = _table_exists(conn, p, "study_cards")
    has_sched = _table_exists(conn, p, "review_schedule")
    has_attempts = _table_exists(conn, p, "review_attempts")

    day_buckets: dict[int, list[int]] = {
        offset: [0, 0] for offset in range(-(days - 1), 1)
    }
    weak_counts: dict[str, int] = {}
    weak_samples: dict[str, tuple[str, str]] = {}
    lecture_stats: dict[str, list[int]] = {}
    total_attempts = 0
    passed_attempts = 0

    if has_cards:
        card_rows = conn.execute(
            f"""SELECT memory_id, lecture_id, canonical_key
                FROM {p}study_cards
                WHERE owner = ? AND course_id = ? AND forgotten = 0 AND text_erased = 0""",
            (owner, course_id),
        ).fetchall()
        card_ids = [str(r["memory_id"]) for r in card_rows]

        mem_map: dict[str, tuple[bool, bool, bool]] = {}
        if attached and card_ids and _table_exists(conn, "main.", "memories"):
            for start in range(0, len(card_ids), 500):
                chunk = card_ids[start : start + 500]
                placeholders = ",".join("?" for _ in chunk)
                for mrow in conn.execute(
                    f"""SELECT id, permanent, forgotten, summary FROM main.memories
                        WHERE owner = ? AND id IN ({placeholders})""",
                    (owner, *chunk),
                ).fetchall():
                    mem_map[str(mrow["id"])] = (
                        bool(mrow["permanent"]),
                        bool(mrow["forgotten"]),
                        bool(mrow["summary"]),
                    )

        sched_map: dict[str, float] = {}
        if has_sched and card_ids:
            for start in range(0, len(card_ids), 500):
                chunk = card_ids[start : start + 500]
                placeholders = ",".join("?" for _ in chunk)
                for srow in conn.execute(
                    f"""SELECT memory_id, next_review_at FROM {p}review_schedule
                        WHERE owner = ? AND course_id = ? AND memory_id IN ({placeholders})""",
                    (owner, course_id, *chunk),
                ).fetchall():
                    sched_map[str(srow["memory_id"])] = float(srow["next_review_at"])

        live_card_ck: dict[str, str] = {}
        for crow in card_rows:
            mid = str(crow["memory_id"])
            if attached and mem_map:
                m_info = mem_map.get(mid)
                if m_info is None or m_info[1]:
                    continue
                is_perm, _is_fgt, has_summary = m_info
            elif attached:
                continue
            else:
                is_perm = False
                has_summary = True
            live_card_ck[mid] = str(crow["canonical_key"] or "")
            lec = str(crow["lecture_id"] or "").strip() or "-"
            bucket = lecture_stats.setdefault(lec, [0, 0, 0])
            bucket[0] += 1
            if is_perm:
                bucket[1] += 1
            next_due = sched_map.get(mid)
            if has_summary and next_due is not None and next_due <= now_ts:
                bucket[2] += 1

        if has_attempts and live_card_ck:
            attempt_rows = conn.execute(
                f"""SELECT a.memory_id, a.passed, a.missing_concepts_json, a.created_at
                    FROM {p}review_attempts a
                    JOIN {p}study_cards c
                      ON c.owner = a.owner AND c.memory_id = a.memory_id
                    WHERE a.owner = ? AND c.course_id = ?
                      AND c.forgotten = 0 AND c.text_erased = 0
                    ORDER BY a.id DESC""",
                (owner, course_id),
            ).fetchall()
            for arow in attempt_rows:
                mid = str(arow["memory_id"])
                if mid not in live_card_ck:
                    continue
                att_day = int(math.floor(float(arow["created_at"]) / DAY))
                if att_day < start_day or att_day > today_day:
                    continue
                offset = att_day - today_day
                passed = bool(arow["passed"])
                day_buckets[offset][0] += 1
                total_attempts += 1
                if passed:
                    day_buckets[offset][1] += 1
                    passed_attempts += 1
                try:
                    missing_raw = json.loads(arow["missing_concepts_json"])
                except (json.JSONDecodeError, TypeError, ValueError):
                    missing_raw = []
                if isinstance(missing_raw, list):
                    for item in missing_raw:
                        concept = str(item).strip()
                        if not concept:
                            continue
                        weak_counts[concept] = weak_counts.get(concept, 0) + 1
                        if concept not in weak_samples:
                            weak_samples[concept] = (mid, live_card_ck[mid])

    daily_counts = [
        {
            "day_offset": offset,
            "day_label": f"D+{today_day + offset}",
            "attempts": day_buckets[offset][0],
            "passed": day_buckets[offset][1],
        }
        for offset in range(-(days - 1), 1)
    ]

    streak_days = 0
    for offset in range(0, -days, -1):
        if day_buckets[offset][0] > 0:
            streak_days += 1
        else:
            break

    weak_concepts = [
        {
            "concept": concept,
            "miss_count": count,
            "sample_memory_id": weak_samples[concept][0],
            "sample_canonical_key": weak_samples[concept][1],
        }
        for concept, count in sorted(weak_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    ]

    lecture_breakdown = [
        {
            "lecture_id": lec,
            "total": vals[0],
            "permanent": vals[1],
            "due": vals[2],
        }
        for lec, vals in sorted(lecture_stats.items(), key=lambda kv: kv[0])
    ]

    return {
        "course_id": course_id,
        "days": days,
        "streak_days": streak_days,
        "total_attempts": total_attempts,
        "passed_attempts": passed_attempts,
        "pass_rate": round(passed_attempts / total_attempts, 4) if total_attempts > 0 else None,
        "daily_counts": daily_counts,
        "weak_concepts": weak_concepts,
        "lecture_breakdown": lecture_breakdown,
    }
