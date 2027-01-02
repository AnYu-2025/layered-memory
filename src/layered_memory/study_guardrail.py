"""StudyLedger pedagogical guardrail, dual-column correction, and errata module.

StudyLedger stores its capture index, corrections, 1d/3d/7d review schedule,
and recall attempts in a separate SQLite sidecar. Paired operations attach
the sidecar to a MemoryService transaction and maintain matching commit
markers in both databases.

Design grounding (documented in the Plan B StudyLedger proposal):
- Roediger & Karpicke (2006): active retrieval practice before pinning permanent.
- Murre & Dros (2015): staged lifecycle reminder separation (1d/3d/7d vs 30-90d).
- Bastani et al. (PNAS): pedagogical guardrail hints before revealing full answer.
- Xu et al. (2024, arXiv:2403.08319): deterministic evidence-based conflict resolution.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import sqlite3
from contextlib import closing, nullcontext
from pathlib import Path
from typing import Any, Iterable

from layered_memory.batch import _audit_connect
from layered_memory.service import DAY, Access, Detail, Draft, MemoryService, stamp
from layered_memory.study_glossary import (
    StudyGlossary,
    _clean_concepts,
    _fallback_concepts_from_summary,
    default_sidecar_path,
)
from layered_memory.study_prefs import (
    DEFAULT_USER_PREFS,
    VALID_DENSITIES,
    VALID_FONT_SCALES,
    VALID_PREF_SOURCE_TYPES,
    VALID_THEMES,
    _CTRL_CHAR_RE,
    clear_preferences,
    load_preferences,
    save_preferences,
    validate_user_prefs,
)
from layered_memory.study_recall import (
    confirm_after_recall_impl,
    forecast_decay_impl,
    forecast_decay_on,
    get_recall_quiz_impl,
    get_study_analytics as get_study_analytics_impl,
    reveal_reflection_ticket_impl,
    submit_recall_attempt_impl,
)
from layered_memory.study_schema import (
    DECAY_MILESTONE_DAYS,
    DEFAULT_PASS_THRESHOLD,
    MAX_THUMBNAIL_DATA_URL_LEN,
    REVIEW_INTERVAL_DAYS,
    _STUDY_SCHEMA,
    _course_key,
    _normalize_match_text,
    _review_concepts,
    _safe_prefix_hint,
    init_study_db,
    validate_thumbnail_data_url,
)
from layered_memory.study_transaction import PairMismatch, generation, paired_reader, paired_transaction

__all__ = [
    "DECAY_MILESTONE_DAYS",
    "DEFAULT_PASS_THRESHOLD",
    "DEFAULT_USER_PREFS",
    "MAX_THUMBNAIL_DATA_URL_LEN",
    "REVIEW_INTERVAL_DAYS",
    "StudyLedgerService",
    "VALID_DENSITIES",
    "VALID_FONT_SCALES",
    "VALID_PREF_SOURCE_TYPES",
    "VALID_THEMES",
    "_CTRL_CHAR_RE",
    "_STUDY_SCHEMA",
    "_course_key",
    "_normalize_match_text",
    "_review_concepts",
    "_safe_prefix_hint",
    "validate_thumbnail_data_url",
    "validate_user_prefs",
]


class StudyLedgerService:
    """High-level StudyLedger learning workflow coordinator."""

    def __init__(
        self,
        memory_service: MemoryService,
        sidecar_path: Path | str | None = None,
    ) -> None:
        self.svc = memory_service
        self.sidecar_path = Path(sidecar_path) if sidecar_path is not None else default_sidecar_path(memory_service.path)
        if self.sidecar_path.exists() and self.sidecar_path.samefile(memory_service.path):
            raise ValueError("StudyLedger needs a separate sidecar database")
        if not self.sidecar_path.exists():
            # A missing file after a paired commit must not silently become
            # a new empty ledger, e.g. after restoring a primary-only snapshot.
            with self.svc._transaction() as primary:
                if generation(primary) is not None and not self.sidecar_path.exists():
                    raise PairMismatch("Paired StudyLedger file missing. Restore both files or check the path.")
        self.sidecar_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self.glossary = StudyGlossary(self.sidecar_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.sidecar_path), timeout=10.0)
        conn.execute("PRAGMA busy_timeout = 10000;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            init_study_db(conn, self._read_memory_rows)
        finally:
            conn.close()

    @staticmethod
    def _read_memory_row(db: sqlite3.Connection, owner: str, memory_id: str) -> sqlite3.Row | None:
        return db.execute(
            "SELECT * FROM main.memories WHERE owner = ? AND id = ?",
            (owner, memory_id),
        ).fetchone()

    def _read_memory_rows(
        self, owner: str, memory_ids: Iterable[str], *, conn: sqlite3.Connection | None = None
    ) -> dict[str, sqlite3.Row]:
        ids = list(dict.fromkeys(str(m) for m in memory_ids if m))
        if not ids:
            return {}
        out: dict[str, sqlite3.Row] = {}
        with (nullcontext(conn) if conn is not None else closing(_audit_connect(self.svc.path))) as db:
            for start in range(0, len(ids), 500):
                chunk = ids[start : start + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = db.execute(
                    f"SELECT * FROM main.memories WHERE owner = ? AND id IN ({placeholders})",
                    (owner, *chunk),
                ).fetchall()
                for row in rows:
                    out[str(row["id"])] = row
        return out

    @staticmethod
    def _read_field_meta(
        db: sqlite3.Connection, owner: str, memory_id: str, key: str
    ) -> tuple[str | None, str | None]:
        row = db.execute(
            """SELECT f.value, f.permission FROM main.fields f
               JOIN main.memories m ON m.id = f.memory_id
               WHERE m.owner = ? AND f.memory_id = ? AND f.key = ? AND f.deleted IS NULL""",
            (owner, memory_id, key),
        ).fetchone()
        if row is None:
            return None, None
        return row["value"], row["permission"]

    def get_preferences(self, owner: str) -> dict[str, Any]:
        """Return persisted non-sensitive UI/study preferences merged onto defaults."""
        conn = self._connect()
        try:
            return load_preferences(conn, owner)
        finally:
            conn.close()

    def update_preferences(
        self,
        owner: str,
        patch: dict[str, Any],
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Validate and persist a partial user preference update in the sidecar DB."""
        eff_now = stamp(now)
        conn = self._connect()
        try:
            updated = validate_user_prefs(patch, base=load_preferences(conn, owner))
            return save_preferences(conn, owner, updated, eff_now)
        finally:
            conn.close()

    def reset_preferences(self, owner: str, *, now: float | None = None) -> dict[str, Any]:
        """Reset an owner's persisted preferences back to defaults."""
        eff_now = stamp(now)
        conn = self._connect()
        try:
            return clear_preferences(conn, owner, eff_now)
        finally:
            conn.close()

    def _build_card_dict(
        self,
        row: sqlite3.Row,
        *,
        mem_row: sqlite3.Row | None = None,
        sched_row: sqlite3.Row | None = None,
    ) -> dict[str, Any]:
        concepts = _review_concepts(row, mem_row["summary"] if mem_row is not None else None)
        erased = bool(row["text_erased"])
        raw_thumb = str(row["thumbnail_data_url"] or "") if "thumbnail_data_url" in row.keys() else ""
        thumb_url = "" if erased else raw_thumb
        out: dict[str, Any] = {
            "memory_id": str(row["memory_id"]),
            "owner": str(row["owner"]),
            "session": str(row["session"]),
            "project": row["project"],
            "course_id": str(row["course_id"]),
            "lecture_id": str(row["lecture_id"]),
            "canonical_key": str(row["canonical_key"]),
            "point_id": int(row["point_id"]),
            "source_key": str(row["source_key"]),
            "source_type": str(row["source_type"]),
            "source_ref": str(row["source_ref"]),
            "raw_question": str(row["raw_question"]),
            "raw_answer": str(row["raw_answer"]),
            "thumbnail_data_url": thumb_url,
            "has_thumbnail": bool(thumb_url),
            "key_concepts": concepts,
            "concepts_auto": bool(row["concepts_auto"]),
            "has_sensitive_reflection": bool(row["has_sensitive_reflection"]),
            "is_demo": bool(row["is_demo"]),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
            "forgotten": bool(row["forgotten"]),
            "text_erased": erased,
        }
        if mem_row is not None:
            out["summary"] = mem_row["summary"]
            out["version"] = int(mem_row["version"])
            out["revision"] = int(mem_row["revision"])
            out["summary_revision"] = int(mem_row["summary_revision"])
            out["permanent"] = bool(mem_row["permanent"])
            out["started"] = float(mem_row["started"])
            out["observed"] = float(mem_row["observed"]) if mem_row["observed"] is not None else None
            out["memory_forgotten"] = bool(mem_row["forgotten"])
            out["forgotten"] = bool(row["forgotten"]) or bool(mem_row["forgotten"])
        if sched_row is not None:
            out["schedule"] = {
                "stage_index": int(sched_row["stage_index"]),
                "next_review_at": float(sched_row["next_review_at"]),
                "last_attempt_at": float(sched_row["last_attempt_at"]) if sched_row["last_attempt_at"] is not None else None,
                "last_passed": bool(sched_row["last_passed"]) if sched_row["last_passed"] is not None else None,
                "last_score": float(sched_row["last_score"]) if sched_row["last_score"] is not None else None,
                "mastered": bool(sched_row["mastered"]),
                "attempt_count": int(sched_row["attempt_count"]),
                "pass_count": int(sched_row["pass_count"]),
            }
        return out

    def capture_note(
        self,
        access: Access,
        *,
        question: str,
        raw_transcript: str,
        source_key: str,
        summary: str,
        canonical_key: str,
        source_type: str = "ocr_board",
        source_ref: str = "",
        key_concepts: Iterable[str] = (),
        details: Iterable[Detail] = (),
        reflection: str | None = None,
        reflection_permission: str | None = "memory:read_pinned",
        thumbnail_data_url: str | None = None,
        observed_at: float | None = None,
        expires_at: float | None = None,
        now: float | None = None,
        is_demo: bool = False,
    ) -> dict[str, Any]:
        """Record raw OCR/ASR observation point + draft consolidated study card."""
        clean_thumb = validate_thumbnail_data_url(thumbnail_data_url)
        eff_now = stamp(now)
        detail_list = list(details)
        has_reflection = bool(reflection and reflection.strip())
        if has_reflection and reflection is not None:
            if reflection_permission is not None and reflection_permission not in access.permissions:
                raise PermissionError(
                    f"Missing required permission {reflection_permission!r} to store sensitive reflection"
                )
            detail_list.append(
                Detail(
                    key="reflection",
                    label="个人反思与易错自评（敏感）",
                    value=reflection.strip(),
                    depth=3,
                    permission=reflection_permission,
                )
            )

        with paired_transaction(self.svc, self.sidecar_path) as (tx, conn):
            return self._capture_note(
                tx, conn, access,
                question=question,
                raw_transcript=raw_transcript,
                source_key=source_key,
                summary=summary,
                canonical_key=canonical_key,
                source_type=source_type,
                source_ref=source_ref,
                key_concepts=key_concepts,
                details=detail_list,
                has_reflection=has_reflection,
                thumbnail_data_url=clean_thumb,
                observed_at=observed_at,
                expires_at=expires_at,
                now=eff_now,
                is_demo=is_demo,
            )

    @staticmethod
    def _capture_note(
        tx: MemoryService,
        conn: sqlite3.Connection,
        access: Access,
        *,
        question: str,
        raw_transcript: str,
        source_key: str,
        summary: str,
        canonical_key: str,
        source_type: str,
        source_ref: str,
        key_concepts: Iterable[str],
        details: Iterable[Detail],
        observed_at: float | None,
        now: float,
        is_demo: bool,
        has_reflection: bool = False,
        thumbnail_data_url: str | None = None,
        expires_at: float | None = None,
    ) -> dict[str, Any]:
        clean_thumb = validate_thumbnail_data_url(thumbnail_data_url)
        canonical_key = str(canonical_key).strip()
        question = str(question).strip()
        summary = str(summary).strip()
        source_key = str(source_key).strip()
        if not canonical_key:
            raise ValueError("canonical_key must not be empty")
        if not question:
            raise ValueError("question must not be empty")
        if not summary:
            raise ValueError("summary must not be empty")
        supplied = _clean_concepts(key_concepts)
        point_id = tx.record_point(
            access,
            question,
            raw_transcript,
            source_key=source_key,
            now=now,
        )
        scope = "project" if access.project else "user"
        draft = Draft(
            summary=summary,
            fact_key=canonical_key,
            scope=scope,
            kind="fact",
            canonical_key=canonical_key,
            expires_at=expires_at,
            details=tuple(details),
            observed_at=observed_at if observed_at is not None else now,
        )
        adm = tx.consolidate(access, point_id, draft, admission_score=1.0, now=now)
        if adm.memory_id is None or adm.version is None:
            raise RuntimeError(f"Consolidation rejected note: status={adm.status}")

        concepts = supplied or _fallback_concepts_from_summary(summary)
        cid = _course_key(access.project)
        next_due = now + REVIEW_INTERVAL_DAYS[0] * DAY
        deduplicated = False
        existing = conn.execute(
            "SELECT memory_id FROM study.study_cards WHERE owner = ? AND memory_id = ?",
            (access.owner, adm.memory_id),
        ).fetchone()
        if existing is not None:
            deduplicated = True
            conn.execute(
                "UPDATE study.study_cards SET updated_at = ? WHERE owner = ? AND memory_id = ?",
                (now, access.owner, adm.memory_id),
            )
        else:
            conn.execute(
                """INSERT INTO study.study_cards (
                       memory_id, owner, session, project, course_id, lecture_id,
                       canonical_key, point_id, source_key, source_type, source_ref,
                       raw_question, raw_answer, thumbnail_data_url, key_concepts_json,
                       concepts_auto, has_sensitive_reflection, is_demo, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    adm.memory_id,
                    access.owner,
                    access.session,
                    access.project,
                    cid,
                    access.session,
                    canonical_key,
                    point_id,
                    source_key,
                    source_type,
                    source_ref,
                    question,
                    raw_transcript,
                    clean_thumb,
                    json.dumps(concepts, ensure_ascii=False),
                    int(not supplied),
                    1 if has_reflection else 0,
                    1 if is_demo else 0,
                    now,
                    now,
                ),
            )
        conn.execute(
            """INSERT INTO study.review_schedule (
                   memory_id, owner, course_id, stage_index, next_review_at
               ) VALUES (?, ?, ?, 0, ?) ON CONFLICT(memory_id) DO NOTHING""",
            (adm.memory_id, access.owner, cid, next_due),
        )
        # Triggers can silently skip inserts. A retry may reuse an existing
        # schedule only if both rows belong to this memory, owner and course.
        pair = conn.execute(
            """SELECT r.next_review_at FROM study.study_cards c
               JOIN study.review_schedule r USING (memory_id, owner, course_id)
               WHERE c.memory_id = ? AND c.owner = ? AND c.course_id = ?""",
            (adm.memory_id, access.owner, cid),
        ).fetchone()
        if pair is None:
            raise sqlite3.IntegrityError("missing or mismatched study card and schedule")

        return {
            "memory_id": adm.memory_id,
            "version": adm.version,
            "point_id": point_id,
            "status": adm.status,
            "deduplicated": deduplicated,
            "course_id": cid,
            "lecture_id": access.session,
            "canonical_key": canonical_key,
            "key_concepts": concepts,
            "has_sensitive_reflection": has_reflection,
            "has_thumbnail": bool(clean_thumb),
            "next_review_at": float(pair["next_review_at"]),
            "is_demo": is_demo,
        }

    def correct_note(
        self,
        access: Access,
        memory_id: str,
        version: int,
        *,
        new_summary: str | None = None,
        key_concepts: Iterable[str] | None = None,
        detail_updates: dict[str, str] | None = None,
        reason: str = "",
        observed_at: float | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Correct a card and restart its schedule without discarding attempt history.

        With a changed summary, omit key_concepts to preserve the current mode,
        pass a nonempty list to customize grading, or [] to restore extraction.
        """
        supplied = _clean_concepts(key_concepts) if key_concepts is not None else None
        if supplied is not None and new_summary is None:
            raise ValueError("key_concepts requires a summary correction")
        eff_now = stamp(now)
        with paired_transaction(self.svc, self.sidecar_path) as (tx, conn):
            before_mem = self._read_memory_row(conn, access.owner, memory_id)
            if before_mem is None:
                return {"updated": False, "memory_id": memory_id, "version": None, "reason": "memory_not_found"}

            cur_ver = int(version)
            logs_to_write: list[tuple[Any, ...]] = []
            updated_any = False
            summary_changed = False

            if new_summary is not None:
                old_summary = str(before_mem["summary"] or "")
                new_v = tx.correct_summary(
                    access,
                    memory_id,
                    cur_ver,
                    new_summary,
                    observed_at=observed_at,
                    now=eff_now,
                )
                if new_v is None:
                    return {
                        "updated": False,
                        "memory_id": memory_id,
                        "version": None,
                        "reason": "correct_summary_rejected",
                    }
                if int(new_v) != cur_ver:
                    summary_changed = True
                    updated_any = True
                    redact_summary = bool(before_mem["permission"])
                    logs_to_write.append((
                        access.owner,
                        memory_id,
                        cur_ver,
                        int(new_v),
                        "summary",
                        "[redacted]" if redact_summary else old_summary,
                        "[redacted]" if redact_summary else new_summary.strip(),
                        reason.strip(),
                        1 if observed_at is None else 0,
                        eff_now,
                    ))
                cur_ver = int(new_v)

            partial_error: str | None = None
            if detail_updates:
                for key, value in detail_updates.items():
                    old_raw, field_perm = self._read_field_meta(conn, access.owner, memory_id, str(key))
                    old_val = old_raw or ""
                    new_v = tx.correct_detail(
                        access,
                        memory_id,
                        cur_ver,
                        str(key),
                        str(value),
                        now=eff_now,
                    )
                    if new_v is None:
                        partial_error = f"correct_detail_rejected:{key}"
                        break
                    if int(new_v) == cur_ver:
                        continue
                    updated_any = True
                    redact_field = bool(field_perm) or str(key) == "reflection"
                    logs_to_write.append((
                        access.owner,
                        memory_id,
                        cur_ver,
                        int(new_v),
                        f"field:{key}",
                        "[redacted]" if redact_field else old_val,
                        "[redacted]" if redact_field else str(value),
                        reason.strip(),
                        1,
                        eff_now,
                    ))
                    cur_ver = int(new_v)

            for entry in logs_to_write:
                conn.execute(
                    """INSERT INTO study.correction_logs (
                           owner, memory_id, old_version, new_version, field_name,
                           old_value, new_value, reason, observed_preserved, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    entry,
                )
            if summary_changed and new_summary is not None:
                # SQL defaults make imported bundle and relay cards automatic too.
                concepts = supplied or _fallback_concepts_from_summary(new_summary.strip())
                conn.execute(
                    """UPDATE study.study_cards SET key_concepts_json = ?, concepts_auto = ?
                       WHERE owner = ? AND memory_id = ? AND text_erased = 0
                         AND (concepts_auto = 1 OR ?)""",
                    (json.dumps(concepts, ensure_ascii=False), int(not supplied),
                     access.owner, memory_id, supplied is not None),
                )
            if updated_any:
                conn.execute(
                    "UPDATE study.study_cards SET updated_at = ? WHERE owner = ? AND memory_id = ?",
                    (eff_now, access.owner, memory_id),
                )
                conn.execute(
                    """UPDATE study.review_schedule SET stage_index = 0, mastered = 0, next_review_at = ?,
                              last_attempt_at = NULL, last_passed = NULL, last_score = NULL
                       WHERE owner = ? AND memory_id = ?""",
                    (eff_now + REVIEW_INTERVAL_DAYS[0] * DAY, access.owner, memory_id),
                )

            after_mem = self._read_memory_row(conn, access.owner, memory_id)
        result_dict: dict[str, Any] = {
            "updated": updated_any,
            "memory_id": memory_id,
            "version": cur_ver,
            "observed_preserved": observed_at is None,
            "observed_at": float(after_mem["observed"]) if after_mem and after_mem["observed"] is not None else None,
            "summary_revision": int(after_mem["summary_revision"]) if after_mem else None,
            "logged_changes": len(logs_to_write),
        }
        if partial_error is not None:
            result_dict["partial_error"] = partial_error
            result_dict["reason"] = partial_error
        return result_dict

    def submit_errata(
        self,
        access: Access,
        *,
        canonical_key: str,
        question: str,
        raw_errata_text: str,
        source_key: str,
        new_summary: str,
        evidence_key: str,
        source_ref: str = "",
        key_concepts: Iterable[str] = (),
        details: Iterable[Detail] = (),
        verified_at: float | None = None,
        now: float | None = None,
        is_demo: bool = False,
    ) -> dict[str, Any]:
        """Record an errata card under the same canonical_key and attach newer evidence."""
        eff_now = stamp(now)
        eff_verified = stamp(verified_at) if verified_at is not None else eff_now
        cid = _course_key(access.project)

        with paired_transaction(self.svc, self.sidecar_path) as (tx, conn):
            prev_rows = conn.execute(
                """SELECT * FROM study.study_cards
                   WHERE owner = ? AND course_id = ? AND canonical_key = ? AND forgotten = 0
                   ORDER BY created_at DESC""",
                (access.owner, cid, canonical_key),
            ).fetchall()

            mem_map = self._read_memory_rows(access.owner, (str(pr["memory_id"]) for pr in prev_rows), conn=conn)
            previous_cards: list[dict[str, Any]] = []
            for pr in prev_rows:
                mr = mem_map.get(str(pr["memory_id"]))
                previous_cards.append(self._build_card_dict(pr, mem_row=mr))

            errata_card = self._capture_note(
                tx, conn, access,
                question=question,
                raw_transcript=raw_errata_text,
                source_key=source_key,
                summary=new_summary,
                canonical_key=canonical_key,
                source_type="errata",
                source_ref=source_ref,
                key_concepts=key_concepts,
                details=details,
                observed_at=eff_verified,
                now=eff_now,
                is_demo=is_demo,
            )
            attest_error: str | None = None
            try:
                attested = bool(
                    tx.attest(
                        access,
                        errata_card["memory_id"],
                        errata_card["version"],
                        evidence_key=evidence_key,
                        observed_at=eff_verified,
                        now=eff_now,
                    )
                )
            except PermissionError as exc:
                attested = False
                attest_error = str(exc)

            group_ids = {errata_card["memory_id"]} | {c["memory_id"] for c in previous_cards}
            search_res = tx.search(access, new_summary, limit=20, now=eff_now)
            active_winner_id: str | None = None
            for hit in search_res.hits:
                if hit.memory_id in group_ids:
                    active_winner_id = hit.memory_id
                    break

        return {
            "errata_card": errata_card,
            "previous_cards": previous_cards,
            "attested": bool(attested),
            "attest_error": attest_error,
            "verified_at": eff_verified,
            "evidence_key": evidence_key,
            "active_winner_id": active_winner_id,
            "overrode_previous": active_winner_id == errata_card["memory_id"],
        }

    def get_recall_quiz(
        self,
        access: Access,
        memory_id: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        return get_recall_quiz_impl(self.svc, self.sidecar_path, access, memory_id, now=now)

    def submit_recall_attempt(
        self,
        access: Access,
        memory_id: str,
        response_text: str,
        *,
        now: float | None = None,
        auto_confirm: bool = False,
        version: int | None = None,
        pass_threshold: float = DEFAULT_PASS_THRESHOLD,
    ) -> dict[str, Any]:
        return submit_recall_attempt_impl(
            self.svc,
            self.sidecar_path,
            access,
            memory_id,
            response_text,
            now=now,
            auto_confirm=auto_confirm,
            version=version,
            pass_threshold=pass_threshold,
        )

    def confirm_after_recall(
        self,
        access: Access,
        memory_id: str,
        version: int,
        *,
        field_keys: Iterable[str] = (),
        now: float | None = None,
        force_unverified: bool = False,
    ) -> dict[str, Any]:
        return confirm_after_recall_impl(
            self.svc,
            self.sidecar_path,
            access,
            memory_id,
            version,
            field_keys=field_keys,
            now=now,
            force_unverified=force_unverified,
        )

    def reveal_reflection_ticket(
        self,
        access: Access,
        memory_id: str,
        version: int,
        *,
        query: str = "",
        field_keys: Iterable[str] = ("reflection",),
        now: float | None = None,
    ) -> dict[str, Any]:
        return reveal_reflection_ticket_impl(
            self.svc,
            access,
            memory_id,
            version,
            query=query,
            field_keys=field_keys,
            now=now,
        )

    def forecast_decay(
        self,
        access: Access,
        *,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        return forecast_decay_impl(self.svc, access, now=now)

    @staticmethod
    def _forecast_decay(db: sqlite3.Connection, access: Access, eff_now: float) -> list[dict[str, Any]]:
        return forecast_decay_on(db, access, eff_now)

    def forget_note(
        self,
        access: Access,
        memory_id: str,
        *,
        erase_text: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Forget a study note via MemoryService and scrub sidecar text on erase_text=True."""
        eff_now = stamp(now)
        with paired_transaction(self.svc, self.sidecar_path) as (tx, conn):
            ok = tx.forget_memory(access, memory_id, now=eff_now, erase_text=erase_text)
            if not ok:
                return {
                    "forgotten": False,
                    "memory_id": memory_id,
                    "erase_text": erase_text,
                    "sidecar_erased": False,
                }

            if erase_text:
                conn.execute(
                    """UPDATE study.study_cards
                       SET forgotten = 1, text_erased = 1,
                           raw_question = '', raw_answer = '',
                           thumbnail_data_url = '',
                           key_concepts_json = '[]', source_ref = '',
                           updated_at = ?
                       WHERE owner = ? AND memory_id = ?""",
                    (eff_now, access.owner, memory_id),
                )
                conn.execute(
                    """UPDATE study.correction_logs
                       SET old_value = '', new_value = '', reason = ''
                       WHERE owner = ? AND memory_id = ?""",
                    (access.owner, memory_id),
                )
                conn.execute(
                    """UPDATE study.review_attempts
                       SET response_text = '',
                           matched_concepts_json = '[]',
                           missing_concepts_json = '[]'
                       WHERE owner = ? AND memory_id = ?""",
                    (access.owner, memory_id),
                )
            else:
                conn.execute(
                    """UPDATE study.study_cards
                       SET forgotten = 1, updated_at = ?
                       WHERE owner = ? AND memory_id = ?""",
                    (eff_now, access.owner, memory_id),
                )

        return {
            "forgotten": True,
            "memory_id": memory_id,
            "erase_text": erase_text,
            "sidecar_erased": bool(erase_text),
        }

    def get_study_analytics(
        self,
        access: Access,
        *,
        now: float | None = None,
        days: int = 84,
    ) -> dict[str, Any]:
        """Strictly read-only study activity, streak, weak-concept, and lecture analytics."""
        eff_now = stamp(now)
        cid = _course_key(access.project)
        with paired_reader(self.svc, self.sidecar_path) as conn:
            return get_study_analytics_impl(conn, access.owner, cid, eff_now, days=days)

    def get_workspace_snapshot(
        self,
        access: Access,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Strictly read-only workspace snapshot for the StudyLedger frontend."""
        eff_now = stamp(now)
        cid = _course_key(access.project)
        with paired_reader(self.svc, self.sidecar_path) as conn:
            course_rows = conn.execute(
                """SELECT DISTINCT course_id FROM study.study_cards
                   WHERE owner = ?
                   ORDER BY course_id""",
                (access.owner,),
            ).fetchall()
            card_rows = conn.execute(
                """SELECT * FROM study.study_cards
                   WHERE owner = ? AND course_id = ?
                   ORDER BY created_at DESC""",
                (access.owner, cid),
            ).fetchall()
            sched_rows = conn.execute(
                "SELECT * FROM study.review_schedule WHERE owner = ? AND course_id = ?",
                (access.owner, cid),
            ).fetchall()
            log_rows = conn.execute(
                """SELECT c.* FROM study.correction_logs c
                   JOIN study.study_cards s ON s.memory_id = c.memory_id
                   WHERE c.owner = ? AND s.course_id = ? AND s.text_erased = 0
                   ORDER BY c.id DESC LIMIT 50""",
                (access.owner, cid),
            ).fetchall()
            mem_map = self._read_memory_rows(access.owner, (str(row["memory_id"]) for row in card_rows), conn=conn)
            terms = self.glossary._list_terms_on(conn, access.owner, access.project, attached=True)
            forecasts = self._forecast_decay(conn, access, eff_now)

        sched_map = {str(r["memory_id"]): r for r in sched_rows}
        cards: list[dict[str, Any]] = []
        due_reviews: list[dict[str, Any]] = []
        for row in card_rows:
            mid = str(row["memory_id"])
            mr = mem_map.get(mid)
            sr = sched_map.get(mid)
            card = self._build_card_dict(row, mem_row=mr, sched_row=sr)
            cards.append(card)
            if (
                not card["forgotten"]
                and not card.get("memory_forgotten")
                and card.get("summary")
                and sr is not None
                and float(sr["next_review_at"]) <= eff_now
            ):
                due_reviews.append({
                    "memory_id": mid,
                    "canonical_key": card["canonical_key"],
                    "lecture_id": card["lecture_id"],
                    "recall_prompt": card["raw_question"],
                    "stage_index": int(sr["stage_index"]),
                    "next_review_at": float(sr["next_review_at"]),
                    "is_demo": card["is_demo"],
                })

        logs = [
            {
                "id": int(r["id"]),
                "memory_id": str(r["memory_id"]),
                "old_version": r["old_version"],
                "new_version": r["new_version"],
                "field_name": str(r["field_name"]),
                "old_value": str(r["old_value"]),
                "new_value": str(r["new_value"]),
                "reason": str(r["reason"]),
                "observed_preserved": bool(r["observed_preserved"]),
                "created_at": float(r["created_at"]),
            }
            for r in log_rows
        ]
        courses = [str(r["course_id"]) for r in course_rows]
        if cid not in courses:
            courses.insert(0, cid)
        return {
            "owner": access.owner,
            "active_course": cid,
            "active_lecture": access.session,
            "courses": courses,
            "now": eff_now,
            "cards": cards,
            "due_reviews": due_reviews,
            "correction_logs": logs,
            "glossary_terms": [e.to_dict() for e in terms],
            "decay_forecasts": forecasts,
            "read_only_snapshot": True,
        }
