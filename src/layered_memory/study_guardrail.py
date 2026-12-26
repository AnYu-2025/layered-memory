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
import math
import re
import sqlite3
import time
from contextlib import closing, nullcontext
from copy import copy
from pathlib import Path
from typing import Any, Iterable

from layered_memory.batch import _audit_connect
from layered_memory.service import DAY, Access, Detail, Draft, MemoryService
from layered_memory.study_glossary import (
    StudyGlossary,
    _clean_concepts,
    _fallback_concepts_from_summary,
    default_sidecar_path,
)
from layered_memory.study_transaction import PairMismatch, generation, paired_reader, paired_transaction


REVIEW_INTERVAL_DAYS: tuple[int, ...] = (1, 3, 7)
DEFAULT_PASS_THRESHOLD = 0.60
DECAY_MILESTONE_DAYS: tuple[int, ...] = (30, 45, 60, 75, 90)

VALID_THEMES = frozenset({"light", "dark", "sepia", "high_contrast"})
VALID_FONT_SCALES = frozenset({"normal", "large", "xlarge"})
VALID_DENSITIES = frozenset({"comfortable", "compact"})
VALID_PREF_SOURCE_TYPES = frozenset({"ocr_board", "asr_voice", "manual_note"})
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

DEFAULT_USER_PREFS: dict[str, Any] = {
    "theme": "light",
    "font_scale": "normal",
    "density": "comfortable",
    "reduce_motion": False,
    "swipe_nav": True,
    "show_fab": True,
    "compact_banner": False,
    "pass_threshold": 0.60,
    "auto_confirm_on_pass": False,
    "search_limit": 10,
    "default_source_type": "ocr_board",
    "default_lecture": "",
    "device_name": "local-web",
    "markdown_permanent_only": True,
}


def validate_user_prefs(patch: dict[str, Any], base: dict[str, Any] | None = None) -> dict[str, Any]:
    """Strictly validate and merge a partial user preference update."""
    if not isinstance(patch, dict):
        raise ValueError("preferences must be a JSON object")
    unknown = sorted(set(patch.keys()) - set(DEFAULT_USER_PREFS.keys()))
    if unknown:
        raise ValueError(f"Unknown preference keys: {', '.join(unknown)}")
    merged = dict(DEFAULT_USER_PREFS)
    if base is not None:
        for k, v in base.items():
            if k in DEFAULT_USER_PREFS:
                merged[k] = v

    enum_rules: dict[str, frozenset[str]] = {
        "theme": VALID_THEMES,
        "font_scale": VALID_FONT_SCALES,
        "density": VALID_DENSITIES,
        "default_source_type": VALID_PREF_SOURCE_TYPES,
    }
    bool_keys = (
        "reduce_motion",
        "swipe_nav",
        "show_fab",
        "compact_banner",
        "auto_confirm_on_pass",
        "markdown_permanent_only",
    )

    for key, val in patch.items():
        if key in enum_rules:
            if not isinstance(val, str) or val not in enum_rules[key]:
                raise ValueError(f"Invalid value for {key!r}: {val!r}; allowed={sorted(enum_rules[key])}")
            merged[key] = val
        elif key in bool_keys:
            if not isinstance(val, bool):
                raise ValueError(f"Preference {key!r} must be a boolean")
            merged[key] = val
        elif key == "pass_threshold":
            if isinstance(val, bool) or val is None:
                raise ValueError("pass_threshold must be a finite number between 0.40 and 1.00")
            try:
                num = float(val)
            except (TypeError, ValueError) as exc:
                raise ValueError("pass_threshold must be a finite number between 0.40 and 1.00") from exc
            if not math.isfinite(num) or num < 0.40 or num > 1.00:
                raise ValueError(f"pass_threshold must be within [0.40, 1.00]; got {val!r}")
            merged[key] = round(num, 2)
        elif key == "search_limit":
            if isinstance(val, bool) or val is None:
                raise ValueError("search_limit must be an integer between 1 and 50")
            if isinstance(val, int):
                lim = val
            elif isinstance(val, float):
                if not math.isfinite(val) or not val.is_integer():
                    raise ValueError("search_limit must be an integer between 1 and 50")
                lim = int(val)
            elif isinstance(val, str) and val.strip():
                try:
                    lim = int(val.strip())
                except ValueError as exc:
                    raise ValueError("search_limit must be an integer between 1 and 50") from exc
            else:
                raise ValueError("search_limit must be an integer between 1 and 50")
            if lim < 1 or lim > 50:
                raise ValueError(f"search_limit must be within [1, 50]; got {lim}")
            merged[key] = lim
        elif key == "default_lecture":
            if not isinstance(val, str):
                raise ValueError("default_lecture must be a string")
            cleaned = val.strip()
            if len(cleaned) > 64 or _CTRL_CHAR_RE.search(cleaned):
                raise ValueError("default_lecture must be <= 64 chars with no control characters")
            merged[key] = cleaned
        elif key == "device_name":
            if not isinstance(val, str):
                raise ValueError("device_name must be a string")
            cleaned = val.strip()
            if not cleaned or len(cleaned) > 48 or _CTRL_CHAR_RE.search(cleaned):
                raise ValueError("device_name must be 1..48 chars with no control characters")
            merged[key] = cleaned
    return merged

_STUDY_SCHEMA = """
CREATE TABLE IF NOT EXISTS study_cards (
    memory_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    session TEXT NOT NULL,
    project TEXT,
    course_id TEXT NOT NULL,
    lecture_id TEXT NOT NULL DEFAULT '',
    canonical_key TEXT NOT NULL,
    point_id INTEGER NOT NULL,
    source_key TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'ocr_board',
    source_ref TEXT NOT NULL DEFAULT '',
    raw_question TEXT NOT NULL,
    raw_answer TEXT NOT NULL,
    key_concepts_json TEXT NOT NULL DEFAULT '[]',
    concepts_auto INTEGER NOT NULL DEFAULT 1,
    has_sensitive_reflection INTEGER NOT NULL DEFAULT 0,
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    forgotten INTEGER NOT NULL DEFAULT 0,
    text_erased INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_study_cards_owner_course
    ON study_cards(owner, course_id, forgotten);
CREATE INDEX IF NOT EXISTS idx_study_cards_owner_course_created
    ON study_cards(owner, course_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_study_cards_canonical
    ON study_cards(owner, course_id, canonical_key);

CREATE TABLE IF NOT EXISTS correction_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    memory_id TEXT NOT NULL,
    old_version INTEGER,
    new_version INTEGER,
    field_name TEXT NOT NULL,
    old_value TEXT NOT NULL,
    new_value TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    observed_preserved INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_correction_logs_memory
    ON correction_logs(owner, memory_id, id);

CREATE TABLE IF NOT EXISTS review_schedule (
    memory_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    course_id TEXT NOT NULL,
    stage_index INTEGER NOT NULL DEFAULT 0,
    next_review_at REAL NOT NULL,
    last_attempt_at REAL,
    last_passed INTEGER,
    last_score REAL,
    mastered INTEGER NOT NULL DEFAULT 0,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    pass_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS review_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    memory_id TEXT NOT NULL,
    memory_version INTEGER,
    response_text TEXT NOT NULL,
    score REAL NOT NULL,
    passed INTEGER NOT NULL,
    matched_concepts_json TEXT NOT NULL,
    missing_concepts_json TEXT NOT NULL,
    grader TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_review_schedule_owner_course
    ON review_schedule(owner, course_id);
CREATE INDEX IF NOT EXISTS idx_review_attempts_owner_mem_passed
    ON review_attempts(owner, memory_id, passed);
CREATE INDEX IF NOT EXISTS idx_review_attempts_owner_mem_id
    ON review_attempts(owner, memory_id, id DESC);

CREATE TABLE IF NOT EXISTS study_preferences (
    owner TEXT PRIMARY KEY,
    prefs_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
"""


def _course_key(project: str | None) -> str:
    return project.strip() if project and project.strip() else "__global__"


def _normalize_match_text(text: str) -> str:
    return re.sub(r"\s+", "", text.strip().lower())


def _review_concepts(card: sqlite3.Row, summary: str | None) -> list[str]:
    # A correction made through the core API may be newer than the sidecar.
    if card["concepts_auto"] and summary and not card["text_erased"]:
        return _fallback_concepts_from_summary(summary)
    return list(json.loads(card["key_concepts_json"]))


def _safe_prefix_hint(concept: str) -> str:
    c = concept.strip()
    if len(c) <= 1:
        return "*"
    if len(c) == 2:
        return c[0] + "*"
    return c[0] + ("*" * min(3, len(c) - 2)) + c[-1]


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
        def pending_migrations(db: sqlite3.Connection) -> tuple[bool, bool]:
            attempts = {r[1] for r in db.execute("PRAGMA table_info(review_attempts)")}
            cards = {r[1] for r in db.execute("PRAGMA table_info(study_cards)")}
            return "memory_version" not in attempts, "concepts_auto" not in cards

        conn = self._connect()
        try:
            conn.executescript(_STUDY_SCHEMA)
            # An outer service transaction may already own the sidecar write
            # lock. Only take it for an actual migration, then check again.
            if not any(pending_migrations(conn)):
                return
            conn.execute("BEGIN IMMEDIATE")
            upgrade_attempts, upgrade_cards = pending_migrations(conn)
            if upgrade_attempts:
                # Historical attempts still count, but are not proof for any particular version.
                conn.execute("ALTER TABLE review_attempts ADD COLUMN memory_version INTEGER")
            if upgrade_cards:
                conn.execute("ALTER TABLE study_cards ADD COLUMN concepts_auto INTEGER NOT NULL DEFAULT 1")
                self._infer_legacy_concepts(conn)
            conn.commit()
        finally:
            conn.close()

    def _infer_legacy_concepts(self, conn: sqlite3.Connection) -> None:
        # Old cards never recorded provenance. Only infer automatic extraction
        # when the exact fallback matches the earliest known summary.
        for (owner,) in conn.execute("SELECT DISTINCT owner FROM study_cards").fetchall():
            cards = conn.execute(
                """SELECT memory_id, key_concepts_json,
                          (SELECT old_value FROM correction_logs AS log
                            WHERE log.owner = card.owner AND log.memory_id = card.memory_id
                              AND field_name = 'summary' ORDER BY id LIMIT 1) AS original
                   FROM study_cards AS card WHERE owner = ? AND text_erased = 0""",
                (owner,),
            ).fetchall()
            memories = self._read_memory_rows(owner, (c["memory_id"] for c in cards))
            for card in cards:
                mid = card["memory_id"]
                memory = memories.get(mid)
                current = memory["summary"] if memory is not None else None
                original = card["original"] or current
                if not original or json.loads(card["key_concepts_json"]) != _fallback_concepts_from_summary(original):
                    conn.execute("UPDATE study_cards SET concepts_auto = 0 WHERE memory_id = ?", (mid,))
                elif current and current != original:
                    # Hints and pilot scoring also consume the stored list.
                    conn.execute(
                        "UPDATE study_cards SET key_concepts_json = ? WHERE memory_id = ?",
                        (json.dumps(_fallback_concepts_from_summary(current), ensure_ascii=False), mid),
                    )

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
        merged = dict(DEFAULT_USER_PREFS)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT prefs_json FROM study_preferences WHERE owner = ?",
                (owner,),
            ).fetchone()
        finally:
            conn.close()
        if row is not None:
            try:
                raw = json.loads(str(row["prefs_json"]))
            except (json.JSONDecodeError, TypeError, ValueError):
                raw = None
            if isinstance(raw, dict):
                for key, val in raw.items():
                    if key not in DEFAULT_USER_PREFS:
                        continue
                    try:
                        merged = validate_user_prefs({key: val}, base=merged)
                    except ValueError:
                        continue
        return merged

    def update_preferences(
        self,
        owner: str,
        patch: dict[str, Any],
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Validate and persist a partial user preference update in the sidecar DB."""
        eff_now = float(now if now is not None else time.time())
        current = self.get_preferences(owner)
        updated = validate_user_prefs(patch, base=current)
        conn = self._connect()
        try:
            conn.execute(
                """INSERT INTO study_preferences (owner, prefs_json, updated_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(owner) DO UPDATE SET
                       prefs_json = excluded.prefs_json,
                       updated_at = excluded.updated_at""",
                (owner, json.dumps(updated, ensure_ascii=False, sort_keys=True), eff_now),
            )
            conn.commit()
        finally:
            conn.close()
        return updated

    def reset_preferences(self, owner: str, *, now: float | None = None) -> dict[str, Any]:
        """Reset an owner's persisted preferences back to defaults."""
        eff_now = float(now if now is not None else time.time())
        defaults = dict(DEFAULT_USER_PREFS)
        conn = self._connect()
        try:
            conn.execute(
                """INSERT INTO study_preferences (owner, prefs_json, updated_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(owner) DO UPDATE SET
                       prefs_json = excluded.prefs_json,
                       updated_at = excluded.updated_at""",
                (owner, json.dumps(defaults, ensure_ascii=False, sort_keys=True), eff_now),
            )
            conn.commit()
        finally:
            conn.close()
        return defaults

    def _build_card_dict(
        self,
        row: sqlite3.Row,
        *,
        mem_row: sqlite3.Row | None = None,
        sched_row: sqlite3.Row | None = None,
    ) -> dict[str, Any]:
        concepts = _review_concepts(row, mem_row["summary"] if mem_row is not None else None)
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
            "key_concepts": concepts,
            "concepts_auto": bool(row["concepts_auto"]),
            "has_sensitive_reflection": bool(row["has_sensitive_reflection"]),
            "is_demo": bool(row["is_demo"]),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
            "forgotten": bool(row["forgotten"]),
            "text_erased": bool(row["text_erased"]),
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
        observed_at: float | None = None,
        expires_at: float | None = None,
        now: float | None = None,
        is_demo: bool = False,
    ) -> dict[str, Any]:
        """Record raw OCR/ASR observation point + draft consolidated study card."""
        eff_now = float(now if now is not None else time.time())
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
        expires_at: float | None = None,
    ) -> dict[str, Any]:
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
                       raw_question, raw_answer, key_concepts_json, concepts_auto,
                       has_sensitive_reflection, is_demo, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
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
        eff_now = float(now if now is not None else time.time())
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
        eff_now = float(now if now is not None else time.time())
        eff_verified = float(verified_at if verified_at is not None else eff_now)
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
        """Return a spoiler-free pedagogical guardrail prompt (never leaks full summary)."""
        eff_now = float(now if now is not None else time.time())
        with paired_reader(self.svc, self.sidecar_path) as conn:
            # Reuse MemoryService's visibility checks against this snapshot
            # without rebinding the shared service or opening a new reader.
            reader = copy(self.svc)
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
        """Grade a recall attempt deterministically, update 1d/3d/7d schedule, then reveal."""
        if isinstance(pass_threshold, bool):
            raise ValueError("pass_threshold must be a finite number between 0.0 and 1.0")
        thr = float(pass_threshold)
        if not math.isfinite(thr) or thr < 0.0 or thr > 1.0:
            raise ValueError(f"pass_threshold must be within [0.0, 1.0]; got {pass_threshold!r}")
        eff_now = float(now if now is not None else time.time())
        with paired_transaction(self.svc, self.sidecar_path) as (tx, conn):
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
            resp_norm = _normalize_match_text(response_text)
            matched: list[str] = []
            missing: list[str] = []
            for c in concepts:
                if resp_norm and _normalize_match_text(c) in resp_norm:
                    matched.append(c)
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
        """Confirm a memory as permanent only after a passing recall check (unless forced)."""
        eff_now = float(now if now is not None else time.time())
        with paired_transaction(self.svc, self.sidecar_path) as (tx, conn):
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
        """Issue an in-process 5s monotonic ticket and open sensitive reflection fields."""
        eff_now = float(now if now is not None else time.time())
        keys = [str(k) for k in field_keys if str(k).strip()]
        if not keys:
            return {"issued": False, "reason": "no_field_keys", "values": {}}

        live = self.svc.get_memory(access, memory_id, now=eff_now)
        if live is None:
            return {"issued": False, "reason": "memory_not_live", "values": {}}
        eff_query = query.strip() or (live.summary or "")
        try:
            catalogued = self.svc.field_catalog(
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
        values = self.svc.open_details(access, token, keys, now=eff_now)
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

    def forecast_decay(
        self,
        access: Access,
        *,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Read-only forecast against MemoryService's 30/45/60/75/90d decay ladder."""
        eff_now = float(now if now is not None else time.time())
        with closing(_audit_connect(self.svc.path)) as db:
            db.execute("BEGIN")
            return self._forecast_decay(db, access, eff_now)

    @staticmethod
    def _forecast_decay(db: sqlite3.Connection, access: Access, eff_now: float) -> list[dict[str, Any]]:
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

    def forget_note(
        self,
        access: Access,
        memory_id: str,
        *,
        erase_text: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Forget a study note via MemoryService and scrub sidecar text on erase_text=True."""
        eff_now = float(now if now is not None else time.time())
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

    def get_workspace_snapshot(
        self,
        access: Access,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Strictly read-only workspace snapshot for the StudyLedger frontend."""
        eff_now = float(now if now is not None else time.time())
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
