"""StudyLedger sidecar schema, constants, migrations, and matching helpers."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import re
import sqlite3
from typing import Callable, Iterable

from layered_memory.study_glossary import _fallback_concepts_from_summary


REVIEW_INTERVAL_DAYS: tuple[int, ...] = (1, 3, 7)
DEFAULT_PASS_THRESHOLD = 0.60
DECAY_MILESTONE_DAYS: tuple[int, ...] = (30, 45, 60, 75, 90)
MAX_THUMBNAIL_DATA_URL_LEN = 131_072
_THUMBNAIL_DATA_URL_RE = re.compile(r"^data:image/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$")


def validate_thumbnail_data_url(raw: str | None) -> str:
    """Validate optional local board/PPT thumbnail data URL (JPEG/PNG/WebP only)."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError("thumbnail_data_url must be a string")
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if len(cleaned) > MAX_THUMBNAIL_DATA_URL_LEN:
        raise ValueError(f"thumbnail_data_url exceeds {MAX_THUMBNAIL_DATA_URL_LEN} bytes")
    if not _THUMBNAIL_DATA_URL_RE.fullmatch(cleaned):
        raise ValueError("thumbnail_data_url must be a base64 JPEG/PNG/WebP data URL")
    return cleaned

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
    thumbnail_data_url TEXT NOT NULL DEFAULT '',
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


def infer_legacy_concepts(
    conn: sqlite3.Connection,
    read_memory_rows_fn: Callable[[str, Iterable[str]], dict[str, sqlite3.Row]],
) -> None:
    """Infer automatic-extraction provenance for legacy cards during migration."""
    for (owner,) in conn.execute("SELECT DISTINCT owner FROM study_cards").fetchall():
        cards = conn.execute(
            """SELECT memory_id, key_concepts_json,
                      (SELECT old_value FROM correction_logs AS log
                        WHERE log.owner = card.owner AND log.memory_id = card.memory_id
                          AND field_name = 'summary' ORDER BY id LIMIT 1) AS original
               FROM study_cards AS card WHERE owner = ? AND text_erased = 0""",
            (owner,),
        ).fetchall()
        memories = read_memory_rows_fn(owner, (c["memory_id"] for c in cards))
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


def init_study_db(
    conn: sqlite3.Connection,
    read_memory_rows_fn: Callable[[str, Iterable[str]], dict[str, sqlite3.Row]],
) -> None:
    """Create sidecar schema and run idempotent column migrations if needed."""

    def pending_migrations(db: sqlite3.Connection) -> tuple[bool, bool, bool]:
        attempts = {r[1] for r in db.execute("PRAGMA table_info(review_attempts)")}
        cards = {r[1] for r in db.execute("PRAGMA table_info(study_cards)")}
        return (
            "memory_version" not in attempts,
            "concepts_auto" not in cards,
            "thumbnail_data_url" not in cards,
        )

    conn.executescript(_STUDY_SCHEMA)
    # An outer service transaction may already own the sidecar write
    # lock. Only take it for an actual migration, then check again.
    if not any(pending_migrations(conn)):
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        upgrade_attempts, upgrade_cards, upgrade_thumbnail = pending_migrations(conn)
        if upgrade_attempts:
            # Historical attempts still count, but are not proof for any particular version.
            conn.execute("ALTER TABLE review_attempts ADD COLUMN memory_version INTEGER")
        if upgrade_cards:
            conn.execute("ALTER TABLE study_cards ADD COLUMN concepts_auto INTEGER NOT NULL DEFAULT 1")
            infer_legacy_concepts(conn, read_memory_rows_fn)
        if upgrade_thumbnail:
            conn.execute("ALTER TABLE study_cards ADD COLUMN thumbnail_data_url TEXT NOT NULL DEFAULT ''")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
