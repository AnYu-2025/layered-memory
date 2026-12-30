"""Count the impact of restoring a verified database pair without exporting row data."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from layered_memory.service import APP_ID, SCHEMA_VERSION


def _uri(path: Path) -> str:
    # Only use immutable mode on private copies, never a live WAL database.
    return path.resolve().as_uri() + "?mode=ro&immutable=1"


def _attach_study(db: sqlite3.Connection, folder: Path, name: str) -> set[str]:
    path = folder / "memory.study.db"
    if not path.exists():
        return set()
    db.execute(f"ATTACH DATABASE ? AS {name}", (_uri(path),))
    tables = {row[0] for row in db.execute(f"SELECT name FROM {name}.sqlite_master WHERE type='table'")}
    if not tables.intersection({"study_cards", "study_terms"}):
        raise ValueError("Unrecognized StudyLedger schema")
    return tables


def _fields(schema: str) -> str:
    # Field keys are unique only within a memory. Also verify its owner.
    return f"""(SELECT m.owner, f.* FROM {schema}.fields AS f
                JOIN {schema}.memories AS m ON m.id = f.memory_id)"""


def compare_snapshots(candidate: Path, reference: Path) -> dict[str, Any]:
    """Compare closed, verified private copies of memory.db and memory.study.db.

    Added means candidate-only and missing means reference-only. Changed
    counts shared rows whose content differs, including edits at equal version
    numbers. A changed permission on protected text blocks restoration because
    permission labels have no ordering. Counts can overlap across blockers.
    """
    changes: dict[str, int] = {}
    risks: dict[str, int] = {}

    with closing(sqlite3.connect(_uri(candidate / "memory.db"), uri=True)) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("PRAGMA query_only = ON")
        db.execute("PRAGMA temp_store = MEMORY")
        db.execute("ATTACH DATABASE ? AS current_db", (_uri(reference / "memory.db"),))
        for schema in ("main", "current_db"):
            app_id = db.execute(f"PRAGMA {schema}.application_id").fetchone()[0]
            version = db.execute(f"PRAGMA {schema}.user_version").fetchone()[0]
            if (app_id, version) != (APP_ID, SCHEMA_VERSION):
                raise ValueError("Unsupported primary database schema")

        def compare(
            label: str, left: str | None, right: str | None,
            keys: str, columns: str, blockers: dict[str, str] | None = None,
        ) -> int:
            # All SQL fragments come from this module. SQLite returns only
            # aggregate counts, including for text and nullable column changes.
            checks = blockers or {}
            added = db.execute(f"SELECT COUNT(*) FROM {left}").fetchone()[0] if left else 0
            missing = db.execute(f"SELECT COUNT(*) FROM {right}").fetchone()[0] if right else 0
            shared = changed = 0
            counts = [0] * len(checks)
            if left and right:
                match = " AND ".join(f"c.{col} = r.{col}" for col in keys.split())
                differs = " OR ".join(f"c.{col} IS NOT r.{col}" for col in columns.split())
                aggregates = ", ".join(
                    f"COUNT(CASE WHEN {condition} THEN 1 END)"
                    for condition in (differs, *checks.values())
                )
                shared, changed, *counts = db.execute(
                    f"SELECT COUNT(*), {aggregates} FROM {left} c JOIN {right} r ON {match}"
                ).fetchone()
            changes[f"{label}_added"] = added - shared
            changes[f"{label}_missing"] = missing - shared
            changes[f"{label}_changed"] = changed
            risks.update(zip(checks, counts))
            return shared

        shared_memories = compare(
            "memories", "main.memories", "current_db.memories", "owner id",
            "scope scope_ref session_project fact_key canonical_key kind summary permission "
            "expires valid_from valid_to started observed confirmed_at confirmed_seq permanent "
            "forgotten version revision summary_revision",
            {
                "forgotten_memories": "r.forgotten = 1 AND c.forgotten = 0",
                "memory_scope_changed": (
                    "r.forgotten = 0 AND c.forgotten = 0 AND (c.scope IS NOT r.scope "
                    "OR c.scope_ref IS NOT r.scope_ref OR c.session_project IS NOT r.session_project)"
                ),
                "removed_summaries": "r.forgotten = 0 AND r.summary IS NULL AND c.summary IS NOT NULL",
                "summary_permissions_changed": (
                    "r.summary IS NOT NULL AND c.summary IS NOT NULL "
                    "AND r.permission IS NOT NULL AND c.permission IS NOT r.permission"
                ),
            },
        )
        compare(
            "fields", _fields("main"), _fields("current_db"), "owner memory_id key",
            "label value depth permission expires permanent deleted",
            {
                "removed_fields": (
                    "(r.deleted IS NOT NULL OR r.value IS NULL) AND c.value IS NOT NULL AND c.deleted IS NULL"
                ),
                "field_permissions_changed": (
                    "r.value IS NOT NULL AND c.value IS NOT NULL "
                    "AND r.permission IS NOT NULL AND c.permission IS NOT r.permission"
                ),
            },
        )
        # Numeric point IDs can be reused independently after a fork.
        shared_points = compare(
            "points", "main.points", "current_db.points", "owner source_hash",
            "session project question answer created hidden",
            {
                "hidden_points": "r.hidden = 1 AND c.hidden = 0",
                "point_location_changed": (
                    "c.hidden = 0 AND (c.session IS NOT r.session OR c.project IS NOT r.project)"
                ),
                "erased_points": (
                    "r.hidden = 1 AND r.question = '' AND r.answer = '' "
                    "AND (c.question <> '' OR c.answer <> '')"
                ),
            },
        )
        risks["missing_tombstones"] = db.execute(
            """SELECT COUNT(*) FROM current_db.tombstones AS r
               WHERE NOT EXISTS (
                   SELECT 1 FROM main.tombstones AS c WHERE c.source_hash = r.source_hash
               )"""
        ).fetchone()[0]
        risks["unrelated_databases"] = int(
            not (shared_points or shared_memories)
            and changes["points_added"] + changes["memories_added"] > 0
            and changes["points_missing"] + changes["memories_missing"] > 0
        )

        candidate_tables = _attach_study(db, candidate, "candidate_study")
        reference_tables = _attach_study(db, reference, "current_study")
        risks["study_presence_mismatch"] = int(bool(candidate_tables) != bool(reference_tables))

        def study(
            table: str, keys: str, columns: str, *, optional: str | None = None,
            blockers: dict[str, str] | None = None,
        ) -> None:
            # A legacy glossary-only sidecar has no cards or review tables.
            left = f"candidate_study.{table}" if table in candidate_tables else None
            right = f"current_study.{table}" if table in reference_tables else None
            if optional and left and right:
                for opt in optional.split():
                    if all(
                        any(row[1] == opt for row in db.execute(f"PRAGMA {schema}.table_info({table})"))
                        for schema in ("candidate_study", "current_study")
                    ):
                        columns += " " + opt
            label = "review_schedules" if table == "review_schedule" else table
            compare(label, left, right, keys, columns, blockers)

        study(
            "study_cards", "owner memory_id",
            "session project course_id lecture_id canonical_key point_id source_key source_type source_ref "
            "raw_question raw_answer key_concepts_json has_sensitive_reflection is_demo created_at "
            "updated_at forgotten text_erased",
            optional="concepts_auto thumbnail_data_url",
            blockers={
                "erased_study_cards": "r.text_erased = 1 AND c.text_erased = 0",
                "forgotten_study_cards": "r.forgotten = 1 AND c.forgotten = 0",
            },
        )
        study("study_terms", "owner course_id canonical_key", "term aliases_json definition_hint created_at updated_at")
        study(
            "review_schedule", "owner memory_id",
            "course_id stage_index next_review_at last_attempt_at last_passed last_score mastered attempt_count pass_count",
        )
        study(
            "review_attempts", "owner memory_id id",
            "response_text score passed matched_concepts_json missing_concepts_json grader created_at",
            optional="memory_version",
        )

    blockers = [name for name, count in risks.items() if count]
    return {"changes": changes, "risks": risks, "blocked": bool(blockers), "blockers": blockers}
