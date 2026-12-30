# SPDX-License-Identifier: MIT
"""Compare the impact of restoring closed snapshots with no record disclosure."""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.recovery import compare_snapshots
from layered_memory.study_glossary import StudyGlossary
from layered_memory.study_guardrail import StudyLedgerService


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.reference = Path(tmp.name) / "current % # 中文"
        self.candidate = Path(tmp.name) / "old #1"
        self.db = self.reference / "memory.db"
        self.svc = MemoryService(self.db)
        self.access = Access("private-owner", "lecture", "private-course", frozenset(DEFAULT_PERMS))

    def record(self, key, *, access=None, svc=None, **kwargs):
        svc = svc or self.svc
        access = access or self.access
        pid = svc.record_point(access, "private-question", "private-answer", source_key=key, now=0)
        adm = svc.consolidate(access, pid, Draft("private-summary", key, **kwargs), admission_score=1, now=0)
        self.assertEqual(adm.status, "created")
        return pid, adm.memory_id

    def capture(self, study):
        return study.capture_note(
            self.access, source_key="private-source", question="private-question",
            raw_transcript="private-answer", canonical_key="private-key", summary="private-summary",
            reflection="private-reflection", now=0,
        )["memory_id"]

    def fork(self):
        shutil.copytree(self.reference, self.candidate)

    def check(self, **expected_risks):
        report = compare_snapshots(self.candidate, self.reference)
        self.assertEqual({k: v for k, v in report["risks"].items() if v}, expected_risks)
        self.assertEqual(report["blocked"], bool(expected_risks))
        self.assertCountEqual(report["blockers"], expected_risks)
        self.assertTrue(all(type(n) is int and n >= 0 for section in ("changes", "risks")
                            for n in report[section].values()))
        payload = json.dumps(report)
        self.assertNotIn("private-", payload)
        self.assertNotIn(self.reference.parent.name, payload)
        return report["changes"]

    def test_identical_wal_copies_do_not_create_journals_or_change_bytes(self):
        study = StudyLedgerService(self.svc)
        for path in (self.db, study.sidecar_path):
            with closing(sqlite3.connect(path)) as db:
                db.execute("PRAGMA journal_mode = WAL")
        self.capture(study)
        self.fork()

        def files():
            return {file: file.read_bytes() for folder in (self.reference, self.candidate)
                    for file in folder.iterdir()}

        before = files()
        self.assertFalse(any(self.check().values()))
        self.assertEqual(files(), before)

    def test_divergent_edits_at_same_version_and_missing_live_rows(self):
        _, mid = self.record("common", details=[Detail("private-key", "private-label", "initial")])
        self.fork()
        old = MemoryService(self.candidate / "memory.db")
        for svc, word in ((old, "old"), (self.svc, "current")):
            svc.correct_summary(self.access, mid, 1, word, now=1)
            svc.correct_detail(self.access, mid, 2, "private-key", word, now=2)
        self.record("new-only")
        changes = self.check()
        self.assertEqual(changes["memories_changed"], 1)
        self.assertEqual(changes["fields_changed"], 1)
        self.assertEqual(changes["memories_missing"], 1)
        self.assertEqual(changes["points_missing"], 1)
        self.assertEqual(changes["memories_added"], 0)
        self.assertEqual(compare_snapshots(self.reference, self.candidate)["changes"]["memories_added"], 1)

    def test_two_owners_forget_and_erase_are_directional(self):
        other = replace(self.access, owner="private-other")
        _, first = self.record("same")
        _, second = self.record("same", access=other)
        self.fork()
        self.svc.forget_memory(self.access, first, now=5)
        self.svc.forget_memory(other, second, erase_text=True, now=5)
        changes = self.check(forgotten_memories=2, hidden_points=2, erased_points=1, missing_tombstones=2)
        self.assertEqual(changes["memories_changed"], 2)
        self.assertEqual(changes["points_changed"], 2)
        reverse = compare_snapshots(self.reference, self.candidate)
        self.assertFalse(reverse["blocked"])
        payload = json.dumps(reverse)
        for mid in (first, second):
            self.assertNotIn(mid, payload)

    def test_erasing_an_already_hidden_point_still_blocks(self):
        pid, mid = self.record("soft")
        self.svc.forget_memory(self.access, mid, now=1)
        self.fork()
        self.svc.erase_point_text(self.access, pid, now=2)
        self.assertEqual(self.check(erased_points=1)["points_changed"], 1)

    def test_point_identity_follows_source_across_renumbering(self):
        candidate = MemoryService(self.candidate / "memory.db")
        candidate.record_point(self.access, "other", "other", source_key="other", now=0)
        candidate.record_point(self.access, "q", "a", source_key="common", now=0)
        point = self.svc.record_point(self.access, "q", "a", source_key="common", now=0)
        self.svc.erase_point_text(self.access, point, now=1)
        changes = self.check(hidden_points=1, erased_points=1, missing_tombstones=1)
        self.assertEqual(changes["points_changed"], 1)
        self.assertEqual(changes["points_added"], 1)
        self.assertEqual(changes["points_missing"], 0)

    def test_different_owner_with_same_local_ids_does_not_match(self):
        _, mid = self.record("key", details=[Detail("f", "field", "value")])
        self.fork()
        with closing(sqlite3.connect(self.candidate / "memory.db")) as db:
            db.execute("UPDATE memories SET owner = 'other' WHERE id = ?", (mid,))
            db.execute("UPDATE points SET owner = 'other'")
            db.commit()
        self.svc.run_decay(self.access, now=30 * DAY)
        changes = self.check(unrelated_databases=1)
        for kind in ("fields", "memories", "points"):
            self.assertEqual(changes[kind + "_added"], 1)
            self.assertEqual(changes[kind + "_missing"], 1)
            self.assertEqual(changes[kind + "_changed"], 0)

    def test_cleared_summaries_and_fields_from_expiry_and_decay(self):
        self.record("expires", expires_at=5, details=[Detail("f", "F", "value", expires_at=5)])
        _, pinned = self.record("decays", details=[
            Detail("pin", "Keep", "value"), Detail("drop", "Drop", "value"),
        ])
        self.svc.confirm_memory(self.access, pinned, 1, include_summary=False, field_keys=["pin"], now=1)
        self.fork()
        self.svc.run_decay(self.access, now=30 * DAY)
        self.check(removed_summaries=1, removed_fields=2)
        self.svc.run_decay(self.access, now=90 * DAY)
        self.check(removed_summaries=1, removed_fields=1, forgotten_memories=1,
                   hidden_points=1, missing_tombstones=1)

    def test_protected_values_becoming_public_or_differently_protected(self):
        _, mid = self.record("permissions", details=[Detail("field", "Field", "text")])
        self.fork()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("UPDATE memories SET permission = 'private-summary-access' WHERE id = ?", (mid,))
            db.execute("UPDATE fields SET permission = 'private-field-access' WHERE memory_id = ?", (mid,))
            db.commit()
        self.check(summary_permissions_changed=1, field_permissions_changed=1)
        self.assertFalse(compare_snapshots(self.reference, self.candidate)["blocked"])
        with closing(sqlite3.connect(self.candidate / "memory.db")) as db:
            db.execute("UPDATE fields SET permission = 'different'")
            db.commit()
        self.check(summary_permissions_changed=1, field_permissions_changed=1)

    def test_erased_study_card_and_review_history(self):
        study = StudyLedgerService(self.svc)
        mid = self.capture(study)
        self.fork()
        study.submit_recall_attempt(self.access, mid, "private-summary", now=2)
        changes = self.check()
        self.assertEqual(changes["review_attempts_missing"], 1)
        self.assertEqual(changes["review_schedules_changed"], 1)
        study.forget_note(self.access, mid, erase_text=True, now=3)
        changes = self.check(
            forgotten_memories=1, hidden_points=1, erased_points=1, missing_tombstones=1,
            forgotten_study_cards=1, erased_study_cards=1,
        )
        self.assertEqual(changes["study_cards_changed"], 1)

    def test_glossary_only_sidecars_and_missing_sidecar(self):
        self.fork()
        old = StudyGlossary(self.candidate / "memory.study.db")
        old.upsert_term(self.access.owner, self.access.project, "private-key", "private-term", now=0)
        self.assertEqual(self.check(study_presence_mismatch=1)["study_terms_added"], 1)
        new = StudyLedgerService(self.svc)
        new.glossary.upsert_term(self.access.owner, self.access.project, "private-key", "corrected", now=1)
        self.capture(new)
        changes = self.check()
        self.assertEqual(changes["study_terms_changed"], 1)
        self.assertEqual(changes["study_cards_missing"], 1)
        self.assertEqual(changes["review_schedules_missing"], 1)

    def test_schema_compatibility_and_no_implicit_creation_or_migration(self):
        study = StudyLedgerService(self.svc)
        mid = self.capture(study)
        study.submit_recall_attempt(self.access, mid, "private-summary", now=2)
        self.fork()
        with closing(sqlite3.connect(self.candidate / "memory.study.db")) as db:
            for table, missing in (
                ("study_cards", "concepts_auto"),
                ("study_cards", "thumbnail_data_url"),
                ("review_attempts", "memory_version"),
            ):
                columns = [r[1] for r in db.execute(f"PRAGMA table_info({table})") if r[1] != missing]
                db.execute(f"ALTER TABLE {table} RENAME TO original_{table}")
                db.execute(f"CREATE TABLE {table} AS SELECT {','.join(columns)} FROM original_{table}")
                db.execute(f"DROP TABLE original_{table}")
            db.commit()
        self.assertFalse(any(self.check().values()))
        with closing(sqlite3.connect(self.candidate / "memory.db")) as db:
            db.execute("PRAGMA user_version=3")
        with self.assertRaises(ValueError):
            compare_snapshots(self.candidate, self.reference)
        with self.assertRaises(sqlite3.OperationalError):
            compare_snapshots(self.reference, self.reference / "absent")
        self.assertFalse((self.reference / "absent").exists())
