# SPDX-License-Identifier: MIT
"""Recoverability across generation changes, missing files, WAL and legacy ledgers."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import closing
from pathlib import Path

from layered_memory import Access, MemoryService
from layered_memory.backup import BackupError, create_backup, restore_backup, verify_backup
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.doctor import run_doctor
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_transaction import PairMismatch, generation, paired_transaction


class BackupPairingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "notes.db"
        self.svc = MemoryService(self.db)
        self.study = StudyLedgerService(self.svc)
        self.side = self.study.sidecar_path
        self.acc = Access("student", "lab", "cs", frozenset(DEFAULT_PERMS))
        self.archive = self.root / "notes.lmb"
        self.target = self.root / "restored"
        note = self.study.capture_note(
            self.acc, raw_transcript="DNS 54", question="port?", source_key="dns",
            canonical_key="dns", summary="DNS 54", now=1,
        )
        self.mid = note["memory_id"]

    @staticmethod
    def marker(path):
        with closing(sqlite3.connect(path)) as db:
            return generation(db)

    def test_backup_during_paired_write_sees_only_the_committed_pair(self):
        for mode in ("delete", "wal"):
            with self.subTest(mode=mode):
                for path in (self.db, self.side):
                    with closing(sqlite3.connect(path)) as db:
                        self.assertEqual(db.execute(f"PRAGMA journal_mode={mode}").fetchone()[0], mode)
                before = self.study.get_workspace_snapshot(self.acc, now=3)
                version = before["cards"][0]["version"]
                archive = self.root / (mode + ".lmb")
                with paired_transaction(self.svc, self.side) as (tx, db):
                    # Interleave a backup after the primary UPDATE and before the sidecar UPDATE.
                    new = "DNS " + mode
                    self.assertEqual(tx.correct_summary(self.acc, self.mid, version, new, now=2), version + 1)
                    create_backup(self.db, archive)
                    db.execute("UPDATE study.study_cards SET raw_answer = ?", (new,))
                restored = self.target.with_name(mode)
                restore_backup(archive, restored)
                copy = StudyLedgerService(MemoryService(restored / "memory.db"))
                self.assertEqual(copy.get_workspace_snapshot(self.acc, now=3), before)
                self.assertEqual(self.svc.get_memory(self.acc, self.mid, now=3).summary, new)
                self.assertEqual(self.marker(self.db), self.marker(self.side))

    def test_older_matching_card_ids_do_not_hide_torn_commits(self):
        stale = self.root / "old.db"
        with closing(sqlite3.connect(self.side)) as src, closing(sqlite3.connect(stale)) as dest:
            src.backup(dest)
        self.study.correct_note(self.acc, self.mid, 1, new_summary="DNS 53", now=2)
        with self.assertRaisesRegex(BackupError, "commits do not match"):
            create_backup(self.db, self.archive, sidecar_path=stale)
        self.assertFalse(self.archive.exists())
        with closing(sqlite3.connect(stale)) as src, closing(sqlite3.connect(self.side)) as dest:
            src.backup(dest)
        report = run_doctor(self.db).to_dict()
        self.assertEqual(report["status"], "error")
        self.assertIn("study.pair", str(report))
        self.assertNotIn(self.marker(self.db), str(report))
        self.assertNotIn(self.marker(self.side), str(report))
        with self.assertRaises(PairMismatch):
            self.study.get_workspace_snapshot(self.acc, now=3)

    def test_repacked_backup_with_correct_digests_cannot_mix_or_omit_paired_files(self):
        old = create_backup(self.db, self.archive)
        with zipfile.ZipFile(self.archive) as archive:
            old_side = archive.read("memory.study.db")
        self.study.correct_note(self.acc, self.mid, 1, new_summary="DNS 53", now=2)
        latest = self.root / "latest.lmb"
        current = create_backup(self.db, latest)
        with zipfile.ZipFile(latest) as archive:
            primary = archive.read("memory.db")
        self.assertEqual(hashlib.sha256(old_side).hexdigest(), old["files"]["memory.study.db"]["sha256"])
        for omit in (False, True):
            with self.subTest(omit=omit):
                current["files"]["memory.study.db"] = old["files"]["memory.study.db"]
                with zipfile.ZipFile(self.archive, "w") as archive:
                    archive.writestr("memory.db", primary)
                    if omit:
                        del current["files"]["memory.study.db"]
                    else:
                        archive.writestr("memory.study.db", old_side)
                    archive.writestr("manifest.json", json.dumps(current))
                with self.assertRaises(BackupError):
                    verify_backup(self.archive)
                with self.assertRaises(BackupError):
                    restore_backup(self.archive, self.target)
                self.assertFalse(self.target.exists())

    def test_missing_paired_sidecar_requires_explicit_choice(self):
        moved = self.side.rename(self.root / "custom.sqlite")
        token = self.marker(self.db)
        with self.assertRaisesRegex(BackupError, "sidecar"):
            create_backup(self.db, self.archive)
        self.assertFalse(self.archive.exists())
        with self.assertRaises(PairMismatch):
            StudyLedgerService(self.svc)
        self.assertFalse(self.side.exists())
        create_backup(self.db, self.root / "both.lmb", sidecar_path=moved)
        create_backup(self.db, self.archive, include_study=False)
        self.assertEqual(self.marker(self.db), token)
        restore_backup(self.archive, self.target)
        replica = self.target / "memory.db"
        self.assertIsNone(self.marker(replica))
        self.assertIsNotNone(MemoryService(replica).get_memory(self.acc, self.mid, now=2))
        self.assertFalse((self.target / "memory.study.db").exists())

    def test_legacy_pair_remains_readable_and_first_write_enables_tracking(self):
        for path in (self.db, self.side):
            with closing(sqlite3.connect(path)) as db:
                db.execute("DROP TABLE memory_pair_state")
        create_backup(self.db, self.archive)
        restore_backup(self.archive, self.target)
        replica = self.target / "memory.db"
        study = StudyLedgerService(MemoryService(replica))
        self.assertEqual(study.get_workspace_snapshot(self.acc, now=3)["cards"][0]["summary"], "DNS 54")
        self.assertIsNone(self.marker(replica))
        study.correct_note(self.acc, self.mid, 1, new_summary="DNS 53", now=3)
        self.assertIsNotNone(self.marker(replica))
        self.assertEqual(self.marker(replica), self.marker(study.sidecar_path))
        self.assertEqual(run_doctor(replica).status, "ok")

    def test_invalid_marker_rejected_by_backup_and_doctor(self):
        with closing(sqlite3.connect(self.side)) as db:
            db.execute("DELETE FROM memory_pair_state")
            db.commit()
        with self.assertRaises(BackupError):
            create_backup(self.db, self.archive)
        self.assertEqual(run_doctor(self.db).status, "error")
        self.assertFalse(self.archive.exists())

    def test_missing_review_schedule_rejected_even_with_matching_generation(self):
        with closing(sqlite3.connect(self.side)) as db:
            db.execute("DELETE FROM review_schedule")
            db.commit()
        self.assertEqual(self.marker(self.db), self.marker(self.side))
        with self.assertRaisesRegex(BackupError, "review schedules"):
            create_backup(self.db, self.archive)
        self.assertFalse(self.archive.exists())
