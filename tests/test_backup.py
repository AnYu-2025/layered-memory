# SPDX-License-Identifier: MIT
"""Whole-database backup contracts across SQLite, StudyLedger and the filesystem."""

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
import warnings
import zipfile
from contextlib import ExitStack, closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, Draft, MemoryService, backup
from layered_memory.backup import BackupError, create_backup, restore_backup, verify_backup
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_glossary import StudyGlossary, default_sidecar_path
from layered_memory.study_guardrail import StudyLedgerService


class BackupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "记忆 #1%.sqlite"
        self.svc = MemoryService(self.db)
        self.acc = Access("student", "lecture", "network", frozenset(DEFAULT_PERMS))
        self.archive = self.root / "snapshot.zip"
        self.target = self.root / "restored"

    def test_manifest_matches_payload_and_private_permissions(self):
        self.svc.record_point(self.acc, "private prompt", "private response", source_key="source")
        created = create_backup(self.db, self.archive)
        verified = verify_backup(self.archive)
        restored = restore_backup(self.archive, self.target)
        with zipfile.ZipFile(self.archive) as z:
            self.assertCountEqual(z.namelist(), ["manifest.json", "memory.db"])
            self.assertTrue(all(i.compress_type == zipfile.ZIP_STORED for i in z.infolist()))
            payload = z.read("memory.db")
            manifest = json.loads(z.read("manifest.json"))
        self.assertNotIn("private response", str(manifest))
        for report in (manifest, created, verified, restored):
            self.assertEqual(set(report["files"]), {"memory.db"})
            meta = report["files"]["memory.db"]
            self.assertEqual(meta["size"], len(payload))
            self.assertEqual(meta["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertFalse((self.target / "memory.study.db").exists())
        if os.name == "posix":
            for path in (self.archive, self.target, self.target / "memory.db"):
                self.assertEqual(path.stat().st_mode & 0o077, 0, path)

    def test_restored_owners_permissions_and_tombstones_survive_later_edits(self):
        other = replace(self.acc, owner="other")
        point = self.svc.record_point(other, "q", "a", source_key="same", now=1)
        mid = self.svc.consolidate(
            other, point, Draft("private fact", "f", permission="memory:confirm"),
            admission_score=1, now=1,
        ).memory_id
        old = self.svc.record_point(self.acc, "old", "removed", source_key="same", now=1)
        self.assertTrue(self.svc.erase_point_text(self.acc, old, now=2))
        create_backup(self.db, self.archive)
        self.assertTrue(self.svc.forget_memory(other, mid, now=3, erase_text=True))
        restore_backup(self.archive, self.target)
        recovered = MemoryService(self.target / "memory.db")
        self.assertEqual(recovered.get_memory(other, mid, now=4).summary, "private fact")
        self.assertIsNone(recovered.get_memory(self.acc, mid, now=4))
        self.assertIsNone(recovered.get_memory(replace(other, permissions=frozenset()), mid, now=4))
        with self.assertRaisesRegex(ValueError, "forgotten source"):
            recovered.record_point(self.acc, "old", "removed", source_key="same", now=4)
        self.assertIsNone(self.svc.get_memory(other, mid, now=4))

    def test_open_wal_files_capture_committed_notes_and_review_state(self):
        study = StudyLedgerService(self.svc)
        with ExitStack() as stack:
            # Pin a read snapshot of each file before the writes. Idle WAL
            # connections can otherwise allow automatic checkpoints.
            sources = (self.db, study.sidecar_path)
            for path in sources:
                conn = stack.enter_context(closing(sqlite3.connect(path)))
                self.assertEqual(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
                conn.execute("BEGIN")
                conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
            card = study.capture_note(
                self.acc, source_key="dns", canonical_key="dns", question="port?",
                raw_transcript="DNS 54", summary="DNS 54", reflection="check transport", now=1,
            )
            mid = card["memory_id"]
            study.correct_note(self.acc, mid, 1, new_summary="DNS 53", now=2)
            study.submit_recall_attempt(self.acc, mid, "DNS 53", now=3)
            study.update_preferences("student", {"theme": "sepia"})
            study.glossary.upsert_term("student", "network", "dns", "DNS", ["域名系统"])
            expected = study.get_workspace_snapshot(self.acc, now=4)
            for path in sources:
                self.assertGreater(Path(str(path) + "-wal").stat().st_size, 32)
            report = create_backup(self.db, self.archive)
            self.assertEqual(set(report["files"]), {"memory.db", "memory.study.db"})
        restore_backup(self.archive, self.target)
        study2 = StudyLedgerService(MemoryService(self.target / "memory.db"))
        self.assertEqual(study2.get_workspace_snapshot(self.acc, now=4), expected)
        self.assertEqual(study2.get_preferences("student")["theme"], "sepia")
        self.assertTrue(study2.reveal_reflection_ticket(self.acc, mid, 2, now=4)["opened"])
        self.assertTrue(study2.confirm_after_recall(self.acc, mid, 2, now=4)["confirmed"])

    def test_explicit_sidecar_restored_at_default_path_and_can_be_excluded(self):
        custom = self.root / "other.sqlite"
        study = StudyLedgerService(self.svc, custom)
        study.update_preferences("student", {"theme": "dark"})
        create_backup(self.db, self.archive, sidecar_path=custom)
        restore_backup(self.archive, self.target)
        restored = self.target / "memory.db"
        self.assertEqual(StudyLedgerService(MemoryService(restored)).get_preferences("student")["theme"], "dark")
        primary_only = self.root / "primary.zip"
        create_backup(restored, primary_only, include_study=False)
        self.assertEqual(set(verify_backup(primary_only)["files"]), {"memory.db"})

    def test_commit_between_two_wal_snapshots_retries_both_reads(self):
        study = StudyLedgerService(self.svc)
        with closing(sqlite3.connect(self.db)) as writer:
            self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            original_open = backup._read_only
            starts = []
            written = []

            def on_statement(sql):
                if sql == "BEGIN":
                    starts.append(sql)
                    if len(starts) == 1:
                        written.append(self.svc.record_point(
                            self.acc, "q", "concurrent", source_key="concurrent", now=1,
                        ))

            def monitored_open(path, **kwargs):
                conn = original_open(path, **kwargs)
                if path == study.sidecar_path:
                    conn.set_trace_callback(on_statement)
                return conn

            with patch.object(backup, "_read_only", monitored_open):
                create_backup(self.db, self.archive)
        self.assertEqual(len(starts), 2)
        restore_backup(self.archive, self.target)
        replica = MemoryService(self.target / "memory.db")
        self.assertEqual(replica.read_point(self.acc, written[0]), ("q", "concurrent"))

    def test_glossary_only_sidecar(self):
        glossary = StudyGlossary(default_sidecar_path(self.db))
        glossary.upsert_term("student", "network", "dns", "DNS", ["域名系统"])
        create_backup(self.db, self.archive)
        restore_backup(self.archive, self.target)
        with closing(sqlite3.connect(self.target / "memory.study.db")) as db:
            self.assertEqual(db.execute("SELECT term FROM study_terms").fetchone(), ("DNS",))

    def test_reject_sidecar_from_unrelated_database(self):
        other = StudyLedgerService(MemoryService(self.root / "unrelated.db"))
        other.capture_note(
            self.acc, source_key="dns", canonical_key="dns", question="port?",
            raw_transcript="DNS 53", summary="DNS 53", now=1,
        )
        with self.assertRaisesRegex(BackupError, "do not match"):
            create_backup(self.db, self.archive, sidecar_path=other.sidecar_path)
        self.assertFalse(self.archive.exists())

    def test_absent_sqlite_paths_reserved_for_future_use(self):
        sidecar = default_sidecar_path(self.db)
        for target in (sidecar, Path(str(self.db) + "-wal"), Path(str(self.db) + "-journal"),
                       Path(str(sidecar) + "-shm")):
            with self.subTest(target=target), self.assertRaises(BackupError):
                create_backup(self.db, target, include_study=False)
            self.assertFalse(target.exists())

    def test_missing_input_never_creates_a_database_or_archive(self):
        missing = self.root / "missing.db"
        for db, sidecar in ((missing, None), (self.db, missing)):
            with self.subTest(db=db, sidecar=sidecar):
                with self.assertRaises((BackupError, OSError)):
                    create_backup(db, self.archive, sidecar_path=sidecar)
                self.assertEqual(set(self.root.iterdir()), {self.db})

    def test_unrelated_sqlite_not_accepted_as_main_or_study(self):
        unrelated = self.root / "other.db"
        with closing(sqlite3.connect(unrelated)) as db:
            db.execute("CREATE TABLE unrelated(name TEXT)")
        for db, sidecar in ((unrelated, None), (self.db, unrelated), (self.db, self.db)):
            with self.subTest(db=db, sidecar=sidecar), self.assertRaises(BackupError):
                create_backup(db, self.archive, sidecar_path=sidecar)
        self.assertEqual(set(self.root.iterdir()), {self.db, unrelated})

    def test_no_overwrite_of_archive_source_or_restore_directory(self):
        create_backup(self.db, self.archive)
        self.target.mkdir()
        with self.assertRaises((BackupError, OSError)):
            restore_backup(self.archive, self.target)
        sentinel = self.target / "memory.db"
        sentinel.write_bytes(b"keep")
        for path in (self.db, self.archive):
            before = path.read_bytes()
            with self.assertRaises((BackupError, OSError)):
                create_backup(self.db, path)
            self.assertEqual(path.read_bytes(), before)
        with self.assertRaises((BackupError, OSError)):
            restore_backup(self.archive, self.target)
        self.assertEqual(sentinel.read_bytes(), b"keep")
        self.assertEqual(set(self.root.iterdir()), {self.db, self.archive, self.target})

    def members(self):
        create_backup(self.db, self.archive)
        with zipfile.ZipFile(self.archive) as z:
            return {name: z.read(name) for name in z.namelist()}

    def assert_invalid(self, entries):
        before = set(self.root.iterdir())
        with zipfile.ZipFile(self.archive, "w", compression=zipfile.ZIP_STORED) as z:
            for name, data in entries:
                z.writestr(name, data)
        with self.assertRaises(BackupError):
            verify_backup(self.archive)
        with self.assertRaises(BackupError):
            restore_backup(self.archive, self.target)
        self.assertEqual(set(self.root.iterdir()), before)

    def test_repacked_changed_payload_is_detected_with_valid_zip_crc(self):
        files = self.members()
        data = bytearray(files["memory.db"])
        data[-1] ^= 1
        self.assert_invalid({**files, "memory.db": bytes(data)}.items())

    def test_invalid_database_with_matching_checksum_is_rejected(self):
        files = self.members()
        files["memory.db"] = b"x" * len(files["memory.db"])
        manifest = json.loads(files["manifest.json"])
        manifest["files"]["memory.db"]["sha256"] = hashlib.sha256(files["memory.db"]).hexdigest()
        files["manifest.json"] = json.dumps(manifest).encode()
        self.assert_invalid(files.items())

    def test_reject_duplicate_and_unexpected_members(self):
        files = self.members()
        for extra in ("memory.db", "manifest.json", "../extra.db", "sub/extra.db", "extra.db"):
            with self.subTest(extra=extra), warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
                self.assert_invalid([*files.items(), (extra, b"unexpected")])

    def test_reject_missing_members_and_malformed_manifest(self):
        files = self.members()
        for name in files:
            with self.subTest(only=name):
                self.assert_invalid([(name, files[name])])
        duplicate = b'{"files": {},' + files["manifest.json"][1:]
        for invalid in (b"{", b"[]", b"{}", duplicate, b"[" * 1024 + b"]" * 1024):
            with self.subTest(manifest=invalid):
                self.assert_invalid({**files, "manifest.json": invalid}.items())

    def test_sidecar_damage_does_not_publish_a_partial_restore(self):
        study = StudyLedgerService(self.svc)
        study.update_preferences("student", {"theme": "dark"})
        files = self.members()
        files["memory.study.db"] = files["memory.study.db"][:-1]
        self.assert_invalid(files.items())

    def test_truncated_archive_fails_closed(self):
        create_backup(self.db, self.archive)
        self.archive.write_bytes(self.archive.read_bytes()[:64])
        with self.assertRaises(BackupError):
            verify_backup(self.archive)
        with self.assertRaises(BackupError):
            restore_backup(self.archive, self.target)
        self.assertEqual(set(self.root.iterdir()), {self.db, self.archive})
