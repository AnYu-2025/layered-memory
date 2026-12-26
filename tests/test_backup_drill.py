# SPDX-License-Identifier: MIT
"""Exercise encrypted restore drills using real SQLite snapshots and private scratch space."""

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, MemoryService, backup_drill
from layered_memory.backup import PRIMARY, STUDY, BackupError, create_backup, restore_backup
from layered_memory.backup_drill import drill_backup
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    HAS_CRYPTO = False
else:
    HAS_CRYPTO = True

PASSWORD = "PRIVATE-password"


class DrillCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="PRIVATE-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archive = self.root / "PRIVATE-档案 #1%.lmb"
        self.scratch = self.root / "临时 #2%"
        self.scratch.mkdir()
        override = patch.object(tempfile, "tempdir", str(self.scratch))
        override.start()
        self.addCleanup(override.stop)

    def tearDown(self):
        self.assertEqual(list(self.scratch.iterdir()), [])

    def rejected(self, *, password=PASSWORD, **options):
        with self.assertRaises(BackupError) as caught:
            drill_backup(self.archive, password=password, **options)
        error = caught.exception
        self.assertNotIn("PRIVATE-", str(error))
        self.assertNotRegex(str(error), r"[0-9a-f]{64}")
        self.assertTrue(error.__suppress_context__ or error.__context__ is None)
        self.assertEqual(list(self.scratch.iterdir()), [])


class DrillInputTests(DrillCase):
    def test_plaintext_or_missing_password_cannot_fall_back_to_plain_restore(self):
        db = self.root / PRIMARY
        MemoryService(db)
        create_backup(db, self.archive)
        for password in (PASSWORD, b"  ", "", None):
            with self.subTest(password_type=type(password)):
                self.rejected(password=password)

    def test_unexpected_digest_blocks_decryption(self):
        self.archive.write_bytes(b"PRIVATE-untrusted")
        with patch.object(backup_drill, "restore_backup") as restore:
            for expected in ("0" * 64, ""):
                self.rejected(expected_sha256=expected)
            restore.assert_not_called()

    def test_missing_or_linked_archive_rejected_before_restore(self):
        source = self.root / "source"
        source.write_bytes(b"PRIVATE-bytes")
        with patch.object(backup_drill, "restore_backup") as restore:
            self.rejected()
            os.link(source, self.archive)
            self.rejected()
            self.archive.unlink()
            try:
                self.archive.symlink_to(source)
            except OSError:
                self.skipTest("symlinks unavailable")
            self.rejected()
            restore.assert_not_called()
        self.assertEqual(source.read_bytes(), b"PRIVATE-bytes")


@unittest.skipUnless(HAS_CRYPTO, "requires layered-memory[backup]")
class EncryptedDrillTests(DrillCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            db, archive = Path(tmp) / PRIMARY, Path(tmp) / "sealed.lmb"
            study = StudyLedgerService(MemoryService(db))
            for path in (db, study.sidecar_path):
                with closing(sqlite3.connect(path)) as conn:
                    conn.execute("PRAGMA journal_mode=WAL")
            access = Access("PRIVATE-owner", "PRIVATE-session", "PRIVATE-course", frozenset(DEFAULT_PERMS))
            note = study.capture_note(
                access, question="PRIVATE-question", raw_transcript="PRIVATE-notes", source_key="PRIVATE-source",
                summary="DNS 53", canonical_key="PRIVATE-topic", reflection="PRIVATE-reflection", now=1,
            )
            study.submit_recall_attempt(access, note["memory_id"], "DNS 53", now=2)
            cls.manifest = create_backup(db, archive, password=PASSWORD)
            cls.ciphertext = archive.read_bytes()

    def setUp(self):
        super().setUp()
        self.archive.write_bytes(self.ciphertext)

    def test_dual_wal_drill_exercises_only_restored_files_and_returns_aggregates(self):
        live = {self.root / PRIMARY: b"PRIVATE-live", self.root / STUDY: b"PRIVATE-live-study"}
        for path, data in live.items():
            path.write_bytes(data)
        digest = hashlib.sha256(self.ciphertext).hexdigest()
        statements = []
        connect = sqlite3.connect

        def traced(*args, **kwargs):
            db = connect(*args, **kwargs)
            db.set_trace_callback(statements.append)
            return db

        with (patch.object(backup_drill, "restore_backup", wraps=restore_backup) as restore,
              patch.object(backup_drill, "run_doctor", wraps=backup_drill.run_doctor) as doctor,
              patch.object(sqlite3, "connect", side_effect=traced)):
            report = drill_backup(str(self.archive), password=PASSWORD.encode(), expected_sha256=digest)
        restore.assert_called_once()
        target = restore.call_args.args[1]
        self.assertTrue(target.is_relative_to(self.scratch))
        self.assertFalse(target.exists())
        doctor.assert_called_once_with(target / PRIMARY, deep=True)
        for schema in ("main", "study"):
            self.assertTrue(any(sql.startswith(f"INSERT INTO {schema}.lm_drill_") for sql in statements))
        self.assertIn("ROLLBACK", statements)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["created_at"], self.manifest["created_at"])
        self.assertIs(report["has_study"], True)
        self.assertGreaterEqual(report["duration_ms"], 0)
        self.assertGreaterEqual(report["doctor_warnings"], 0)
        self.assertEqual(report["checks"], {
            "restored_bytes": True, "sqlite_integrity": True, "deep_doctor": True, "write_rollback": True,
        })
        self.assertNotRegex(json.dumps(report), r"PRIVATE-|DNS 53|[0-9a-f]{64}|memory\.db|memory\.study\.db")
        self.assertEqual(self.archive.read_bytes(), self.ciphertext)
        for path, data in live.items():
            self.assertEqual(path.read_bytes(), data)

    def test_primary_only_allows_doctor_warnings_without_exposing_details(self):
        db = self.root / PRIMARY
        MemoryService(db)
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("DROP INDEX memory_group")
        archive = self.root / "primary.lmb"
        create_backup(db, archive, password=PASSWORD)
        before = db.read_bytes()
        report = drill_backup(archive, password=PASSWORD)
        self.assertIs(report["has_study"], False)
        self.assertGreater(report["doctor_warnings"], 0)
        self.assertNotIn("memory_group", json.dumps(report))
        self.assertEqual(db.read_bytes(), before)

    def test_wrong_password_and_corrupt_ciphertext_fail_closed(self):
        self.rejected(password="PRIVATE-wrong")
        self.archive.write_bytes(self.ciphertext[:-1] + bytes([self.ciphertext[-1] ^ 1]))
        self.rejected()

    def test_restored_database_must_still_match_manifest(self):
        for name in (PRIMARY, STUDY):
            def corrupt(source, target, **kwargs):
                result = restore_backup(source, target, **kwargs)
                with (target / name).open("ab") as db:
                    db.write(b"PRIVATE-unexpected")
                return result

            with (self.subTest(name=name), patch.object(backup_drill, "restore_backup", side_effect=corrupt),
                  patch.object(backup_drill, "run_doctor") as doctor):
                self.rejected()
                doctor.assert_not_called()

    def test_restore_failure_after_publication_cleans_plaintext(self):
        def fail_after_restore(source, target, **kwargs):
            restore_backup(source, target, **kwargs)
            raise OSError(f"PRIVATE-failure at {target}")

        with patch.object(backup_drill, "restore_backup", side_effect=fail_after_restore):
            self.rejected()

    def test_doctor_errors_block_even_sqlite_consistent_snapshots(self):
        db = self.root / PRIMARY
        MemoryService(db)
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("CREATE TABLE memory_audit_log (unexpected TEXT)")
        self.archive = self.root / "audit.lmb"
        create_backup(db, self.archive, password=PASSWORD)
        with patch.object(backup_drill, "_rollback_probe") as probe:
            self.rejected()
            probe.assert_not_called()

    def test_probe_error_does_not_leak_diagnostics_or_leave_plaintext(self):
        failure = sqlite3.DatabaseError("PRIVATE-name and PRIVATE-notes")
        with patch.object(backup_drill, "_rollback_probe", side_effect=failure) as probe:
            self.rejected()
            probe.assert_called_once()

    def test_archive_mutated_during_drill_even_with_preserved_metadata(self):
        def mutate(source, target, **kwargs):
            result = restore_backup(source, target, **kwargs)
            info = self.archive.stat()
            self.archive.write_bytes(self.ciphertext[:-1] + bytes([self.ciphertext[-1] ^ 1]))
            os.utime(self.archive, ns=(info.st_atime_ns, info.st_mtime_ns))
            return result

        with patch.object(backup_drill, "restore_backup", side_effect=mutate):
            self.rejected()

    def test_link_substituted_for_restored_copy_never_opens_live_database(self):
        live = self.root / PRIMARY

        def substitute(source, target, **kwargs):
            result = restore_backup(source, target, **kwargs)
            # Same bytes and digest as the manifest, but no longer an isolated copy.
            (target / PRIMARY).rename(live)
            os.link(live, target / PRIMARY)
            return result

        with (patch.object(backup_drill, "restore_backup", side_effect=substitute),
              patch.object(backup_drill, "run_doctor") as doctor):
            self.rejected()
            doctor.assert_not_called()
        self.assertEqual(hashlib.sha256(live.read_bytes()).hexdigest(), self.manifest["files"][PRIMARY]["sha256"])

    def test_replacement_during_deep_diagnostics_blocks_write_probe(self):
        doctor = backup_drill.run_doctor

        def replace_after_inspection(path, **kwargs):
            result = doctor(path, **kwargs)
            path.rename(self.root / "original")
            path.write_bytes(b"PRIVATE-other")
            return result

        with (patch.object(backup_drill, "run_doctor", side_effect=replace_after_inspection),
              patch.object(backup_drill, "_rollback_probe") as write):
            self.rejected()
            write.assert_not_called()
