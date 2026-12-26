# SPDX-License-Identifier: MIT
"""Encrypted backup contracts through the public API and operator CLI."""

import json
import os
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, MemoryService
from layered_memory.backup import BackupError, create_backup, main, restore_backup, verify_backup
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService


try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None


@unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
class EncryptedBackupTests(unittest.TestCase):
    password = "  example-密钥-phrase  "
    wrong = "incorrect-example-phrase"

    @classmethod
    def setUpClass(cls):
        # Share immutable ciphertext across failure cases to keep KDF costs bounded.
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "seed.db"
            archive = Path(tmp) / "seed.lmb"
            MemoryService(db)
            create_backup(db, archive, password=cls.password)
            cls.sealed = archive.read_bytes()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "原始 #1.db"
        self.archive = self.root / "snapshot.lmb"
        self.target = self.root / "restored"
        self.access = Access("student", "s", "cs", frozenset(DEFAULT_PERMS))

    def invoke(self, *args, expected=0):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main([str(arg) for arg in args])
        combined = out.getvalue() + err.getvalue()
        for phrase in ("example-", self.wrong, "Traceback"):
            self.assertNotIn(phrase, combined)
        self.assertEqual(code, expected, err.getvalue())
        if expected:
            self.assertTrue(err.getvalue().strip())
            self.assertEqual(out.getvalue(), "")
            return None
        return json.loads(out.getvalue())

    def test_dual_wal_snapshot_roundtrip_and_no_plaintext(self):
        study = StudyLedgerService(MemoryService(self.db))
        with ExitStack() as stack:
            # Pin both pre-write snapshots to prevent SQLite from checkpointing
            # the new records before backup.
            for path in (self.db, study.sidecar_path):
                db = stack.enter_context(closing(sqlite3.connect(path)))
                self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
                db.execute("BEGIN")
                db.execute("SELECT count(*) FROM sqlite_master").fetchone()
            note = study.capture_note(
                self.access, question="DNS port?", source_key="dns", canonical_key="dns",
                raw_transcript="private-transcript", summary="DNS 53", reflection="private-reflection", now=1,
            )
            study.submit_recall_attempt(self.access, note["memory_id"], "DNS 53", now=2)
            study.update_preferences(self.access.owner, {"device_name": "private-device"})
            for path in (self.db, study.sidecar_path):
                self.assertGreater(Path(str(path) + "-wal").stat().st_size, 32)
            created = create_backup(self.db, self.archive, password=self.password)
        self.assertFalse(zipfile.is_zipfile(self.archive))
        data = self.archive.read_bytes()
        for marker in (b"SQLite format 3", b"manifest.json", b"memory.study.db",
                       b"private-transcript", b"private-reflection", b"private-device",
                       self.password.strip().encode()):
            self.assertFalse(marker in data, "Encrypted file contained plaintext metadata or data")
        if os.name == "posix":
            self.assertEqual(self.archive.stat().st_mode & 0o077, 0)
        self.assertEqual(set(created["files"]), {"memory.db", "memory.study.db"})
        self.assertNotIn(self.password.strip(), str(created))
        self.assertEqual(verify_backup(self.archive, password=self.password.encode()), created)
        self.assertEqual(restore_backup(self.archive, self.target, password=self.password), created)
        restored = StudyLedgerService(MemoryService(self.target / "memory.db"))
        self.assertEqual(restored.get_preferences(self.access.owner)["device_name"], "private-device")
        self.assertEqual(restored.get_workspace_snapshot(self.access, now=3),
                         study.get_workspace_snapshot(self.access, now=3))
        reflection = restored.reveal_reflection_ticket(self.access, note["memory_id"], 1, now=3)
        self.assertEqual(reflection["values"]["reflection"], "private-reflection")

    def test_large_repeated_snapshot_has_distinct_ciphertext_and_restores_last_record(self):
        svc = MemoryService(self.db)
        with svc.atomic() as tx:
            for index in range(80):
                answer = "x" * 15000 + str(index)
                point = tx.record_point(self.access, "q", answer, source_key=str(index), now=1)
        second = self.root / "second.lmb"
        first = create_backup(self.db, self.archive, password=self.password.encode())
        again = create_backup(self.db, second, password=self.password.encode())
        self.assertEqual(first["files"], again["files"])
        self.assertGreater(first["files"]["memory.db"]["size"], 1024 * 1024)
        # Compare an interior page, away from varying archive timestamps.
        self.assertNotEqual(self.archive.read_bytes()[65536:69632], second.read_bytes()[65536:69632])
        restore_backup(second, self.target, password=self.password)
        replica = MemoryService(self.target / "memory.db")
        self.assertEqual(replica.read_point(self.access, point, now=2), ("q", answer))

    def test_missing_and_wrong_password_never_publish(self):
        self.archive.write_bytes(self.sealed)
        for password in (None, self.wrong):
            with self.subTest(supplied=password is not None):
                with self.assertRaises(BackupError) as error:
                    verify_backup(self.archive, password=password)
                self.assertNotIn(self.wrong, str(error.exception))
                with self.assertRaises(BackupError) as error:
                    restore_backup(self.archive, self.target, password=password)
                self.assertNotIn(self.wrong, str(error.exception))
                self.assertEqual(list(self.root.iterdir()), [self.archive])
                self.assertEqual(self.archive.read_bytes(), self.sealed)

    def test_corruption_or_truncation_never_publishes_partial_files(self):
        for index in (0, len(self.sealed) // 2, len(self.sealed) - 1):
            with self.subTest(index=index):
                damaged = bytearray(self.sealed)
                damaged[index] ^= 1
                self.archive.write_bytes(damaged)
                with self.assertRaises(BackupError):
                    restore_backup(self.archive, self.target, password=self.password)
                self.assertEqual(list(self.root.iterdir()), [self.archive])
        self.archive.write_bytes(self.sealed[:-1])
        with self.assertRaises(BackupError):
            verify_backup(self.archive, password=self.password)

    def test_legacy_zip_requires_explicitly_unencrypted_mode(self):
        MemoryService(self.db)
        created = create_backup(self.db, self.archive)
        self.assertTrue(zipfile.is_zipfile(self.archive))
        self.assertEqual(verify_backup(self.archive), created)
        with self.assertRaises(BackupError):
            verify_backup(self.archive, password=self.password)
        with self.assertRaises(BackupError):
            restore_backup(self.archive, self.target, password=self.password)
        self.assertFalse(self.target.exists())

    def test_empty_password_cannot_downgrade_to_plaintext(self):
        MemoryService(self.db)
        for empty in ("", b""):
            with self.subTest(kind=type(empty)), self.assertRaises(BackupError):
                create_backup(self.db, self.archive, password=empty)
            self.assertEqual(list(self.root.iterdir()), [self.db])

    def test_existing_archive_and_restore_directory_are_preserved(self):
        MemoryService(self.db)
        self.archive.write_bytes(self.sealed)
        self.target.mkdir()
        sentinel = self.target / "memory.db"
        sentinel.write_bytes(b"preserve")
        with self.assertRaises(BackupError):
            create_backup(self.db, self.archive, password=self.password)
        with self.assertRaises(BackupError):
            restore_backup(self.archive, self.target, password=self.password)
        self.assertEqual(self.archive.read_bytes(), self.sealed)
        self.assertEqual(sentinel.read_bytes(), b"preserve")

    def test_password_file_cli_supports_crlf_and_preserves_spaces(self):
        MemoryService(self.db)
        password_file = self.root / "pass.txt"
        password_file.write_bytes(self.password.encode() + b"\r\n")
        args = ["--password-file", password_file]
        created = self.invoke("create", "--db", self.db, "-o", self.archive, *args)
        self.assertFalse(zipfile.is_zipfile(self.archive))
        self.assertEqual(verify_backup(self.archive, password=self.password), created)
        password_file.write_bytes(self.password.encode() + b"\n")
        self.assertEqual(self.invoke("verify", self.archive, *args), created)
        password_file.write_bytes(self.password.encode())
        self.assertEqual(self.invoke("restore", self.archive, "--to", self.target, *args), created)
        self.assertTrue((self.target / "memory.db").is_file())

    def test_cli_password_errors_do_not_disclose_secrets_or_create_output(self):
        MemoryService(self.db)
        password_file = self.root / "pass.txt"
        args = ["--password-file", password_file]
        for data in (None, b"", b"\n", self.password.encode() + b"\nsecond line\n"):
            with self.subTest(size=len(data) if data is not None else None):
                if data is not None:
                    password_file.write_bytes(data)
                self.invoke("create", "--db", self.db, "-o", self.archive, *args, expected=2)
                self.assertFalse(self.archive.exists())
        self.archive.write_bytes(self.sealed)
        password_file.write_bytes(self.wrong.encode())
        self.invoke("verify", self.archive, *args, expected=2)
        self.invoke("restore", self.archive, "--to", self.target, *args, expected=2)
        self.assertFalse(self.target.exists())

    def test_interactive_creation_confirms_password_before_publishing(self):
        MemoryService(self.db)
        command = ["create", "--db", self.db, "-o", self.archive, "--encrypt"]
        with patch("getpass.getpass", side_effect=[self.password, self.wrong]) as prompt:
            self.invoke(*command, expected=2)
            self.assertEqual(prompt.call_count, 2)
        self.assertFalse(self.archive.exists())
        with patch("getpass.getpass", return_value=self.password) as prompt:
            created = self.invoke(*command)
            self.assertEqual(prompt.call_count, 2)
            self.assertEqual(self.invoke("verify", self.archive, "--encrypt"), created)
            self.assertEqual(prompt.call_count, 3)
