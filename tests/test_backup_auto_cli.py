# SPDX-License-Identifier: MIT
"""End-to-end CLI contracts for scheduled encrypted backups and retention."""

import json
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, MemoryService
from layered_memory.backup import main
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None

needs_crypto = unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")


class AutoBackupCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "记忆 #1%.db"
        self.service = MemoryService(self.db)
        self.access = Access("PRIVATE-owner", "PRIVATE-session", "PRIVATE-course", frozenset(DEFAULT_PERMS))
        self.folder = self.root / "定时备份"
        self.key = self.root / "passphrase"
        self.key.write_bytes(b"PRIVATE-test-password\r\n")
        self.options = ("--dir", self.folder, "--password-file", self.key)
        self.auto = ("auto", "--db", self.db, *self.options)

    def invoke(self, *args, expected=0):
        with (redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err,
              patch("getpass.getpass", side_effect=AssertionError("unexpected interactive password prompt"))):
            status = main([str(arg) for arg in args])
        text = out.getvalue() + err.getvalue()
        self.assertNotIn("PRIVATE-", text)
        self.assertNotIn("Traceback", text)
        self.assertEqual(status, expected, err.getvalue())
        if expected:
            self.assertTrue(err.getvalue().strip())
            self.assertEqual(out.getvalue(), "")
            return None
        return json.loads(out.getvalue())

    def create_one(self, *extra):
        result = self.invoke(*self.auto, *extra)
        self.assertIs(result["created"], True)
        name = result["archive"]
        self.assertRegex(name, r"^lm-auto-.+\.lmb$")
        self.assertEqual(Path(name).name, name)
        archive = self.folder / name
        self.assertEqual(list(self.folder.glob("*.lmb")), [archive])
        self.assertFalse(zipfile.is_zipfile(archive))
        return archive

    def test_parser_requires_password_file_and_exclusive_sidecar_mode(self):
        auto = ["auto", "--db", str(self.db), "--dir", str(self.folder)]
        for args, required in (
            (auto, "--password-file"),
            (["prune", "--dir", str(self.folder)], "--password-file"),
            (auto + ["--password-file", str(self.key), "--sidecar", str(self.db), "--primary-only"], "--primary-only"),
        ):
            with self.subTest(args=args), redirect_stderr(StringIO()) as err:
                with self.assertRaises(SystemExit) as ex:
                    main(args)
                self.assertEqual(ex.exception.code, 2)
                self.assertIn(required, err.getvalue())
        self.assertFalse(list(self.folder.glob("*.lmb")))

    def test_unusable_password_files_never_fall_back_to_plaintext(self):
        self.key.unlink()
        self.invoke(*self.auto, expected=2)
        for raw in (b"  \r\n", b"PRIVATE-first\nPRIVATE-second\n"):
            self.key.write_bytes(raw)
            self.invoke(*self.auto, expected=2)
        self.assertFalse(list(self.folder.glob("*.lmb")))

    def test_invalid_interval_or_retention_policy_cannot_publish(self):
        for args in (("--interval-hours", "0"), ("--interval-hours", "-1"), ("--keep-last", "0"),
                     ("--keep-daily", "-1"), ("--min-age-hours", "-1")):
            with self.subTest(args=args):
                self.invoke(*self.auto, "--prune", *args, expected=2)
        self.assertFalse(list(self.folder.glob("*.lmb")))

    @needs_crypto
    def test_encrypted_dual_wal_round_trip_with_custom_sidecar(self):
        self.folder.mkdir()
        sidecar = self.root / "课程资料 #2.sqlite"
        study = StudyLedgerService(self.service, sidecar)
        with ExitStack() as stack:
            # Keep the pre-write snapshots open so the backup must include WAL pages.
            for path in (self.db, sidecar):
                reader = stack.enter_context(closing(sqlite3.connect(path)))
                self.assertEqual(reader.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
                reader.execute("BEGIN")
                reader.execute("SELECT count(*) FROM sqlite_master").fetchone()
            note = study.capture_note(
                self.access, question="PRIVATE-question", raw_transcript="PRIVATE-notes",
                source_key="PRIVATE-source", summary="DNS 53", canonical_key="PRIVATE-topic",
                reflection="PRIVATE-reflection", now=1,
            )
            study.submit_recall_attempt(self.access, note["memory_id"], "DNS 53", now=2)
            expected = study.get_workspace_snapshot(self.access, now=3)
            for path in (self.db, sidecar):
                self.assertGreater(Path(str(path) + "-wal").stat().st_size, 32)
            archive = self.create_one("--sidecar", sidecar, "--interval-hours", 1, "--prune")
        for path in self.folder.rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                for marker in (b"PRIVATE-", b"SQLite format 3", b"manifest.json", b"DNS 53"):
                    self.assertFalse(marker in data, f"unexpected plaintext in {path.name}")
        target = self.root / "restored"
        result = self.invoke("restore", archive, "--to", target, "--password-file", self.key)
        self.assertEqual(set(result["files"]), {"memory.db", "memory.study.db"})
        restored = StudyLedgerService(MemoryService(target / "memory.db"))
        self.assertEqual(restored.get_workspace_snapshot(self.access, now=3), expected)
        ticket = restored.reveal_reflection_ticket(self.access, note["memory_id"], 1, now=3)
        self.assertEqual(ticket["values"]["reflection"], "PRIVATE-reflection")

    @needs_crypto
    def test_primary_only_skips_until_due_without_replacing_the_archive(self):
        study = StudyLedgerService(self.service)
        study.capture_note(
            self.access, question="PRIVATE-question", raw_transcript="PRIVATE-notes",
            source_key="PRIVATE-source", summary="DNS 53", canonical_key="PRIVATE-topic", now=1,
        )
        archive = self.create_one("--primary-only")
        before = archive.read_bytes()
        self.service.record_point(self.access, "PRIVATE-new", "PRIVATE-text", source_key="new", now=2)
        result = self.invoke(*self.auto, "--primary-only")
        self.assertIs(result["created"], False)
        self.assertEqual(list(self.folder.glob("*.lmb")), [archive])
        self.assertEqual(archive.read_bytes(), before)
        manifest = self.invoke("verify", archive, "--password-file", self.key)
        self.assertEqual(set(manifest["files"]), {"memory.db"})

    @needs_crypto
    def test_wrong_password_rejected_before_skip_or_prune(self):
        archive = self.create_one()
        before = archive.read_bytes()
        self.key.write_bytes(b"PRIVATE-wrong-password\n")
        self.invoke(*self.auto, expected=2)
        self.invoke("prune", *self.options, expected=2)
        self.assertEqual(list(self.folder.glob("*.lmb")), [archive])
        self.assertEqual(archive.read_bytes(), before)

    @needs_crypto
    def test_directory_cannot_be_reused_by_another_database(self):
        archive = self.create_one()
        before = archive.read_bytes()
        other = self.root / "other.db"
        MemoryService(other)
        self.invoke("auto", "--db", other, *self.options, expected=2)
        self.assertEqual(list(self.folder.glob("*.lmb")), [archive])
        self.assertEqual(archive.read_bytes(), before)

    @needs_crypto
    def test_prune_previews_and_executes_only_the_matching_empty_plan(self):
        archive = self.create_one()
        before = archive.read_bytes()
        args = ("prune", *self.options, "--keep-last", 1, "--keep-daily", 2, "--keep-weekly", 3,
                "--keep-monthly", 4, "--min-age-hours", 1)
        plan = self.invoke(*args)
        self.assertIs(plan["executed"], False)
        self.assertTrue(plan["plan_id"])
        self.assertEqual(archive.read_bytes(), before)
        self.invoke(*args, "--execute", expected=2)
        self.invoke(*args, "--expect-plan", plan["plan_id"], expected=2)
        self.invoke(*args, "--execute", "--expect-plan", "invalid", expected=2)
        result = self.invoke(*args, "--execute", "--expect-plan", plan["plan_id"])
        self.assertIs(result["executed"], True)
        self.assertEqual(list(self.folder.glob("*.lmb")), [archive])
        self.assertEqual(archive.read_bytes(), before)
