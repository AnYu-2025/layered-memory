# SPDX-License-Identifier: MIT
"""Upgrade and rotate whole-database backups without changing their contents."""

import hashlib
import json
import os
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO, TextIOWrapper
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, MemoryService, backup
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService


try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None


@unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
class BackupRekeyTests(unittest.TestCase):
    old = "  old-secret-原  "
    new = "  new-secret-新  "
    wrong = "incorrect-secret"
    private_text = "confidential-transcript"

    @classmethod
    def setUpClass(cls):
        # Keep only immutable archives. Rekey must work without the live databases.
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "seed.db"
            study = StudyLedgerService(MemoryService(db))
            study.capture_note(
                Access("student", "s", "cs", frozenset(DEFAULT_PERMS)),
                source_key="dns", canonical_key="dns", question="DNS port?",
                raw_transcript=cls.private_text, summary="DNS 53", now=1,
            )
            plain = Path(tmp) / "seed.zip"
            sealed = Path(tmp) / "seed.lmb"
            cls.legacy_manifest = backup.create_backup(db, plain)
            cls.manifest = backup.create_backup(db, sealed, password=cls.old)
            cls.plain = plain.read_bytes()
            cls.sealed = sealed.read_bytes()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "旧 #1.lmb"
        self.output = self.root / "新 #2.lmb"
        self.source.write_bytes(self.sealed)

    def assert_private(self, text):
        for marker in (self.old.strip(), self.new.strip(), self.wrong, self.private_text):
            self.assertNotIn(marker, text)

    def assert_encrypted(self, path):
        self.assertFalse(zipfile.is_zipfile(path))
        data = path.read_bytes()
        for marker in (b"SQLite format 3", b"manifest.json", b"memory.study.db", self.private_text.encode(),
                       self.old.strip().encode(), self.new.strip().encode()):
            self.assertFalse(marker in data, "Rekey exposed plaintext")
        if os.name == "posix":
            self.assertEqual(path.stat().st_mode & 0o077, 0)

    def assert_rejected(self, *, password=None, new_password=new, output=None):
        before = self.source.read_bytes()
        entries = set(self.root.iterdir())
        with self.assertRaises(backup.BackupError) as error:
            backup.rekey_backup(self.source, output or self.output, password=password, new_password=new_password)
        self.assert_private(str(error.exception))
        self.assertEqual(set(self.root.iterdir()), entries)
        self.assertEqual(self.source.read_bytes(), before)

    def invoke(self, *args, expected=0):
        command = ["rekey", str(self.source), "-o", str(self.output), *map(str, args)]
        original = self.source.read_bytes()
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = backup.main(command)
        self.assert_private(out.getvalue() + err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual(self.source.read_bytes(), original)
        if expected:
            self.assertTrue(err.getvalue().strip())
            self.assertEqual(out.getvalue(), "")
            self.assertFalse(self.output.exists())
            return None
        return json.loads(out.getvalue())

    def test_upgrade_preserves_manifest_and_both_database_files_byte_for_byte(self):
        self.source.write_bytes(self.plain)
        result = backup.rekey_backup(self.source, self.output, new_password=self.new.encode())
        self.assertEqual(result, self.legacy_manifest)
        self.assertEqual(self.source.read_bytes(), self.plain)
        self.assertEqual(set(self.root.iterdir()), {self.source, self.output})
        self.assert_encrypted(self.output)
        restored = self.root / "restored"
        self.assertEqual(backup.restore_backup(self.output, restored, password=self.new), result)
        with zipfile.ZipFile(self.source) as archive:
            for name in ("memory.db", "memory.study.db"):
                self.assertEqual((restored / name).read_bytes(), archive.read(name))

    def test_rotation_leaves_source_readable_and_revokes_old_password_on_copy(self):
        result = backup.rekey_backup(self.source, self.output, password=self.old.encode(), new_password=self.new)
        self.assertEqual(result, self.manifest)
        self.assertEqual(self.source.read_bytes(), self.sealed)
        self.assertEqual(set(self.root.iterdir()), {self.source, self.output})
        self.assert_encrypted(self.output)
        self.assertEqual(backup.verify_backup(self.source, password=self.old), self.manifest)
        self.assertEqual(backup.verify_backup(self.output, password=self.new.encode()), self.manifest)
        for password in (None, self.old):
            with self.assertRaises(backup.BackupError):
                backup.verify_backup(self.output, password=password)

    def test_requires_correct_source_password_and_rejects_plaintext_downgrade(self):
        for password in (None, self.wrong):
            self.assert_rejected(password=password)
        self.source.write_bytes(self.plain)
        self.assert_rejected(password=self.old)

    def test_requires_a_nonblank_different_new_password(self):
        self.assert_rejected(password=self.old, new_password=self.old.encode())
        self.assert_rejected(password=self.old, new_password=self.old)
        self.source.write_bytes(self.plain)
        for invalid in (None, "", b"", b"  ", "x" * 4097):
            self.assert_rejected(new_password=invalid)

    def test_damaged_ciphertext_or_truncated_tag_never_published(self):
        damaged = bytearray(self.sealed)
        damaged[len(damaged) // 2] ^= 1
        for data in (damaged, self.sealed[:-1]):
            self.source.write_bytes(data)
            self.assert_rejected(password=self.old)

    def test_upgrade_checks_digests_sqlite_and_pairing_before_publication(self):
        with zipfile.ZipFile(BytesIO(self.plain)) as archive:
            files = {name: archive.read(name) for name in archive.namelist()}
        for case in ("wrong digest", "invalid database", "missing paired sidecar"):
            with self.subTest(case=case):
                manifest = json.loads(files["manifest.json"])
                payload = files.copy()
                if case == "missing paired sidecar":
                    del payload["memory.study.db"]
                    del manifest["files"]["memory.study.db"]
                elif case == "wrong digest":
                    manifest["files"]["memory.db"]["sha256"] = "0" * 64
                else:
                    data = b"x" * len(payload["memory.db"])
                    payload["memory.db"] = data
                    manifest["files"]["memory.db"]["sha256"] = hashlib.sha256(data).hexdigest()
                payload["manifest.json"] = json.dumps(manifest).encode()
                with zipfile.ZipFile(self.source, "w") as archive:
                    for name, data in payload.items():
                        archive.writestr(name, data)
                self.assert_rejected()

    def test_existing_targets_and_missing_parent_are_untouched(self):
        self.output.write_bytes(b"keep")
        for target in (self.source, self.output, self.root, self.root / "absent" / "new.lmb"):
            self.assert_rejected(password=self.old, output=target)
        self.assertEqual(self.output.read_bytes(), b"keep")

    def test_competing_writer_during_flush_keeps_its_file(self):
        original_fsync = os.fsync

        def concurrent_publish(fd):
            original_fsync(fd)
            if not self.output.exists():
                self.output.write_bytes(b"other writer")

        with patch("os.fsync", concurrent_publish), self.assertRaises(backup.BackupError):
            backup.rekey_backup(self.source, self.output, password=self.old, new_password=self.new)
        self.assertEqual(self.output.read_bytes(), b"other writer")
        self.assertEqual(self.source.read_bytes(), self.sealed)
        self.assertEqual(set(self.root.iterdir()), {self.source, self.output})

    def test_corruption_on_disk_detected_before_publication(self):
        original_fsync = os.fsync
        damaged = []

        def damage_staged_output(fd):
            original_fsync(fd)
            for path in self.root.rglob("*"):
                if path.is_file() and path != self.source:
                    self.assert_encrypted(path)
                    if os.path.samestat(path.stat(), os.fstat(fd)):
                        # Simulate a storage fault after writing the authentication tag.
                        with path.open("r+b") as stream:
                            stream.truncate(path.stat().st_size - 1)
                        damaged.append(path)

        with patch("os.fsync", damage_staged_output):
            self.assert_rejected(password=self.old)
        self.assertEqual(len(damaged), 1)

    @unittest.skipUnless(os.name == "posix", "symlink creation may require privileges")
    def test_existing_and_dangling_symlinks_are_untouched(self):
        for target in (self.source, self.root / "missing"):
            self.output.symlink_to(target)
            self.assert_rejected(password=self.old)
            self.assertEqual(self.output.readlink(), target)
            self.output.unlink()

    def test_cli_distinct_password_files_preserve_spaces(self):
        old_file = self.root / "old.txt"
        new_file = self.root / "new.txt"
        old_file.write_bytes(self.old.encode() + b"\r\n")
        new_file.write_bytes(self.new.encode() + b"\n")
        args = ["--password-file", old_file, "--new-password-file", new_file]
        self.assertEqual(self.invoke(*args), self.manifest)
        self.assertEqual(backup.verify_backup(self.output, password=self.new), self.manifest)

    def test_cli_plaintext_upgrade_accepts_new_password_from_stdin(self):
        self.source.write_bytes(self.plain)
        with patch("sys.stdin", TextIOWrapper(BytesIO(self.new.encode() + b"\n"))):
            self.assertEqual(self.invoke("--new-password-file", "-"), self.legacy_manifest)
        self.assertEqual(backup.verify_backup(self.output, password=self.new), self.legacy_manifest)

    def test_cli_rejects_two_stdin_passwords(self):
        with patch("sys.stdin", TextIOWrapper(BytesIO(self.old.encode() + b"\n"))) as stdin:
            self.invoke("--password-file", "-", "--new-password-file", "-", expected=2)
            self.assertEqual(stdin.buffer.tell(), 0)

    def test_cli_prompts_for_old_password_once_and_new_password_twice(self):
        with patch("getpass.getpass", side_effect=[self.old, self.new, self.new]) as prompt:
            self.assertEqual(self.invoke("--encrypt"), self.manifest)
            self.assertEqual(prompt.call_count, 3)
        self.assertEqual(backup.verify_backup(self.output, password=self.new), self.manifest)

    def test_cli_prompt_failure_or_malformed_credentials_do_not_publish(self):
        self.source.write_bytes(self.plain)
        with patch("getpass.getpass", side_effect=[self.new, self.wrong]):
            self.invoke(expected=2)
        with patch("getpass.getpass", side_effect=EOFError):
            self.invoke(expected=2)
        new_file = self.root / "new.txt"
        for invalid in (b"", b"\r\n", self.new.encode() + b"\nsecond line\n"):
            new_file.write_bytes(invalid)
            self.invoke("--new-password-file", new_file, expected=2)
        self.source.write_bytes(self.sealed)
        new_file.write_bytes(self.new.encode())
        old_file = self.root / "old.txt"
        old_file.write_bytes(self.wrong.encode())
        self.invoke("--password-file", old_file, "--new-password-file", new_file, expected=2)
