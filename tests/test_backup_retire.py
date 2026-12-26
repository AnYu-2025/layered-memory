# SPDX-License-Identifier: MIT
"""Manual backup retirement requires a verified, unchanged encrypted replacement."""

import json
import os
import tempfile
import unittest
import zipfile
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, MemoryService, backup, backup_files, backup_retire
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None


@unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
class RetireBackupTests(unittest.TestCase):
    old_password = "PRIVATE-original 旧"
    new_password = "PRIVATE-rotation 新"

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            db = root / "live.db"
            study = StudyLedgerService(MemoryService(db))
            study.capture_note(
                Access("PRIVATE-student", "session", "course", frozenset(DEFAULT_PERMS)),
                question="port?", raw_transcript="PRIVATE-transcript", source_key="dns",
                canonical_key="dns", summary="PRIVATE-summary", now=1,
            )
            plain, old, new = (root / name for name in ("plain.zip", "old.lmb", "new.lmb"))
            cls.manifest = backup.create_backup(db, plain)
            backup.rekey_backup(plain, old, new_password=cls.old_password)
            backup.rekey_backup(old, new, password=cls.old_password, new_password=cls.new_password)
            cls.plain, cls.old, cls.new = plain.read_bytes(), old.read_bytes(), new.read_bytes()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.source = self.root / "PRIVATE-original #1.zip"
        self.replacement = self.root / "PRIVATE-轮换 #2.lmb"
        self.source.write_bytes(self.plain)
        self.replacement.write_bytes(self.new)

    def retire(self, **options):
        options.setdefault("new_password", self.new_password)
        return backup_retire.retire_backup(self.source, self.replacement, **options)

    def reject(self, **options):
        before = {p: p.read_bytes() for p in self.root.iterdir() if p.is_file()}
        with self.assertRaises(backup.BackupError):
            self.retire(**options)
        self.assertEqual({p: p.read_bytes() for p in self.root.iterdir() if p.is_file()}, before)

    def test_plain_preview_is_stable_private_and_non_destructive(self):
        result = self.retire()
        self.assertEqual(result, self.retire(new_password=self.new_password.encode()))
        self.assertFalse(result["executed"])
        self.assertFalse(result["source_encrypted"])
        self.assertTrue(result["replacement_encrypted"])
        self.assertEqual(result["bytes"], len(self.plain))
        self.assertEqual(result["replacement_bytes"], len(self.new))
        self.assertEqual(self.source.read_bytes(), self.plain)
        self.assertEqual(self.replacement.read_bytes(), self.new)
        report = json.dumps(result)
        self.assertNotIn("PRIVATE-", report)
        self.assertNotIn(self.root.name, report)
        for entry in self.manifest["files"].values():
            self.assertNotIn(entry["sha256"], report)

    def test_execution_removes_only_the_old_plain_or_encrypted_file(self):
        for content, password in ((self.plain, None), (self.old, self.old_password.encode())):
            with self.subTest(encrypted=password is not None):
                self.source.write_bytes(content)
                token = self.retire(password=password)["plan_id"]
                result = self.retire(password=password, execute=True, expected_plan_id=token)
                self.assertTrue(result["executed"])
                self.assertEqual(result["source_encrypted"], password is not None)
                self.assertEqual(result["plan_id"], token)
                self.assertEqual(list(self.root.iterdir()), [self.replacement])
                self.assertEqual(self.replacement.read_bytes(), self.new)
                self.assertEqual(backup.verify_backup(self.replacement, password=self.new_password), self.manifest)

    def test_incomplete_or_invalid_approval_never_removes_source(self):
        token = self.retire()["plan_id"]
        for execute, expected in ((True, None), (True, ""), (True, "invalid"), (False, token), ("false", token)):
            with self.subTest(execute=execute):
                self.reject(execute=execute, expected_plan_id=expected)

    def test_requires_valid_current_and_distinct_new_passwords(self):
        for invalid in (None, "", b" ", "wrong"):
            self.reject(new_password=invalid)
        self.source.write_bytes(self.old)
        self.reject()
        self.reject(password="wrong")
        self.replacement.write_bytes(self.old)
        self.reject(password=self.old_password, new_password=self.old_password.encode())

    def test_plaintext_replacement_and_invalid_archives_are_rejected(self):
        self.replacement.write_bytes(self.plain)
        self.reject()
        self.replacement.write_bytes(self.new[:-1])
        self.reject()
        self.replacement.write_bytes(self.new)
        self.source.write_bytes(self.plain[:-1])
        self.reject()

    def test_equal_database_bytes_do_not_excuse_different_manifests(self):
        with zipfile.ZipFile(BytesIO(self.plain)) as old, zipfile.ZipFile(self.source, "w") as changed:
            for name in old.namelist():
                data = old.read(name)
                if name == "manifest.json":
                    manifest = dict(json.loads(data), created_at="2000-01-01T00:00:00+00:00")
                    data = json.dumps(manifest).encode()
                changed.writestr(name, data)
        self.assertEqual(backup.verify_backup(self.source)["files"], self.manifest["files"])
        self.reject()

    def test_reserved_names_on_either_file_are_rejected_case_insensitively(self):
        for attr in ("source", "replacement"):
            original = getattr(self, attr)
            managed = original.rename(self.root / "Lm-AuTo-managed.lmb")
            setattr(self, attr, managed)
            self.reject()
            setattr(self, attr, managed.rename(original))

    def test_same_path_hardlinks_missing_and_nonregular_files_are_rejected(self):
        replacement = self.replacement
        for path in (self.source, self.root, self.root / "absent"):
            self.replacement = path
            self.reject()
        self.replacement = replacement
        for path in (self.source, self.replacement):
            link = self.root / "alias"
            link.hardlink_to(path)
            self.reject()
            link.unlink()

    @unittest.skipUnless(os.name == "posix", "symlink creation may require privileges")
    def test_symlinks_are_never_followed_for_retirement(self):
        for attr in ("source", "replacement"):
            path = getattr(self, attr)
            target = path.rename(self.root / "target")
            path.symlink_to(target)
            self.reject()
            self.assertTrue(path.is_symlink())
            path.unlink()
            target.rename(path)

    def test_moving_either_archive_invalidates_approval(self):
        token = self.retire()["plan_id"]
        for attr in ("source", "replacement"):
            original = getattr(self, attr)
            moved = original.rename(self.root / "moved")
            setattr(self, attr, moved)
            self.reject(execute=True, expected_plan_id=token)
            setattr(self, attr, moved.rename(original))

    def test_swapped_file_with_identical_bytes_and_mtime_invalidates_approval(self):
        for path in (self.source, self.replacement):
            token = self.retire()["plan_id"]
            info = path.stat()
            fresh = self.root / "fresh"
            fresh.write_bytes(path.read_bytes())
            os.utime(fresh, ns=(info.st_atime_ns, info.st_mtime_ns))
            fresh.replace(path)
            self.reject(execute=True, expected_plan_id=token)

    def test_source_changes_during_verification_invalidate_preview(self):
        def verify(path, **options):
            result = backup.verify_backup(path, **options)
            if path == self.replacement:
                self.source.write_bytes(b"new owner")
            return result

        with patch.object(backup_retire, "verify_backup", side_effect=verify):
            with self.assertRaises(backup.BackupError):
                self.retire()
        self.assertEqual(self.source.read_bytes(), b"new owner")

    def test_replacement_loss_during_quarantine_recovers_source(self):
        token = self.retire()["plan_id"]

        def fingerprint(path):
            if path == self.replacement and not self.source.exists():
                self.replacement.unlink()
            return backup_files.fingerprint(path)

        with patch.object(backup_retire, "fingerprint", side_effect=fingerprint):
            with self.assertRaises(backup.BackupError):
                self.retire(execute=True, expected_plan_id=token)
        self.assertEqual(list(self.root.iterdir()), [self.source])
        self.assertEqual(self.source.read_bytes(), self.plain)
