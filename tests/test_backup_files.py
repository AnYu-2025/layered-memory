# SPDX-License-Identifier: MIT
"""Backup staging and OS lock behavior with ordinary files, without encryption."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from layered_memory import backup_auto
from layered_memory.backup import BackupError
from layered_memory.backup_files import fingerprint, remove_checked


class CheckedRemovalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "old.lmb"
        self.path.write_bytes(b"original")
        self.expected = fingerprint(self.path)

    def staged(self):
        self.assertFalse(self.path.exists())
        entries = list(self.root.glob(".lm-retire-*/old.lmb"))
        self.assertEqual(len(entries), 1)
        return entries[0]

    def test_changed_bytes_with_same_size_and_timestamp_rejected(self):
        info = self.path.stat()
        self.path.write_bytes(b"modified")
        os.utime(self.path, ns=(info.st_atime_ns, info.st_mtime_ns))
        with self.assertRaises(BackupError):
            remove_checked(self.path, self.expected)
        self.assertEqual(self.path.read_bytes(), b"modified")
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_same_size_mutation_inside_pre_unlink_check_is_preserved(self):
        def edit_staged():
            staged = self.staged()
            info = staged.stat()
            staged.write_bytes(b"modified")
            os.utime(staged, ns=(info.st_atime_ns, info.st_mtime_ns))

        with self.assertRaises(BackupError):
            remove_checked(self.path, self.expected, before_unlink=edit_staged)
        self.assertEqual(self.path.read_bytes(), b"modified")
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_replacement_with_identical_bytes_during_staging_is_not_removed(self):
        moved = self.root / "moved"

        def replace_staged():
            staged = self.staged()
            info = staged.stat()
            staged.rename(moved)
            staged.write_bytes(moved.read_bytes())
            os.utime(staged, ns=(info.st_atime_ns, info.st_mtime_ns))

        with self.assertRaises(BackupError):
            remove_checked(self.path, self.expected, before_unlink=replace_staged)
        self.assertEqual(fingerprint(moved), self.expected)
        self.assertEqual(self.path.read_bytes(), b"original")
        self.assertFalse(self.path.samefile(moved))

    def test_interruption_restores_the_reviewed_file(self):
        def cancel():
            self.assertEqual(fingerprint(self.staged()), self.expected)
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            remove_checked(self.path, self.expected, before_unlink=cancel)
        self.assertEqual(fingerprint(self.path), self.expected)
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_interruption_with_reused_original_name_preserves_both_files(self):
        def cancel_after_new_upload():
            self.assertEqual(fingerprint(self.staged()), self.expected)
            self.path.write_bytes(b"new upload")
            raise BackupError("retained copy unavailable")

        with self.assertRaises(BackupError) as error:
            remove_checked(self.path, self.expected, before_unlink=cancel_after_new_upload)
        self.assertEqual(self.path.read_bytes(), b"new upload")
        preserved, = self.root.glob(".lm-retire-*/old.lmb")
        self.assertEqual(fingerprint(preserved), self.expected)
        self.assertIn(str(preserved), str(error.exception))

    def test_successful_cleanup_does_not_touch_new_upload_at_original_path(self):
        def new_upload():
            self.assertEqual(fingerprint(self.staged()), self.expected)
            self.path.write_bytes(b"new upload")

        remove_checked(self.path, self.expected, before_unlink=new_upload)
        self.assertEqual(self.path.read_bytes(), b"new upload")
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_unexpected_sibling_survives_without_masking_an_interruption(self):
        def interrupt():
            unrelated = self.staged().with_name("unrelated")
            unrelated.write_bytes(b"other data")
            raise BackupError("preserve original error")

        with self.assertRaisesRegex(BackupError, "preserve original error"):
            remove_checked(self.path, self.expected, before_unlink=interrupt)
        self.assertEqual(fingerprint(self.path), self.expected)
        sibling, = self.root.glob(".lm-retire-*/unrelated")
        self.assertEqual(sibling.read_bytes(), b"other data")

    def test_directory_replacing_staged_archive_is_never_removed_recursively(self):
        moved = self.root / "moved"

        def replace_with_directory():
            staged = self.staged()
            staged.rename(moved)
            (staged / "other").mkdir(parents=True)
            (staged / "other" / "notes").write_bytes(b"unrelated data")

        with self.assertRaises(BackupError):
            remove_checked(self.path, self.expected, before_unlink=replace_with_directory)
        self.assertEqual(fingerprint(moved), self.expected)
        self.assertEqual((self.staged() / "other" / "notes").read_bytes(), b"unrelated data")


class BackupDirectoryLockTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "managed"

    def child_attempt(self):
        # Explicitly import this checkout even under discovery via PYTHONPATH.
        code = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from layered_memory.backup import BackupError
from layered_memory.backup_auto import _locked
try:
    with _locked(Path(sys.argv[2]), create=False):
        print("acquired")
except BackupError:
    print("busy")
"""
        source = Path(backup_auto.__file__).resolve().parents[1]
        proc = subprocess.run(
            [sys.executable, "-S", "-c", code, str(source), str(self.root)],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_cross_process_exclusion_and_release_after_failure(self):
        lock = self.root / backup_auto._LOCK
        with self.assertRaisesRegex(RuntimeError, "aborted"):
            with backup_auto._locked(self.root, create=True):
                self.assertEqual(self.child_attempt(), "busy")
                original = lock.stat()
                raise RuntimeError("aborted")
        self.assertEqual(self.child_attempt(), "acquired")
        self.assertTrue(os.path.samestat(original, lock.stat()))

    def test_nonempty_lock_path_is_never_truncated(self):
        self.root.mkdir()
        lock = self.root / backup_auto._LOCK
        lock.write_bytes(b"unrelated data")
        with self.assertRaises(BackupError), backup_auto._locked(self.root, create=True):
            self.fail("existing user file was accepted as a lock")
        self.assertEqual(lock.read_bytes(), b"unrelated data")
