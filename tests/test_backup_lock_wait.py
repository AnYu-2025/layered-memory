# SPDX-License-Identifier: MIT
"""Bounded directory lock waits with real OS contention and a deterministic clock."""

import errno
import os
import shutil
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from layered_memory import MemoryService, backup_auto
from layered_memory.backup import BackupError, STUDY, verify_backup
from layered_memory.backup_auto import _locked, auto_backup
from layered_memory.study_glossary import default_sidecar_path
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None


class Clock:
    def __init__(self):
        self.now = 1000.0
        self.delays = []
        self.on_sleep = None

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.delays.append(seconds)
        self.now += seconds
        callback, self.on_sleep = self.on_sleep, None
        if callback:
            callback()


class LockWaitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.folder = self.root / "备份 #1%"
        self.db = self.root / "source.db"
        self.clock = Clock()
        clock = patch.object(backup_auto, "time", self.clock)
        clock.start()
        self.addCleanup(clock.stop)

    def hold(self):
        owner = ExitStack()
        self.addCleanup(owner.close)
        owner.enter_context(_locked(self.folder, create=True))
        return owner

    def test_wait_must_be_an_integer_in_range_before_creating_directory(self):
        for value in (-1, 301, True, False, 1.0, "10", None):
            with self.subTest(seconds=value):
                with self.assertRaisesRegex(BackupError, "lock_wait_seconds"):
                    with _locked(self.folder, create=True, wait_seconds=value):
                        self.fail("invalid wait")
                with self.assertRaisesRegex(BackupError, "lock_wait_seconds"):
                    auto_backup(self.db, self.folder, password=b"test", lock_wait_seconds=value)
                self.assertFalse(self.folder.exists())
        with _locked(self.folder, create=True, wait_seconds=300) as acquired:
            self.assertEqual(acquired, self.folder)
        self.assertEqual(self.clock.delays, [])

    def test_default_lock_and_auto_remain_nonblocking(self):
        self.hold()
        self.db.touch()
        with self.assertRaises(BackupError), _locked(self.folder, create=False):
            self.fail("busy lock")
        with self.assertRaises(BackupError):
            auto_backup(self.db, self.folder, password=b"test")
        self.assertEqual(self.clock.delays, [])

    def test_waiter_acquires_after_release_and_holds_same_lock(self):
        self.clock.on_sleep = self.hold().close
        lock = self.folder / ".lm-auto.lock"
        original = lock.stat()
        with _locked(self.folder, create=False, wait_seconds=2) as acquired:
            self.assertEqual(acquired, self.folder)
            with self.assertRaises(BackupError), _locked(self.folder, create=False):
                self.fail("waiter did not hold the lock")
        self.assertTrue(os.path.samestat(original, lock.stat()))
        self.assertEqual(len(self.clock.delays), 1)

    def test_timeout_caps_each_sleep_and_never_attempts_backup(self):
        owner = self.hold()
        self.db.touch()
        with (patch.object(backup_auto, "create_backup") as create,
              patch.object(backup_auto, "_prune") as prune,
              self.assertRaisesRegex(BackupError, "Timed out")):
            auto_backup(self.db, self.folder, password=b"test", lock_wait_seconds=1, prune=True)
        self.assertAlmostEqual(sum(self.clock.delays), 1)
        self.assertTrue(all(0 < seconds <= 0.1 for seconds in self.clock.delays))
        create.assert_not_called()
        prune.assert_not_called()
        owner.close()
        with _locked(self.folder, create=False):
            self.assertFalse((self.folder / ".lm-auto.json").exists())

    def test_clock_jump_past_deadline_does_not_grant_a_late_lock(self):
        owner = self.hold()

        def late_release():
            owner.close()
            self.clock.now += 5

        self.clock.on_sleep = late_release
        with self.assertRaisesRegex(BackupError, "Timed out"), _locked(self.folder, create=False, wait_seconds=1):
            self.fail("wait expired")
        self.assertEqual(len(self.clock.delays), 1)

    def test_permanent_lock_errors_are_never_retried(self):
        for code in (errno.EBADF, errno.EPERM, errno.EIO):
            with (self.subTest(errno=code), patch.object(backup_auto, "_lock_once", side_effect=OSError(code, "error")) as lock,
                  self.assertRaises(BackupError), _locked(self.folder, create=True, wait_seconds=300)):
                self.fail("unavailable lock")
            lock.assert_called_once()
        self.assertEqual(self.clock.delays, [])

    def test_platform_error_codes_distinguish_contention_from_access_denied(self):
        with patch.object(backup_auto, "sys", SimpleNamespace(platform="linux")):
            self.assertTrue(backup_auto._lock_busy(OSError(errno.EWOULDBLOCK, "busy")))
            self.assertFalse(backup_auto._lock_busy(OSError(errno.EACCES, "denied")))
        with patch.object(backup_auto, "sys", SimpleNamespace(platform="win32")):
            self.assertTrue(backup_auto._lock_busy(OSError(errno.EACCES, "busy")))
            self.assertTrue(backup_auto._lock_busy(SimpleNamespace(winerror=33, errno=errno.EACCES)))
            self.assertFalse(backup_auto._lock_busy(SimpleNamespace(winerror=5, errno=errno.EACCES)))

    @unittest.skipUnless(os.name == "posix", "requires replacing an open lock file")
    def test_identical_lock_replacement_during_wait_cannot_grant_access(self):
        owner = self.hold()
        lock = self.folder / ".lm-auto.lock"

        def replace():
            owner.close()
            old = lock.rename(self.root / "old-lock")
            shutil.copy2(old, lock)

        self.clock.on_sleep = replace
        with self.assertRaisesRegex(BackupError, "lock changed"), _locked(self.folder, create=False, wait_seconds=1):
            self.fail("replaced lock")
        self.assertEqual(len(self.clock.delays), 1)

    def test_source_identity_and_sidecar_presence_are_pinned_before_wait(self):
        self.db.write_bytes(b"primary")
        sidecar = default_sidecar_path(self.db)
        for change in ("add", "primary", "study", "remove"):
            owner = self.hold()

            def replace():
                owner.close()
                if change == "add":
                    sidecar.write_bytes(b"sidecar")
                elif change == "remove":
                    sidecar.unlink()
                else:
                    target = self.db if change == "primary" else sidecar
                    old = target.rename(self.root / ("old-" + change))
                    shutil.copy2(old, target)

            self.clock.on_sleep = replace
            with (self.subTest(change=change), patch.object(backup_auto, "create_backup") as create,
                  patch.object(backup_auto, "_prune") as prune,
                  self.assertRaisesRegex(BackupError, "changed while acquiring")):
                auto_backup(self.db, self.folder, password=b"test", prune=True, lock_wait_seconds=3)
            create.assert_not_called()
            prune.assert_not_called()
        self.assertFalse((self.folder / ".lm-auto.json").exists())

    def test_interrupt_during_wait_propagates_and_releases_descriptor(self):
        owner = self.hold()
        with (patch.object(self.clock, "sleep", side_effect=KeyboardInterrupt),
              self.assertRaises(KeyboardInterrupt), _locked(self.folder, create=False, wait_seconds=1)):
            self.fail("interrupted wait")
        owner.close()
        lock = self.folder / ".lm-auto.lock"
        lock.rename(self.root / "after-interrupt")

    @unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
    def test_auto_verifies_both_databases_after_contention(self):
        StudyLedgerService(MemoryService(self.db))
        self.clock.on_sleep = self.hold().close
        result = auto_backup(self.db, self.folder, password=b"test", lock_wait_seconds=1)
        self.assertTrue(result["created"])
        self.assertEqual(len(self.clock.delays), 1)
        manifest = verify_backup(self.folder / result["archive"], password=b"test")
        self.assertIn(STUDY, manifest["files"])
