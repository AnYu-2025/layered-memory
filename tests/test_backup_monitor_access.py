# SPDX-License-Identifier: MIT
"""Monitor access modes and contention when retrying existing deliveries."""

import json
import os
import shutil
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from layered_memory import backup_auto, backup_monitor_store
from layered_memory.backup import BackupError
from layered_memory.backup_monitor_store import monitor_store


class MonitorAccessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.directory = self.root / "监控 #1%"
        self.lock = self.directory / ".lm-monitor.lock"
        self.state = self.directory / ".lm-monitor.json"

    def initialize(self):
        with monitor_store(self.directory, create=True) as store:
            self.assertIsNone(store.read())
            store.write({"pending": 2})

    def retry(self, **kwargs):
        return monitor_store(self.directory, create=False, writable=True, **kwargs)

    def test_update_only_session_requires_read_and_supports_multiple_writes(self):
        self.initialize()
        with self.retry() as store:
            with self.assertRaises(BackupError):
                store.write({})
            self.assertEqual(store.read(), {"pending": 2})
            store.write({"pending": 1})
            store.write({"pending": 0})
        with self.assertRaises(BackupError):
            store.write({})
        for options in ({}, {"writable": None}, {"writable": False}):
            with monitor_store(str(self.directory), create=False, **options) as reader:
                self.assertEqual(reader.read(), {"pending": 0})
                with self.assertRaises(BackupError):
                    reader.write({})
        self.assertEqual(set(self.directory.iterdir()), {self.lock, self.state})

    @patch.object(backup_monitor_store, "_directory_id")
    def test_invalid_modes_and_wait_fail_before_directory_creation(self, inspect_directory):
        for create, writable in ((True, False), (True, 1), (False, 0), (False, "true"), (1, True)):
            with self.subTest(create=create, writable=writable), self.assertRaises(BackupError):
                with monitor_store(self.directory, create=create, writable=writable):
                    self.fail("invalid mode")
        for seconds in (-1, 301, True, False, 1.0, "1", None):
            with self.subTest(seconds=seconds), self.assertRaisesRegex(BackupError, "lock_wait_seconds"):
                with monitor_store(self.directory, create=True, lock_wait_seconds=seconds):
                    self.fail("invalid lock wait")
        inspect_directory.assert_not_called()
        self.assertFalse(self.directory.exists())

    def test_retry_does_not_create_directory_or_replace_missing_lock(self):
        with self.assertRaises(BackupError), self.retry(lock_wait_seconds=1):
            self.fail("missing directory")
        self.assertFalse(self.directory.exists())
        self.initialize()
        original = self.state.read_bytes()
        self.lock.unlink()
        with self.assertRaises(BackupError), self.retry(lock_wait_seconds=1):
            self.fail("missing lock")
        self.assertEqual(list(self.directory.iterdir()), [self.state])
        self.assertEqual(self.state.read_bytes(), original)

    def test_missing_state_cannot_be_initialized_by_retry(self):
        with monitor_store(self.directory, create=True, writable=True, lock_wait_seconds=300) as creator:
            self.assertIsNone(creator.read())
        with self.retry() as store, patch.object(backup_monitor_store, "_write_metadata") as publish:
            self.assertIsNone(store.read())
            with self.assertRaises(BackupError):
                store.write({"pending": 0})
            publish.assert_not_called()
        self.assertEqual(list(self.directory.iterdir()), [self.lock])

    def test_state_lost_during_staging_cannot_be_recreated_by_retry(self):
        self.initialize()
        with self.retry() as store:
            self.assertEqual(store.read(), {"pending": 2})
            with patch.object(os, "fsync", side_effect=lambda _fd: self.state.unlink()), self.assertRaises(BackupError):
                store.write({"pending": 1})
            self.assertIsNone(store.read())
            with self.assertRaises(BackupError):
                store.write({})
        self.assertEqual(list(self.directory.iterdir()), [self.lock])

    def test_retry_rejects_identical_replacement_and_invalidates_previous_read(self):
        self.initialize()
        with self.retry() as store:
            store.read()
            old = self.state.rename(self.root / "original")
            shutil.copy2(old, self.state)
            with self.assertRaises(BackupError):
                store.write({"pending": 1})
            with self.assertRaises(BackupError):
                store.write({"pending": 0})
        self.assertEqual(self.state.read_bytes(), old.read_bytes())

    def test_timeout_and_default_nonblocking_retry_leave_owner_active(self):
        self.initialize()
        with monitor_store(self.directory, create=True) as owner, patch.object(backup_auto, "time") as clock:
            owner.read()
            with self.assertRaises(BackupError), self.retry():
                self.fail("busy monitor")
            clock.sleep.assert_not_called()
            clock.monotonic.return_value = 1.0
            clock.sleep.side_effect = lambda _seconds: setattr(clock.monotonic, "return_value", 2.0)
            with self.assertRaisesRegex(BackupError, "Timed out"), self.retry(lock_wait_seconds=1):
                self.fail("expired wait")
            clock.sleep.assert_called_once()
            owner.write({"pending": 1})
        self.assertEqual(json.loads(self.state.read_bytes()), {"pending": 1})

    def test_waiting_retry_observes_state_published_before_release(self):
        self.initialize()
        with ExitStack() as held, patch.object(backup_auto, "time") as clock:
            owner = held.enter_context(monitor_store(self.directory, create=True))
            owner.read()

            def release(_seconds):
                owner.write({"pending": 1})
                held.close()

            clock.monotonic.return_value = 1.0
            clock.sleep.side_effect = release
            with self.retry(lock_wait_seconds=2) as store:
                self.assertEqual(store.read(), {"pending": 1})
                store.write({"pending": 0})
            clock.sleep.assert_called_once()
        self.assertEqual(json.loads(self.state.read_bytes()), {"pending": 0})

    def test_interrupt_during_wait_does_not_change_state_or_leak_lock(self):
        self.initialize()
        with monitor_store(self.directory, create=False), patch.object(backup_auto, "time") as clock:
            clock.monotonic.return_value = 1.0
            clock.sleep.side_effect = KeyboardInterrupt
            with self.assertRaises(KeyboardInterrupt), self.retry(lock_wait_seconds=2):
                self.fail("interrupted wait")
        with self.retry() as store:
            self.assertEqual(store.read(), {"pending": 2})
        self.lock.rename(self.root / "released")
