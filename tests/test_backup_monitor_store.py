# SPDX-License-Identifier: MIT
"""Cross-process locking, checked state transitions and safe publication."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from layered_memory import backup_auto, backup_monitor_store
from layered_memory.backup import BackupError
from layered_memory.backup_monitor_store import monitor_store


class MonitorStoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.directory = self.root / "PRIVATE-监控 #1%"
        self.state = self.directory / ".lm-monitor.json"
        self.lock = self.directory / ".lm-monitor.lock"

    def initialize(self):
        with monitor_store(self.directory, create=True) as store:
            self.assertIsNone(store.read())
            store.write({"record": 1})

    def test_read_only_never_creates_missing_directory_lock_or_state(self):
        with self.assertRaises(BackupError), monitor_store(self.directory, create=False):
            self.fail("missing directory")
        self.assertFalse(self.directory.exists())
        self.directory.mkdir(mode=0o700)
        with self.assertRaises(BackupError), monitor_store(self.directory, create=False):
            self.fail("missing lock")
        self.assertEqual(list(self.directory.iterdir()), [])
        with monitor_store(self.directory, create=True) as store:
            self.assertIsNone(store.read())
        with monitor_store(self.directory, create=False) as store:
            self.assertIsNone(store.read())
            with self.assertRaises(BackupError):
                store.write({})
        self.assertEqual(list(self.directory.iterdir()), [self.lock])

    def test_multiple_updates_require_initial_read_and_roundtrip_private_json(self):
        with monitor_store(str(self.directory), create=True) as store:
            with self.assertRaises(BackupError):
                store.write({})
            self.assertIsNone(store.read())
            data = {"事件": [{"n": 1, "value": "测试\n"}]}
            store.write(data)
            self.assertEqual(store.read(), data)
            store.write({"n": 2})
            store.write({"n": 3})
            self.assertEqual(store.read(), {"n": 3})
        self.assertEqual(set(self.directory.iterdir()), {self.state, self.lock})
        if os.name == "posix":
            for path, mode in ((self.directory, 0o700), (self.lock, 0o600), (self.state, 0o600)):
                self.assertEqual(path.stat().st_mode & 0o777, mode)
        with monitor_store(self.directory, create=False) as reader:
            self.assertEqual(reader.read(), {"n": 3})
            with self.assertRaises(BackupError):
                reader.write({})
        self.assertEqual(json.loads(self.state.read_bytes()), {"n": 3})

    def test_caller_exception_releases_lock_and_revokes_session(self):
        with self.assertRaisesRegex(ValueError, "caller"):
            with monitor_store(self.directory, create=True) as store:
                self.assertIsNone(store.read())
                raise ValueError("caller")
        with monitor_store(self.directory, create=False) as other:
            self.assertIsNone(other.read())
            with self.assertRaises(BackupError):
                store.write({})
            with self.assertRaises(BackupError):
                store.read()
            with self.assertRaises(BackupError):
                backup_monitor_store.MonitorStore(self.directory, writable=True).read()

    def test_lock_excludes_second_process_but_not_automatic_backups(self):
        script = """
import sys
from layered_memory.backup import BackupError
from layered_memory.backup_monitor_store import monitor_store
try:
    with monitor_store(sys.argv[1], create=False) as store:
        print(store.read()['record'])
except BackupError:
    print('blocked')
"""

        def another_process():
            env = dict(os.environ, PYTHONPATH=str(Path(backup_monitor_store.__file__).resolve().parents[1]),
                       PYTHONUTF8="1")
            result = subprocess.run(
                [sys.executable, "-c", script, str(self.directory)], cwd=self.root, env=env,
                text=True, capture_output=True, timeout=15, check=True,
            )
            return result.stdout.strip()

        self.initialize()
        with monitor_store(self.directory, create=True) as store:
            self.assertEqual(another_process(), "blocked")
            with backup_auto._locked(self.directory, create=True):
                self.assertEqual(store.read(), {"record": 1})
        self.assertEqual(another_process(), "1")

    def test_invalid_path_or_mode_does_not_create_parents(self):
        for directory, create in (
            ("", True), (None, False), (self.directory, 1), (self.directory / "nested", True),
            (r"\\host.invalid\share", True),
        ):
            with self.subTest(directory=directory), self.assertRaises(BackupError):
                with monitor_store(directory, create=create):
                    self.fail("invalid input")
        self.assertFalse(self.directory.exists())

    @unittest.skipUnless(os.name == "posix", "Unix permissions")
    def test_unsafe_permissions_are_rejected_without_repair(self):
        self.directory.mkdir()
        for mode in (0o755, 0o500):
            self.directory.chmod(mode)
            with self.assertRaises(BackupError), monitor_store(self.directory, create=True):
                self.fail("unsafe directory")
            self.assertFalse(self.lock.exists())
        self.directory.chmod(0o700)
        self.initialize()
        for path in (self.lock, self.state):
            path.chmod(0o644)
            with self.assertRaises(BackupError), monitor_store(self.directory, create=False) as store:
                store.read()
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            path.chmod(0o600)

    def test_symlinks_cannot_redirect_directory_lock_or_state(self):
        self.directory.mkdir(mode=0o700)
        alias = self.root / "linked"
        try:
            alias.symlink_to(self.directory, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(BackupError), monitor_store(alias, create=True):
            self.fail("symlink directory")
        with self.assertRaises(BackupError), monitor_store(alias / "new", create=True):
            self.fail("symlink parent")
        self.assertEqual(list(self.directory.iterdir()), [])
        self.lock.symlink_to(self.root / "missing")
        with self.assertRaises(BackupError), monitor_store(self.directory, create=True):
            self.fail("symlink lock")
        self.assertFalse((self.root / "missing").exists())
        self.lock.unlink()
        self.state.symlink_to(self.root / "missing")
        with monitor_store(self.directory, create=True) as store:
            with self.assertRaises(BackupError):
                store.read()
        self.assertTrue(self.state.is_symlink())

    def test_hardlinks_and_non_regular_entries_are_rejected(self):
        self.initialize()
        for path in (self.lock, self.state):
            alias = self.root / "alias"
            os.link(path, alias)
            with self.assertRaises(BackupError), monitor_store(self.directory, create=True) as store:
                store.read()
            alias.unlink()
        self.state.unlink()
        self.state.mkdir(mode=0o700)
        with monitor_store(self.directory, create=True) as store:
            with self.assertRaises(BackupError):
                store.read()

    def test_malformed_duplicate_and_oversized_json_is_never_overwritten(self):
        self.initialize()
        with monitor_store(self.directory, create=True) as store:
            self.assertEqual(store.read(), {"record": 1})
            for raw in (b"", b"[]", b"\xff", b"{", b'{"dup":1,"dup":2}', b'{"n":{"a":1,"a":2}}',
                        b'{"value":NaN}', b"{}" + b" " * (2 * 1024 * 1024)):
                self.state.write_bytes(raw)
                with self.assertRaises(BackupError):
                    store.read()
                with self.assertRaises(BackupError):
                    store.write({})
                self.assertEqual(self.state.read_bytes(), raw)

    def test_invalid_output_cannot_poison_previous_state(self):
        self.initialize()
        with monitor_store(self.directory, create=True) as store:
            for data in ([], {"x": object()}, {"v": float("nan")}, {"x": "a" * (2 * 1024 * 1024)}):
                self.assertEqual(store.read(), {"record": 1})
                with self.assertRaises(BackupError):
                    store.write(data)
        self.assertEqual(json.loads(self.state.read_bytes()), {"record": 1})

    def test_replacement_between_inspection_and_open_is_rejected(self):
        self.initialize()
        original_open = os.open

        def replace_and_open(path, flags, *args, **kwargs):
            if Path(path) == self.state:
                moved = self.state.rename(self.root / "original")
                shutil.copy2(moved, self.state)
            return original_open(path, flags, *args, **kwargs)

        with monitor_store(self.directory, create=False) as store:
            with patch.object(os, "open", replace_and_open), self.assertRaises(BackupError):
                store.read()
        self.assertTrue((self.root / "original").exists())

    def test_identical_replacement_and_vanished_state_block_update(self):
        self.initialize()
        with monitor_store(self.directory, create=True) as store:
            store.read()
            moved = self.state.rename(self.root / "original")
            shutil.copy2(moved, self.state)
            with self.assertRaises(BackupError):
                store.write({})
            self.assertEqual(store.read(), {"record": 1})
            self.state.unlink()
            with self.assertRaises(BackupError):
                store.write({})
        self.assertFalse(self.state.exists())

    def test_recheck_after_staging_detects_new_file_and_in_place_change(self):
        with monitor_store(self.directory, create=True) as store:
            for number in (1, 2):
                store.read()
                incoming = json.dumps({"record": number}).encode()

                def change(_fd):
                    before = self.state.stat() if self.state.exists() else None
                    self.state.write_bytes(incoming)
                    self.state.chmod(0o600)
                    if before:
                        os.utime(self.state, ns=(before.st_atime_ns, before.st_mtime_ns))

                with patch.object(os, "fsync", side_effect=change), self.assertRaises(BackupError):
                    store.write({"record": 3})
                self.assertEqual(self.state.read_bytes(), incoming)

    def test_fsync_failure_preserves_complete_old_state_and_cleans_staging(self):
        self.initialize()
        with monitor_store(self.directory, create=True) as store:
            store.read()
            with patch.object(os, "fsync", side_effect=OSError("PRIVATE-details")), self.assertRaises(BackupError) as err:
                store.write({"new": True})
            self.assertNotIn("PRIVATE-", str(err.exception))
        self.assertEqual(set(self.directory.iterdir()), {self.state, self.lock})
        self.assertEqual(json.loads(self.state.read_bytes()), {"record": 1})

    @unittest.skipUnless(os.name == "posix", "requires renaming an open lock")
    def test_lost_lock_prevents_reads_and_updates(self):
        self.initialize()
        with monitor_store(self.directory, create=True) as store:
            store.read()
            self.lock.rename(self.root / "old")
            self.lock.touch(mode=0o600)
            with self.assertRaises(BackupError):
                store.write({})
            with self.assertRaises(BackupError):
                store.read()
        self.assertEqual(json.loads(self.state.read_bytes()), {"record": 1})
