# SPDX-License-Identifier: MIT
"""Atomic publication must preserve a competing restore, even an empty directory."""

import ctypes
import errno
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

from layered_memory import backup_publish
from layered_memory.backup import BackupError
from layered_memory.backup_publish import publish_restored_directory, restore_workspace


class PublishTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.stage = self.root / "PRIVATE-临时 #1%" / "恢复"
        self.stage.mkdir(parents=True, mode=0o700)
        self.target = self.root / "PRIVATE-还原 #2%"
        self.payload = self.stage / "memory.db"
        self.payload.write_bytes(b"PRIVATE-source")

    def rejected(self, *, stage=None, target=None):
        with self.assertRaises(BackupError) as failure:
            publish_restored_directory(stage or self.stage, target or self.target)
        message = str(failure.exception)
        self.assertNotIn(self.root.name, message)
        self.assertNotIn("PRIVATE-", message)
        self.assertTrue(failure.exception.__suppress_context__ or failure.exception.__context__ is None)
        self.assertEqual(self.payload.read_bytes(), b"PRIVATE-source")
        return message

    def test_publish_moves_whole_directory_with_non_ascii_paths(self):
        sidecar = self.stage / "memory.study.db"
        sidecar.write_bytes(b"study")
        original = self.stage.stat()
        files = {p.name: (p.stat(), p.read_bytes()) for p in self.stage.iterdir()}
        self.assertIsNone(publish_restored_directory(self.stage, self.target))
        self.assertFalse(self.stage.exists())
        self.assertTrue(os.path.samestat(original, self.target.stat()))
        self.assertEqual(set(files), {p.name for p in self.target.iterdir()})
        for name, (before, data) in files.items():
            self.assertTrue(os.path.samestat(before, (self.target / name).stat()))
            self.assertEqual((self.target / name).read_bytes(), data)

    def test_empty_target_created_immediately_before_system_call_is_preserved(self):
        native = backup_publish._rename_exclusive
        created = []

        def competitor(stage, target):
            target.mkdir()
            created.append(target.stat())
            native(stage, target)

        with patch.object(backup_publish, "_rename_exclusive", competitor):
            self.rejected()
        self.assertTrue(os.path.samestat(created[0], self.target.stat()))
        self.assertEqual(list(self.target.iterdir()), [])

    def test_two_publishers_of_empty_directories_cannot_both_succeed(self):
        # Empty sources distinguish exclusive rename from ordinary POSIX rename:
        # a non-empty winner would block the second rename either way.
        sources = [self.root / "first", self.root / "second"]
        for directory in sources:
            directory.mkdir(mode=0o700)
        original = {p: p.stat() for p in sources}
        start = Barrier(2, timeout=15)

        def race(directory):
            start.wait()
            try:
                publish_restored_directory(directory, self.target)
            except BackupError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(race, sources))
        self.assertCountEqual(results, [True, False])
        winner, loser = sources[results.index(True)], sources[results.index(False)]
        self.assertFalse(winner.exists())
        self.assertTrue(os.path.samestat(original[winner], self.target.stat()))
        self.assertTrue(os.path.samestat(original[loser], loser.stat()))

    def test_regular_file_and_nonempty_directory_are_untouched(self):
        self.target.write_bytes(b"original")
        self.rejected()
        self.assertEqual(self.target.read_bytes(), b"original")
        self.target.unlink()
        self.target.mkdir()
        existing = self.target / "memory.db"
        existing.write_bytes(b"original")
        self.rejected()
        self.assertEqual(existing.read_bytes(), b"original")
        self.assertEqual(list(self.target.iterdir()), [existing])

    def test_dangling_and_directory_links_are_never_replaced(self):
        other = self.root / "other"
        try:
            self.target.symlink_to(other, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        original = os.readlink(self.target)
        self.rejected()
        self.assertEqual(os.readlink(self.target), original)
        self.assertFalse(other.exists())
        other.mkdir()
        self.rejected()
        self.assertEqual(os.readlink(self.target), original)
        self.assertEqual(list(other.iterdir()), [])
        self.rejected(stage=self.target, target=self.root / "new")
        self.assertEqual(os.readlink(self.target), original)
        self.assertFalse((self.root / "new").exists())

    def test_invalid_sources_and_missing_destination_parent_are_not_created(self):
        self.rejected(stage=self.root / "PRIVATE-missing")
        self.rejected(stage=self.payload)
        self.rejected(target=self.stage)
        self.rejected(target=self.target / "child")
        self.assertFalse(self.target.exists())

    def test_embedded_nul_cannot_publish_at_a_truncated_path(self):
        self.rejected(target=Path(str(self.target) + "\0PRIVATE-suffix"))
        self.assertFalse(self.target.exists())

    def test_posix_uses_platform_specific_exclusive_flags_and_filesystem_encoding(self):
        src, dst = os.fsencode(self.stage), os.fsencode(self.target)
        for system, name, args in (
            ("linux", "renameat2", (-100, src, -100, dst, 1)),
            ("darwin", "renamex_np", (src, dst, 4)),
        ):
            with (self.subTest(system=system), patch.object(backup_publish, "sys", SimpleNamespace(platform=system)),
                  patch.object(ctypes, "CDLL") as library):
                operation = getattr(library.return_value, name)
                operation.return_value = 0
                publish_restored_directory(self.stage, self.target)
                library.assert_called_once_with(None, use_errno=True)
                operation.assert_called_once_with(*args)
                self.assertEqual(operation.restype, ctypes.c_int)
                self.assertEqual(operation.argtypes[-1], ctypes.c_uint)

    def test_posix_rename_failure_never_falls_back_to_overwriting_moves(self):
        with (patch.object(backup_publish, "sys", SimpleNamespace(platform="linux")),
              patch.object(ctypes, "CDLL") as library, patch.object(ctypes, "get_errno") as last_error,
              patch.object(os, "rename") as rename, patch.object(os, "replace") as replace):
            library.return_value.renameat2.return_value = -1
            for code in (errno.EEXIST, errno.ENOTEMPTY, errno.EXDEV, errno.EINVAL, errno.ENOSYS, errno.EACCES):
                with self.subTest(code=code):
                    last_error.return_value = code
                    self.rejected()
            rename.assert_not_called()
            replace.assert_not_called()
        self.assertFalse(self.target.exists())

    def test_unavailable_primitive_or_platform_never_attempts_plain_rename(self):
        with patch.object(os, "rename") as rename, patch.object(os, "replace") as replace:
            for system in ("darwin", "linux", "unknown"):
                with (self.subTest(system=system), patch.object(backup_publish, "sys", SimpleNamespace(platform=system)),
                      patch.object(ctypes, "CDLL", return_value=SimpleNamespace())):
                    self.assertIn("unavailable", self.rejected())
            with (patch.object(backup_publish, "sys", SimpleNamespace(platform="linux")),
                  patch.dict(sys.modules, {"ctypes": None})):
                self.assertIn("unavailable", self.rejected())
            rename.assert_not_called()
            replace.assert_not_called()

    def test_windows_uses_native_rename_and_redacts_errors(self):
        with (patch.object(backup_publish, "sys", SimpleNamespace(platform="win32")),
              patch.object(os, "rename") as rename, patch.object(os, "replace") as replace):
            rename.side_effect = PermissionError(errno.EACCES, "PRIVATE-detail", str(self.target))
            self.rejected()
            rename.assert_called_once_with(self.stage, self.target)
            replace.assert_not_called()


needs_procfs = unittest.skipUnless(
    sys.platform == "linux" and Path("/proc/self/fd").is_dir(), "requires Linux procfs",
)


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.parent = self.root / "PRIVATE-恢复 %1#"
        self.moved = self.root / "moved"
        self.parent.mkdir()
        self.target = self.parent / "copy"

    def stage(self, workspace):
        self.assertTrue(workspace.name.startswith(".lm-restore-"))
        stage = workspace / "restored"
        stage.mkdir(mode=0o700)
        (stage / "memory.db").write_bytes(b"PRIVATE-plaintext")
        return stage

    def swap_parent(self):
        self.parent.rename(self.moved)
        self.parent.mkdir()

    def test_workspace_publishes_to_destination_and_cleans_only_scratch(self):
        with restore_workspace(self.parent) as workspace:
            self.assertTrue(workspace.parent.samefile(self.parent))
            if os.name == "posix":
                self.assertEqual(workspace.stat().st_mode & 0o077, 0)
            (workspace / "archive.lmb").write_bytes(b"sealed")
            publish_restored_directory(self.stage(workspace), self.target)
        self.assertEqual(list(self.parent.iterdir()), [self.target])
        self.assertEqual((self.target / "memory.db").read_bytes(), b"PRIVATE-plaintext")

    def test_alias_of_same_parent_is_accepted(self):
        alias = self.root / "alias"
        try:
            alias.symlink_to(self.parent, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        with restore_workspace(alias) as workspace:
            publish_restored_directory(self.stage(workspace), alias / "copy")
        self.assertEqual(list(self.parent.iterdir()), [self.target])
        self.assertEqual((self.target / "memory.db").read_bytes(), b"PRIVATE-plaintext")

    @needs_procfs
    def test_cleanup_after_parent_swap_preserves_identically_named_replacement(self):
        with self.assertRaisesRegex(RuntimeError, "caller aborted"):
            with restore_workspace(self.parent) as workspace:
                fd = int(workspace.parent.name)
                self.stage(workspace)
                self.swap_parent()
                twin = self.parent / workspace.name
                twin.mkdir()
                (twin / "keep").write_bytes(b"other")
                self.assertTrue(workspace.samefile(self.moved / workspace.name))
                raise RuntimeError("caller aborted")
        with self.assertRaises(OSError):
            os.fstat(fd)
        self.assertEqual(list(self.moved.iterdir()), [])
        self.assertEqual((twin / "keep").read_bytes(), b"other")

    @needs_procfs
    def test_parent_swap_before_publication_aborts_and_removes_plaintext(self):
        with self.assertRaises(BackupError):
            with restore_workspace(self.parent) as workspace:
                stage = self.stage(workspace)
                self.swap_parent()
                publish_restored_directory(stage, self.target)
        self.assertEqual(list(self.moved.iterdir()), [])
        self.assertEqual(list(self.parent.iterdir()), [])

    @needs_procfs
    def test_last_moment_swap_cannot_redirect_rename_into_replacement(self):
        native = backup_publish._rename_exclusive

        def swap_then_rename(stage, target):
            self.swap_parent()
            native(stage, target)

        with restore_workspace(self.parent) as workspace:
            with patch.object(backup_publish, "_rename_exclusive", swap_then_rename):
                publish_restored_directory(self.stage(workspace), self.target)
        self.assertEqual(list(self.parent.iterdir()), [])
        self.assertEqual(list(self.moved.iterdir()), [self.moved / "copy"])
        self.assertEqual((self.moved / "copy" / "memory.db").read_bytes(), b"PRIVATE-plaintext")

    @needs_procfs
    def test_parent_swap_while_creating_workspace_stops_before_unpacking(self):
        create = tempfile.TemporaryDirectory

        def swap(**kwargs):
            temp = create(**kwargs)
            self.swap_parent()
            return temp

        with (patch.object(tempfile, "TemporaryDirectory", side_effect=swap), self.assertRaises(BackupError),
              restore_workspace(self.parent)):
            self.fail("parent changed")
        self.assertEqual(list(self.moved.iterdir()), [])
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_unavailable_procfs_uses_standard_private_temporary_directory(self):
        with patch.object(backup_publish, "_PROC_FD", self.root / "unavailable"):
            with restore_workspace(self.parent) as workspace:
                self.assertEqual(workspace.parent, self.parent)
                self.stage(workspace)
        self.assertEqual(list(self.parent.iterdir()), [])
        with self.assertRaises(BackupError) as failure, restore_workspace(self.parent / "PRIVATE-absent"):
            self.fail("missing parent")
        self.assertNotIn("PRIVATE-", str(failure.exception))
