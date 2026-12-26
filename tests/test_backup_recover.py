# SPDX-License-Identifier: MIT
"""Review binding and concurrent mutation guards for managed, encrypted recovery."""

import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stderr
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, MemoryService, backup, backup_auto, backup_files, backup_recover
from layered_memory.backup import BackupError
from layered_memory.backup_recover import recover_backup
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None


KEY = b"PRIVATE-managed"


class ManagedRecoveryInputTests(unittest.TestCase):
    def test_invalid_options_cannot_acquire_lock_or_initialize_repository(self):
        with patch.object(backup_auto, "_locked") as lock:
            for options in ({"require_study": 1}, {"require_drill": "no"}, {"execute": 0},
                            {"lock_wait_seconds": True}, {"lock_wait_seconds": 301},
                            {"at_or_before": "2025-01-01"}, {"sidecar_path": "study.db"},
                            {"execute": True}, {"expected_plan_id": "a" * 64},
                            {"execute": True, "expected_plan_id": "invalid"}):
                with self.subTest(options=options), self.assertRaises(BackupError):
                    recover_backup("missing", "target", password=KEY, **options)
            for path in ("", " ", None, 123, "path\0suffix", "//invalid.example/share"):
                with self.subTest(path=path), self.assertRaises(BackupError):
                    recover_backup(path, "target", password=KEY)
                with self.assertRaises(BackupError):
                    recover_backup("missing", path, password=KEY)
            lock.assert_not_called()

    def test_parser_does_not_echo_misplaced_paths_or_values(self):
        for command in ("points", "recover"):
            for option in ("--lock-wait-seconds", "--unknown"):
                args = [command, "--dir", "repo", "--password-file", "key"]
                if command == "recover":
                    args.extend(["--to", "copy"])
                with redirect_stderr(StringIO()) as errors, self.assertRaises(SystemExit) as failure:
                    backup.main([*args, option, "PRIVATE-/local/backup.key"])
                self.assertEqual(failure.exception.code, 2)
                self.assertEqual(json.loads(errors.getvalue()),
                                 {"event": "invalid_arguments", "code": "configuration_failed"})

    def test_only_disposable_drills_accept_empty_wal_after_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            db = root / backup.PRIMARY
            db.write_bytes(b"restored")
            with db.open("rb") as stream:
                manifest = {backup.PRIMARY: backup._digest(stream)}
            production = backup_files.verify_restored_files(root, manifest)
            disposable = backup_files.verify_restored_files(root, manifest, for_drill=True)
            log = root / "memory.db-wal"
            log.touch()
            (root / "memory.db-shm").write_bytes(bytes(32768))
            disposable()
            with self.assertRaises(BackupError):
                production()
            with self.assertRaises(BackupError):
                backup_files.verify_restored_files(root, manifest, for_drill=True)
            log.write_bytes(b"unexpected transactions")
            with self.assertRaises(BackupError):
                disposable()

    def test_missing_repository_or_metadata_never_created(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            repo = root / "PRIVATE-missing"
            with self.assertRaises(BackupError) as error:
                recover_backup(repo, root / "target", password=KEY)
            self.assertNotIn("PRIVATE", str(error.exception))
            self.assertNotIn(root.name, str(error.exception))
            self.assertFalse(repo.exists())
            repo.mkdir()
            with self.assertRaises(BackupError):
                recover_backup(repo, root / "target", password=KEY)
            self.assertEqual(list(repo.iterdir()), [])


@unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
class ManagedRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        cls.original = root / "memory.db"
        cls.seed = root / "seed"
        cls.access = Access("PRIVATE-owner", "PRIVATE-session", "PRIVATE-project", frozenset(DEFAULT_PERMS))
        MemoryService(cls.original).record_point(
            cls.access, "PRIVATE-question", "PRIVATE-answer", source_key="PRIVATE-key", now=1,
        )
        cls.result = backup_auto.auto_backup(cls.original, cls.seed, password=KEY, drill=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = shutil.copytree(self.seed, self.root / "PRIVATE-仓库")
        self.target = self.root / "PRIVATE-恢复 #1%"
        self.live = self.root / "PRIVATE-current.db"
        shutil.copy2(self.original, self.live)
        self.archive = self.repo / self.result["archive"]

    def recover(self, **kwargs):
        return recover_backup(kwargs.pop("directory", self.repo), kwargs.pop("target", self.target),
                              password=KEY, **kwargs)

    def reject(self, plan, **kwargs):
        target = kwargs.get("target", self.target)
        with self.assertRaises(BackupError) as error:
            self.recover(execute=True, expected_plan_id=plan["plan_id"], **kwargs)
        self.assertFalse(target.exists())
        self.assertEqual(list(target.parent.glob(".lm-restore-*")), [])
        return error.exception

    def test_repeatable_review_binds_destination_reference_and_all_safety_options(self):
        plan = self.recover(against=self.live, require_drill=True)
        self.assertFalse(plan["blocked"] or plan["executed"])
        self.assertEqual(plan, self.recover(against=self.live, require_drill=True))
        self.assertNotIn("PRIVATE", json.dumps(plan))
        self.assertNotEqual(plan["plan_id"], plan["comparison"]["plan_id"])
        for changes in ({"target": self.root / "other"}, {"against": None}, {"require_drill": False},
                        {"require_study": True}, {"point_id": plan["point_id"]},
                        {"at_or_before": plan["created_at"]}):
            with self.subTest(changes=changes):
                args = {"against": self.live, "require_drill": True, **changes}
                self.assertEqual(self.reject(plan, **args).alert_code, "recovery_plan_changed")
        self.reject(plan["comparison"], against=self.live, require_drill=True)

    def test_equivalent_cutoff_timezones_have_identical_plans(self):
        stamp = self.result["created_at"]
        local = datetime.fromisoformat(stamp).astimezone(timezone(timedelta(hours=-7))).isoformat()
        plan = self.recover(at_or_before=local)
        self.assertEqual(plan, self.recover(at_or_before=stamp))
        self.assertTrue(self.recover(at_or_before=stamp, execute=True, expected_plan_id=plan["plan_id"])["executed"])

    def test_different_repository_or_identical_replacement_invalidates_review(self):
        plan = self.recover()
        other = shutil.copytree(self.repo, self.root / "replica")
        self.reject(plan, directory=other)
        saved = self.archive.rename(self.root / "previous")
        shutil.copy2(saved, self.archive)
        self.assertEqual(self.reject(plan).alert_code, "recovery_plan_changed")
        self.assertEqual(self.recover()["point_id"], plan["point_id"])

    def test_new_parent_at_same_destination_and_identical_live_copy_are_not_reviewed(self):
        parent = self.root / "output"
        parent.mkdir()
        plan = self.recover(target=parent / "copy")
        parent.rename(self.root / "previous")
        parent.mkdir()
        self.reject(plan, target=parent / "copy")
        plan = self.recover(against=self.live)
        previous = self.live.rename(self.root / "previous.db")
        shutil.copy2(previous, self.live)
        self.reject(plan, against=self.live)

    def test_invalidated_drill_does_not_allow_publication(self):
        plan = self.recover(require_drill=True)
        self.assertTrue(plan["drill_current"])
        receipt = self.repo / ".lm-drill.json"
        receipt.write_text(json.dumps({**json.loads(receipt.read_bytes()), "completed_at": None}))
        self.reject(plan, require_drill=True)
        updated = self.recover(require_drill=True)
        self.assertEqual(updated["blockers"], ["drill_required"])
        self.assertEqual(self.reject(updated, require_drill=True).alert_code, "recovery_blocked")

    def test_future_or_renamed_registered_point_is_refused(self):
        created = datetime.fromisoformat(self.result["created_at"])
        with patch.object(backup_auto, "_now", return_value=created - timedelta(seconds=2)):
            with self.assertRaises(BackupError):
                self.recover()
        index = self.repo / ".lm-auto.json"
        renamed = self.archive.name.replace(backup_auto._stamp(created), backup_auto._stamp(created - timedelta(days=1)))
        self.archive.rename(self.repo / renamed)
        index.write_text(index.read_text().replace(self.archive.name, renamed))
        with self.assertRaises(BackupError):
            self.recover()

    def test_wal_commit_after_reference_comparison_aborts_execution(self):
        with closing(sqlite3.connect(self.live)) as writer:
            self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            plan = self.recover(against=self.live)
            compare = backup_recover._restore_report

            def change(*args):
                result = compare(*args)
                writer.execute("CREATE TABLE concurrent_write (value INTEGER)")
                writer.commit()
                return result

            with patch.object(backup_recover, "_restore_report", side_effect=change):
                self.assertIn("changed", str(self.reject(plan, against=self.live)))
            self.reject(plan, against=self.live)

    def test_ciphertext_modified_with_same_size_and_mtime_is_detected(self):
        plan = self.recover()
        unpack = backup_recover._unpack_checked

        def corrupt(*args):
            result = unpack(*args)
            info = self.archive.stat()
            raw = self.archive.read_bytes()
            self.archive.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            os.utime(self.archive, ns=(info.st_atime_ns, info.st_mtime_ns))
            return result

        with patch.object(backup_recover, "_unpack_checked", side_effect=corrupt):
            self.assertIn("changed", str(self.reject(plan)))

    def test_index_replacement_during_comparison_invalidates_execution(self):
        plan = self.recover(against=self.live)
        index = self.repo / ".lm-auto.json"
        compare = backup_recover._restore_report

        def swap(*args):
            report = compare(*args)
            original = index.rename(self.root / "old-index")
            shutil.copy2(original, index)
            return report

        with patch.object(backup_recover, "_restore_report", side_effect=swap):
            self.assertIn("inventory", str(self.reject(plan, against=self.live)).lower())

    def test_tampered_staging_or_additional_file_never_reaches_target(self):
        plan = self.recover(against=self.live)
        compare = backup_recover._restore_report
        for name in (backup.PRIMARY, "unexpected"):
            def tamper(candidate, manifest, sources):
                report = compare(candidate, manifest, sources)
                (candidate / name).write_bytes(b"injected")
                return report

            with self.subTest(name=name), patch.object(backup_recover, "_restore_report", side_effect=tamper):
                self.reject(plan, against=self.live)

    def test_reserved_and_repository_destinations_rejected_before_staging(self):
        with patch.object(backup_recover, "_stage_archive") as stage:
            for path in (self.repo / "copy", self.root / "absent" / "copy",
                         self.live.with_suffix(".study.db"), Path(str(self.live) + "-wal")):
                with self.subTest(path=path), self.assertRaises(BackupError):
                    self.recover(target=path, against=self.live)
                self.assertFalse(path.exists())
            stage.assert_not_called()

    def test_concurrent_change_to_primary_during_sidecar_check_stops_publication(self):
        StudyLedgerService(MemoryService(self.live))
        dual = self.root / "dual"
        backup_auto.auto_backup(self.live, dual, password=KEY)
        plan = self.recover(directory=dual, require_study=True)
        fingerprint = backup_files.fingerprint
        changed = []

        def change(path):
            if path.name == backup.STUDY:
                (path.parent / backup.PRIMARY).write_bytes(b"damaged primary")
                changed.append(path.name)
            return fingerprint(path)

        with patch.object(backup_files, "fingerprint", side_effect=change):
            self.reject(plan, directory=dual, require_study=True)
        self.assertEqual(changed, [backup.STUDY])

    def test_final_guard_rejects_added_directory_member_after_hashing(self):
        plan = self.recover()
        verify = backup_files.verify_restored_files

        def add_file(folder, files):
            recheck = verify(folder, files)
            (folder / "memory.db-wal").write_bytes(b"injected")
            return recheck

        with patch.object(backup_recover, "verify_restored_files", side_effect=add_file):
            self.reject(plan)

    @unittest.skipUnless(sys.platform == "linux" and Path("/proc/self/fd").is_dir(), "requires procfs")
    def test_moving_restore_parent_aborts_and_cleans_the_original_staging_area(self):
        parent = self.root / "out"
        parent.mkdir()
        moved = self.root / "moved"
        target = parent / "copy"
        plan = self.recover(target=target)
        unpack = backup_recover._unpack_checked

        def move_parent(*args):
            result = unpack(*args)
            parent.rename(moved)
            parent.mkdir()
            (parent / "keep").write_bytes(b"unrelated")
            return result

        with patch.object(backup_recover, "_unpack_checked", side_effect=move_parent):
            self.reject(plan, target=target)
        self.assertEqual(list(moved.iterdir()), [])
        self.assertEqual((parent / "keep").read_bytes(), b"unrelated")

    def test_lock_covers_entire_review_and_releases_on_interrupt(self):
        plan = self.recover()

        def interrupt(*_args):
            with self.assertRaises(backup_auto._LockBusy), backup_auto._locked(self.repo, create=False):
                self.fail("lock was not held")
            raise KeyboardInterrupt

        with patch.object(backup_recover, "_unpack_checked", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            self.recover(execute=True, expected_plan_id=plan["plan_id"])
        self.assertFalse(self.target.exists())
        self.assertEqual(list(self.root.glob(".lm-restore-*")), [])
        with backup_auto._locked(self.repo, create=False):
            self.assertTrue(self.archive.exists())
