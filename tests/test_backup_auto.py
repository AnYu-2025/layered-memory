# SPDX-License-Identifier: MIT
"""Due checks, retention, stale plans and interruptions using real encrypted archives."""

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing, contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, MemoryService, backup, backup_auto
from layered_memory.backup import BackupError
from layered_memory.backup_auto import auto_backup, prune_backups
from layered_memory.backup_retention import RetentionPolicy
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_glossary import default_sidecar_path
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None

BASE = datetime(2024, 1, 1, 12, tzinfo=timezone.utc)
LAST = BASE + timedelta(days=31)
ONE = RetentionPolicy(1, 0, 0, 0, 0)
KEY = b"local-test-password"


@contextmanager
def at(when):
    with (patch.object(backup_auto, "_now", return_value=when),
          patch.object(backup, "datetime", wraps=datetime) as clock):
        clock.now.return_value = when
        yield


@unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
class ScheduleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.db = Path(tmp.name) / "archive-source.db"
        MemoryService(cls.db)
        cls.seed = Path(tmp.name) / "seed"
        for when in (BASE, BASE + timedelta(days=1), LAST):
            with at(when):
                auto_backup(cls.db, cls.seed, password=KEY)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = shutil.copytree(self.seed, self.root / "scheduled")
        self.old, self.middle, self.latest = sorted(self.folder.glob("*.lmb"))
        self.index = self.folder / ".lm-auto.json"

    def tick(self, **options):
        return auto_backup(self.db, self.folder, password=KEY, policy=ONE, **options)

    def plan(self, policy=ONE, **options):
        return prune_backups(self.folder, password=KEY, policy=policy, **options)

    def apply(self, preview, policy=ONE):
        return self.plan(policy, execute=True, expected_plan_id=preview["plan_id"])

    def test_deadline_uses_manifest_not_mtime_and_skipping_never_prunes(self):
        os.utime(self.latest, (1, 1))
        with at(LAST + timedelta(hours=24, microseconds=-1)):
            skip = self.tick(prune=True)
        self.assertFalse(skip["created"])
        self.assertIsNone(skip["prune"])
        self.assertEqual(skip["due_in_seconds"], 1)
        self.assertEqual(len(list(self.folder.glob("*.lmb"))), 3)
        with at(LAST + timedelta(hours=24)):
            result = self.tick()
        self.assertTrue(result["created"])
        self.assertEqual(result["due_in_seconds"], 86400)
        self.assertEqual(len(list(self.folder.glob("*.lmb"))), 4)

    def test_auto_prunes_only_on_success_and_ignores_unregistered_files(self):
        manual = self.folder / "manual.lmb"
        lookalike = self.folder / self.old.name.replace(self.old.name[-36:-4], "f" * 32)
        shutil.copyfile(self.old, lookalike)
        backup.create_backup(self.db, manual)
        untouched = {path: path.read_bytes() for path in (manual, lookalike)}
        with at(LAST + timedelta(days=2)):
            result = self.tick(prune=True)
        self.assertEqual(result["prune"]["remove"], [self.latest.name, self.middle.name, self.old.name])
        self.assertTrue(result["prune"]["executed"])
        keep = self.folder / result["archive"]
        backup.verify_backup(keep, password=KEY)
        self.assertEqual(set(self.folder.glob("*.lmb")), {keep, *untouched})
        self.assertEqual({path: path.read_bytes() for path in untouched}, untouched)
        self.assertEqual(self.plan()["remove"], [])

    def test_preview_reports_union_and_bytes_and_requires_both_flags(self):
        rules = RetentionPolicy(1, 0, 0, 2, 0)
        preview = self.plan(rules)
        self.assertFalse(preview["executed"])
        self.assertEqual(preview["keep"], {self.latest.name: ["latest", "monthly"], self.middle.name: ["monthly"]})
        self.assertEqual(preview["remove"], [self.old.name])
        self.assertEqual(preview["bytes"], self.old.stat().st_size)
        for options in ({"execute": True}, {"expected_plan_id": preview["plan_id"]}):
            with self.assertRaises(BackupError):
                self.plan(rules, **options)
        self.assertTrue(self.old.exists())
        self.assertTrue(self.apply(preview, rules)["executed"])
        self.assertFalse(self.old.exists())
        self.assertTrue(self.middle.exists())
        with self.assertRaises(BackupError):
            self.apply(preview, rules)

    def test_policy_and_new_backup_each_invalidate_plan(self):
        preview = self.plan()
        with self.assertRaises(BackupError):
            self.apply(preview, RetentionPolicy(1, 0, 0, 0, 1))
        with at(LAST + timedelta(days=10)):
            self.tick()
        with self.assertRaises(BackupError):
            self.apply(preview)
        self.assertEqual(len(list(self.folder.glob("*.lmb"))), 4)

    def test_replaced_file_with_same_bytes_and_time_invalidates_plan(self):
        preview = self.plan()
        moved = self.middle.rename(self.root / "original")
        shutil.copy2(moved, self.middle)
        with self.assertRaises(BackupError):
            self.apply(preview)
        self.assertTrue(self.old.exists())
        self.assertTrue(self.middle.exists())

    def test_batch_stops_before_first_deletion_on_corruption_or_missing_file(self):
        preview = self.plan()
        data = self.middle.read_bytes()
        self.middle.write_bytes(data[:-1])
        with self.assertRaises(BackupError):
            self.apply(preview)
        self.middle.unlink()
        with self.assertRaises(BackupError):
            self.plan()
        self.assertTrue(self.old.exists())
        self.assertTrue(self.latest.exists())

    def test_failed_creation_or_readback_never_runs_cleanup(self):
        original = self.index.read_bytes()
        with patch.object(backup_auto, "create_backup", side_effect=OSError("no space")), self.assertRaises(BackupError):
            self.tick(prune=True)
        with (patch.object(backup_auto, "verify_backup", side_effect=[
                backup.verify_backup(self.latest, password=KEY), BackupError("bad readback")]),
              self.assertRaises(BackupError)):
            self.tick(prune=True)
        self.assertEqual(self.index.read_bytes(), original)
        self.assertEqual(set(self.folder.glob("*.lmb")), {self.old, self.middle, self.latest})

    def test_replaced_primary_at_the_same_path_cannot_expire_history(self):
        db = self.root / "separate.db"
        folder = self.root / "separate"
        MemoryService(db)
        with at(BASE):
            name = auto_backup(db, folder, password=KEY)["archive"]
        db.rename(db.with_suffix(".previous"))
        MemoryService(db)
        with self.assertRaises(BackupError):
            auto_backup(db, folder, password=KEY, policy=ONE, prune=True)
        self.assertEqual(list(folder.glob("*.lmb")), [folder / name])

    def test_first_study_ledger_forces_backup_and_its_disappearance_is_fatal(self):
        db = self.root / "study.db"
        folder = self.root / "with-study"
        service = MemoryService(db)
        with at(BASE):
            auto_backup(db, folder, password=KEY)
        StudyLedgerService(service)
        with at(BASE + timedelta(hours=1)):
            result = auto_backup(db, folder, password=KEY)
        self.assertTrue(result["created"])
        files = backup.verify_backup(folder / result["archive"], password=KEY)["files"]
        self.assertIn(backup.STUDY, files)
        default_sidecar_path(db).rename(self.root / "elsewhere.db")
        with self.assertRaises(BackupError):
            auto_backup(db, folder, password=KEY, policy=ONE, prune=True)
        self.assertEqual(len(list(folder.glob("*.lmb"))), 2)

    def test_malformed_missing_or_traversing_index_fails_closed(self):
        original = json.loads(self.index.read_bytes())
        escaped = self.root / self.old.name
        escaped.write_bytes(self.old.read_bytes())
        entries = original["archives"]
        entries["../" + self.old.name] = entries.pop(self.old.name)
        for data in (json.dumps(original), "{", '{"format":1,"format":2}'):
            self.index.write_text(data, encoding="ascii")
            with self.assertRaises(BackupError):
                self.tick(prune=True)
            with self.assertRaises(BackupError):
                self.plan()
        self.index.unlink()
        with self.assertRaises(BackupError):
            self.tick(prune=True)
        self.assertTrue(escaped.exists())
        self.assertTrue(self.old.exists())

    def test_linked_archive_or_metadata_is_never_accepted(self):
        for path in (self.old, self.latest, self.index):
            extra = self.root / "link"
            os.link(path, extra)
            with self.assertRaises(BackupError):
                self.plan()
            extra.unlink()
        moved = self.old.rename(self.root / "elsewhere")
        try:
            self.old.symlink_to(moved)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(BackupError):
            self.plan()
        self.assertTrue(moved.is_file())

    def test_clock_rollback_neither_skips_nor_removes(self):
        with at(LAST - timedelta(seconds=1)):
            with self.assertRaises(BackupError):
                self.tick(prune=True)
            with self.assertRaises(BackupError):
                self.plan()
        self.assertEqual(len(list(self.folder.glob("*.lmb"))), 3)

    def test_lost_monthly_copy_during_staging_restores_candidate(self):
        rules = RetentionPolicy(1, 0, 0, 2, 0)
        preview = self.plan(rules)
        original = self.index.read_bytes()
        remove = backup_auto.remove_checked

        def interrupt(path, expected, *, before_unlink, retained):
            def lose_copy():
                self.middle.rename(self.root / "moved")
                before_unlink()

            remove(path, expected, before_unlink=lose_copy, retained=retained)

        with patch.object(backup_auto, "remove_checked", interrupt), self.assertRaises(BackupError):
            self.apply(preview, rules)
        self.assertEqual(self.index.read_bytes(), original)
        self.assertTrue(self.old.exists())
        self.assertTrue(self.latest.exists())

    def test_interrupt_after_index_update_recovers_registration(self):
        preview = self.plan()
        original = self.index.read_bytes()
        with patch.object(backup_auto, "remove_checked", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.apply(preview)
        self.assertEqual(self.index.read_bytes(), original)
        self.assertTrue(self.old.exists())

    def test_in_place_sqlite_replacement_requires_manual_review(self):
        db, empty = self.root / "db", self.root / "blank"
        owner = Access("operator", "session", "project", frozenset(DEFAULT_PERMS))
        MemoryService(db).record_point(owner, "question", "answer", source_key="old", now=1)
        MemoryService(empty)
        store = self.root / "backups"
        with at(BASE):
            original = auto_backup(db, store, password=KEY)["archive"]
        before = db.stat()
        with closing(sqlite3.connect(empty)) as source, closing(sqlite3.connect(db)) as dest:
            source.backup(dest)
        self.assertTrue(os.path.samestat(before, db.stat()))
        with self.assertRaisesRegex(BackupError, "Review prune manually"):
            auto_backup(db, store, password=KEY, policy=ONE, prune=True)
        self.assertEqual(len(list(store.glob("*.lmb"))), 2)
        preview = prune_backups(store, password=KEY, policy=ONE)
        self.assertEqual(preview["manual_review"], [original])
        self.assertTrue((store / original).is_file())

    def test_reserved_sqlite_paths_and_unsafe_parameters_rejected(self):
        for target in (default_sidecar_path(self.db), Path(str(self.db) + "-journal")):
            with self.assertRaises(BackupError):
                auto_backup(self.db, target, password=KEY)
            self.assertFalse(target.exists())
        for args in ({"prune": "false"}, {"interval_hours": True}, {"interval_hours": 876001}):
            with self.assertRaises(BackupError):
                self.tick(**args)
        with self.assertRaises(BackupError):
            auto_backup(self.db, self.folder, password=None)


class LifecycleCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = self.root / "key"
        self.key.write_bytes(KEY)

    def test_watch_reloads_key_between_ticks_and_stops_cleanly(self):
        result = {"created": True, "due_in_seconds": 3600}
        seen = []

        def advance(seconds):
            self.assertEqual(seconds, 3600)
            seen.append(seconds)
            if len(seen) == 2:
                raise KeyboardInterrupt
            self.key.write_bytes(b"changed")

        args = ["auto", "--db", "memory.db", "--dir", "store", "--watch", "--password-file"]
        with (patch.object(backup_auto, "auto_backup", return_value=result) as tick,
              patch.object(backup.time, "sleep", advance), redirect_stdout(StringIO()) as out,
              redirect_stderr(StringIO())):
            self.assertEqual(backup.main([*args, "-"]), 2)
            self.assertEqual(backup.main([*args, str(self.key)]), 130)
        self.assertEqual([call.kwargs["password"] for call in tick.call_args_list], [KEY, b"changed"])
        self.assertEqual([json.loads(line) for line in out.getvalue().splitlines()], [result, result])

    @unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
    def test_manual_cli_requires_exact_plan_and_readable_replacement(self):
        db, plain, sealed = (self.root / name for name in ("live.db", "old.zip", "new.lmb"))
        MemoryService(db)
        backup.create_backup(db, plain)
        backup.rekey_backup(plain, sealed, new_password=KEY)
        args = ["retire", str(plain), "--replacement", str(sealed), "--new-password-file", str(self.key)]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(backup.main(args), 0)
        token = json.loads(out.getvalue())["plan_id"]
        with redirect_stderr(StringIO()), redirect_stdout(StringIO()):
            self.assertEqual(backup.main([*args, "--execute"]), 2)
            self.assertTrue(plain.exists())
            self.assertEqual(backup.main([*args, "--execute", "--expect-plan", token]), 0)
        self.assertFalse(plain.exists())
        self.assertTrue(sealed.exists())
