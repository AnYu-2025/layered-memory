# SPDX-License-Identifier: MIT
"""Exercise the Android bridge against the desktop backup and snapshot readers."""

from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from layered_memory import MemoryService
from layered_memory.backup import PRIMARY, STUDY, BackupError, restore_backup, verify_backup
from layered_memory.snapshots import list_snapshot_bundles, verify_snapshot
from layered_memory.study_guardrail import StudyLedgerService


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "android-standalone/app/src/main/python/mobile_runtime.py"


class AndroidBackupRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        # Give each test isolated bridge state without starting a loopback server.
        spec = importlib.util.spec_from_file_location("mobile_runtime", RUNTIME)
        assert spec is not None and spec.loader is not None
        self.runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.runtime)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.job = self.root / "job"
        self.job.mkdir(mode=0o700)
        self.archive = self.job / "snapshot.zip"
        self.service = MemoryService(self.root / "layered_memory.db")
        self.runtime._STATE.update(service=self.service, db_path=self.service.path)
        self.access = self.runtime._access()

    def _paired_study(self) -> StudyLedgerService:
        study = StudyLedgerService(self.service)
        card = study.capture_note(
            self.access, source_key="meal", canonical_key="meal", question="晚饭",
            raw_transcript="猪脚饭", summary="猪脚饭", now=1,
        )
        study.submit_recall_attempt(self.access, card["memory_id"], "猪脚饭", now=2)
        return study

    def test_primary_only_backup_returns_metadata_and_restores_on_desktop(self) -> None:
        point = self.runtime.record_point("晚饭", "private dinner")["point_id"]
        # Even the temporary SQLite copies stay inside the job directory.
        with patch.object(tempfile, "tempdir", str(self.root / "unavailable")):
            result = self.runtime.prepare_backup(str(self.job))
        self.assertEqual(result, {
            "ok": True, "has_study": False, "size_bytes": self.archive.stat().st_size,
        })
        self.assertEqual(list(self.job.iterdir()), [self.archive])
        if os.name == "posix":
            self.assertEqual(self.archive.stat().st_mode & 0o077, 0)
        self.assertTrue(self.service.erase_point_text(self.access, point))
        target = self.root / "restored"
        manifest = restore_backup(self.archive, target)
        self.assertEqual(set(manifest["files"]), {PRIMARY})
        recovered = MemoryService(target / PRIMARY)
        self.assertEqual(recovered.read_point(self.access, point), ("晚饭", "private dinner"))

    def test_paired_backup_restores_study_progress(self) -> None:
        study = self._paired_study()
        result = self.runtime.prepare_backup(str(self.job))
        self.assertTrue(result["has_study"])
        target = self.root / "restored"
        manifest = restore_backup(self.archive, target)
        self.assertEqual(set(manifest["files"]), {PRIMARY, STUDY})
        restored = StudyLedgerService(MemoryService(target / PRIMARY))
        self.assertEqual(
            restored.get_workspace_snapshot(self.access, now=3),
            study.get_workspace_snapshot(self.access, now=3),
        )

    def test_missing_paired_ledger_fails_without_publishing_primary(self) -> None:
        study = self._paired_study()
        study.sidecar_path.rename(self.root / "unavailable.db")
        with self.assertRaisesRegex(BackupError, "Paired StudyLedger database missing"):
            self.runtime.prepare_backup(str(self.job))
        self.assertEqual(list(self.job.iterdir()), [])

    def test_refuses_uninitialized_or_reused_workspace(self) -> None:
        with patch.dict(self.runtime._STATE, service=None), self.assertRaises(RuntimeError):
            self.runtime.prepare_backup(str(self.job))
        if os.name == "posix":
            alias = self.root / "alias"
            alias.symlink_to(self.job, target_is_directory=True)
            with self.assertRaises(ValueError):
                self.runtime.prepare_backup(str(alias))
        self.archive.write_bytes(b"prior result")
        with self.assertRaises(ValueError):
            self.runtime.prepare_backup(str(self.job))
        self.assertEqual(self.archive.read_bytes(), b"prior result")

    def test_verification_failure_discards_staging(self) -> None:
        with patch.object(self.runtime, "verify_backup", return_value={}):
            with self.assertRaisesRegex(RuntimeError, "verification"):
                self.runtime.prepare_backup(str(self.job))
        self.assertEqual(list(self.job.iterdir()), [])

    def test_concurrent_jobs_publish_once_without_overwriting(self) -> None:
        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(self.runtime.prepare_backup, str(self.job)) for _ in range(2)]
        self.assertCountEqual([type(job.exception()) for job in jobs], [type(None), ValueError])
        self.assertEqual(set(verify_backup(self.archive)["files"]), {PRIMARY})
        self.assertEqual(list(self.job.iterdir()), [self.archive])

    def test_same_second_snapshots_are_distinct_and_discoverable(self) -> None:
        with patch.object(self.runtime, "time") as clock:
            clock.time.return_value = 1234
            first = Path(self.runtime.export_snapshot()["path"])
            second = Path(self.runtime.export_snapshot()["path"])
        self.assertNotEqual(first, second)
        self.assertCountEqual(
            [item["name"] for item in list_snapshot_bundles(first.parent)],
            [first.name, second.name],
        )
        for path in (first, second):
            self.assertTrue(path.name.endswith(".tar.gz"))
            self.assertTrue(verify_snapshot(path).ok)

    def test_snapshot_collision_preserves_original(self) -> None:
        with patch.object(self.runtime, "time") as clock, patch.object(self.runtime, "uuid") as ids:
            clock.time.return_value = 1234
            ids.uuid4.return_value.hex = "duplicate"
            first = Path(self.runtime.export_snapshot(str(self.job))["path"])
            original = first.read_bytes()
            self.runtime.record_point("new", "content")
            with self.assertRaises(FileExistsError):
                self.runtime.export_snapshot(str(self.job))
        self.assertEqual(first.read_bytes(), original)
        self.assertEqual(list(self.job.iterdir()), [first])
