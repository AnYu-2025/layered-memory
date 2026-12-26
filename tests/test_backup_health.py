# SPDX-License-Identifier: MIT
"""Read-only, aggregate health reports for an operator's managed directory."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from layered_memory import Access, MemoryService, backup, backup_auto
from layered_memory.backup_health import check_backup_health
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    HAS_ARGON2 = False
else:
    HAS_ARGON2 = True


NOW = datetime(2025, 4, 4, 12, tzinfo=timezone.utc)
KEY = b"PRIVATE-local-test-key"


class HealthInputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "PRIVATE-backups"

    def test_invalid_parameters_fail_before_opening_repository(self):
        for key, values in {
            "password": (None, "", b"  ", b"x" * 4097),
            "max_age_hours": (True, 0, -1, 1.0, 876001),
            "min_copies": (True, 0, -1, "2", 100001),
            "min_free_mib": (False, -1, 0.5),
            "require_study": (0, "false"),
            "require_drill": (1, "true"),
        }.items():
            for value in values:
                with self.subTest(key=key), self.assertRaises(ValueError):
                    check_backup_health(self.folder, **{"password": KEY, key: value})
        for path in ("", "  ", "nul\0byte", None):
            with self.assertRaises(ValueError):
                check_backup_health(path, password=KEY)
        self.assertFalse(self.folder.exists())

    def test_missing_or_busy_repository_is_not_initialized_or_repaired(self):
        result = check_backup_health(self.folder, password=KEY, require_drill=True)
        self.assertEqual(result["status"], "error")
        self.assertIn("drill_required", result["issues"])
        self.assertNotIn("PRIVATE-", json.dumps(result))
        self.assertFalse(self.folder.exists())
        self.folder.mkdir()
        self.assertEqual(check_backup_health(self.folder, password=KEY)["status"], "error")
        self.assertEqual(list(self.folder.iterdir()), [])
        with backup_auto._locked(self.folder, create=True):
            busy = check_backup_health(self.folder, password=KEY)
            self.assertIn("lock_unavailable", busy["issues"])
            self.assertEqual(set(busy), set(result))

    def test_bad_index_is_never_rebuilt_or_disclosed(self):
        self.folder.mkdir()
        (self.folder / ".lm-auto.lock").touch()
        index = self.folder / ".lm-auto.json"
        self.assertIn("index_missing", check_backup_health(self.folder, password=KEY)["issues"])
        self.assertFalse(index.exists())
        for raw in (b"{", b'{"PRIVATE-duplicate":1,"PRIVATE-duplicate":1}', b"[]", b"\xff"):
            index.write_bytes(raw)
            report = check_backup_health(self.folder, password=KEY)
            self.assertIn("index_invalid", report["issues"])
            self.assertNotIn("PRIVATE-", json.dumps(report))
            self.assertEqual(index.read_bytes(), raw)


@unittest.skipUnless(HAS_ARGON2, "requires layered-memory[backup]")
class HealthArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.seed = Path(tmp.name) / "seed"
        db = Path(tmp.name) / "PRIVATE-notes.db"
        svc = MemoryService(db)
        for offset in (2, 1, 0):
            at = NOW - timedelta(days=offset)
            if offset == 0:
                study = StudyLedgerService(svc)
                study.capture_note(
                    Access("PRIVATE-owner", "lecture", "course", frozenset(DEFAULT_PERMS)),
                    source_key="PRIVATE-source", canonical_key="PRIVATE-topic", question="PRIVATE-question",
                    raw_transcript="PRIVATE-answer", summary="PRIVATE-summary", reflection="PRIVATE-text", now=1,
                )
            with (patch.object(backup_auto, "_now", return_value=at),
                  patch.object(backup, "datetime", wraps=datetime) as clock):
                clock.now.return_value = at
                backup_auto.auto_backup(db, cls.seed, password=KEY)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = shutil.copytree(self.seed, self.root / "PRIVATE-存档 #1%")
        self.old, self.middle, self.latest = sorted(self.folder.glob("*.lmb"))
        self.index = self.folder / ".lm-auto.json"
        clock = patch.object(backup_auto, "_now", return_value=NOW)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def check(self, *issues, **options):
        options.setdefault("password", KEY)
        result = check_backup_health(self.folder, **options)
        self.assertEqual(result["status"], "error" if issues else "ok")
        self.assertEqual(result["issues"], sorted(issues))
        text = json.dumps(result)
        for secret in ("PRIVATE-", self.root.name, self.latest.name, ".lm-auto", "Traceback"):
            self.assertNotIn(secret, text)
        return result

    def test_verified_times_come_from_manifests_without_mutating_repository(self):
        os.utime(self.latest, (1, 1))

        def snapshot():
            return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.folder.iterdir()}

        before = snapshot()
        report = self.check()
        self.assertEqual(snapshot(), before)
        self.assertEqual((report["registered"], report["verified"], report["verified_with_study"]), (3, 3, 1))
        self.assertEqual(report["latest_verified_at"], NOW.isoformat())
        self.assertEqual(report["latest_age_seconds"], 0)
        self.assertTrue(report["latest_has_study"])
        self.assertFalse(report["drill_current"])
        for digest in json.loads(self.index.read_bytes())["archives"].values():
            self.assertNotIn(digest, json.dumps(report))

    def test_age_threshold_and_clock_rollback_use_exact_times(self):
        self.clock.return_value = NOW + timedelta(hours=30)
        self.assertEqual(self.check()["latest_age_seconds"], 30 * 3600)
        self.clock.return_value += timedelta(microseconds=1)
        self.check("stale")
        self.clock.return_value = NOW - timedelta(microseconds=1)
        self.assertLess(self.check("clock_rollback")["latest_age_seconds"], 0)

    def test_copy_threshold_and_study_coverage(self):
        self.check(min_copies=3)
        self.check("insufficient_copies", min_copies=4)
        self.check(require_study=True)
        self.check("study_required", require_study=True, min_copies=2)

    def test_free_space_threshold_and_filesystem_failure(self):
        with patch("layered_memory.backup_health.shutil.disk_usage") as usage:
            usage.return_value = SimpleNamespace(free=3 * 1024 * 1024)
            self.assertEqual(self.check(min_free_mib=3)["free_mib"], 3)
            usage.return_value.free -= 1
            self.assertEqual(self.check("low_space", min_free_mib=3)["free_mib"], 2)
            usage.side_effect = OSError("PRIVATE-filesystem failure")
            self.assertIsNone(self.check("space_unavailable")["free_mib"])

    def test_unregistered_and_interrupted_copies_are_counted_without_traversal(self):
        extra = self.folder / "lm-auto-PRIVATE-orphan.lmb"
        extra.write_bytes(b"PRIVATE-corrupt")
        (self.folder / "manual.lmb").write_bytes(b"untouched")
        (self.folder / ".lm-index-interrupted").touch()
        sub = self.folder / ".lm-retire-PRIVATE-partial"
        sub.mkdir()
        (sub / self.latest.name).write_bytes(b"untouched")
        result = self.check("temporary_entries", "unregistered_archives")
        self.assertEqual((result["temporary_entries"], result["unregistered"]), (2, 1))
        self.assertEqual(result["verified"], 3)
        self.assertEqual(extra.read_bytes(), b"PRIVATE-corrupt")
        self.assertEqual((sub / self.latest.name).read_bytes(), b"untouched")

    def test_wrong_password_produces_no_usable_times_or_drill(self):
        with patch.object(backup_auto, "_drill_current") as drill:
            report = self.check("archive_invalid", "latest_unverified", "insufficient_copies",
                                "drill_required", password="PRIVATE-wrong", require_drill=True)
            drill.assert_not_called()
        self.assertEqual(report["verified"], 0)
        self.assertIsNone(report["latest_verified_at"])
        self.assertIsNone(report["latest_age_seconds"])
        self.assertIsNone(report["latest_has_study"])

    def test_missing_and_corrupt_entries_do_not_prevent_verifying_the_rest(self):
        self.old.unlink()
        self.latest.write_bytes(b"PRIVATE-truncated")
        report = self.check("archive_missing", "archive_invalid", "latest_unverified",
                            "study_required", require_study=True)
        self.assertEqual((report["registered"], report["verified"]), (3, 1))
        self.assertEqual(report["latest_age_seconds"], 86400)
        self.assertFalse(report["latest_has_study"])
        self.assertFalse(report["drill_current"])

    def test_hardlinks_and_changed_ciphertext_are_rejected(self):
        os.link(self.old, self.root / "alias")
        self.middle.write_bytes(self.latest.read_bytes())
        self.assertEqual(self.check("archive_invalid")["verified"], 1)

    def test_file_or_index_replacement_during_scan_is_detected_even_with_equal_bytes(self):
        inspect = backup_auto._inspect
        for target in (self.old, self.index):
            def replace_after_read(*args, **kwargs):
                result = inspect(*args, **kwargs)
                # The lock resolves parent aliases (including Windows short
                # paths) before inspection. Compare files, not path spellings.
                if args[0].samefile(self.latest):
                    moved = target.rename(self.root / target.name)
                    shutil.copy2(moved, target)
                return result

            with self.subTest(file=target.name), patch.object(backup_auto, "_inspect", replace_after_read):
                if target == self.old:
                    self.assertEqual(self.check("archive_changed")["verified"], 2)
                else:
                    self.assertEqual(self.check("repository_changed", "insufficient_copies")["verified"], 0)
                self.assertFalse(target.samefile(self.root / target.name))

    def test_drill_must_match_the_latest_verified_name_and_digest_under_lock(self):
        self.check("drill_required", require_drill=True)
        digest = json.loads(self.index.read_bytes())["archives"][self.latest.name]

        def current(root, name, registered_digest):
            with self.assertRaises(backup.BackupError):
                with backup_auto._locked(root, create=False):
                    self.fail("directory lock not held")
            return name == self.latest.name and registered_digest == digest

        with patch.object(backup_auto, "_drill_current", side_effect=current) as marker:
            self.assertTrue(self.check(require_drill=True)["drill_current"])
            marker.assert_called_once_with(self.folder.resolve(), self.latest.name, digest)
