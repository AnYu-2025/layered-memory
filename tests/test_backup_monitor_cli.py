# SPDX-License-Identifier: MIT
"""Operator-facing incident transitions across independent backup CLI invocations."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, MemoryService, backup
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    HAS_CRYPTO = False
else:
    HAS_CRYPTO = True

needs_crypto = unittest.skipUnless(HAS_CRYPTO, "requires layered-memory[backup]")
KEY = b"PRIVATE-backup-passphrase\n"


class MonitorCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.store = self.root / "PRIVATE-备份 #1%"
        self.state = self.root / "PRIVATE-state"
        self.alerts = self.root / "PRIVATE-alerts"
        self.key = self.root / "PRIVATE-key"
        self.key.write_bytes(KEY)
        self.options = {
            "dir": self.store, "state_dir": self.state, "alert_dir": self.alerts, "password_file": self.key,
            "fail_after": 2, "recover_after": 2, "remind_hours": 24,
            "max_age_hours": 48, "min_copies": 1, "min_free_mib": 0,
        }

    def invoke(self, *args, expected=0, process=False):
        argv = list(map(str, args))
        if process:
            env = os.environ.copy()
            env["PYTHONPATH"] = str(Path(backup.__file__).resolve().parents[1])
            env["PYTHONUTF8"] = "1"
            child = subprocess.run(
                [sys.executable, "-m", "layered_memory.backup", *argv], cwd=self.root, env=env,
                stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", timeout=30,
            )
            code, stdout, stderr = child.returncode, child.stdout, child.stderr
        else:
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                code = backup.main(argv)
            stdout, stderr = out.getvalue(), err.getvalue()
        self.assertEqual(code, expected, stderr)
        for marker in ("PRIVATE-", self.root.name, "Traceback"):
            self.assertNotIn(marker, stdout + stderr)
        if argv[0] != "auto":
            self.assertNotIn("lm-auto-", stdout + stderr)
        return json.loads(stdout) if stdout else None, stderr

    def monitor(self, *flags, expected=1, process=False, **changes):
        args = ["monitor", *flags]
        for key, value in {**self.options, **changes}.items():
            args.extend(("--" + key.replace("_", "-"), value))
        return self.invoke(*args, expected=expected, process=process)

    def events(self):
        return [json.loads(p.read_bytes()) for p in self.alerts.glob("lm-alert-*.json")]

    def tick(self, phase, event=None, *, flags=(), process=False):
        before = self.events()
        expected = 0 if phase == "healthy" else 1
        report, stderr = self.monitor(*flags, expected=expected, process=process)
        self.assertEqual(report["phase"], phase)
        self.assertEqual(report["status"], "ok" if phase == "healthy" else "error")
        self.assertEqual(report["pending"], 0)
        self.assertEqual(report["event"], event)
        health = report["health"]
        self.assertEqual(health["status"], "ok" if phase in {"healthy", "recovering"} else "error")
        if event is None:
            self.assertEqual(stderr, "")
            self.assertCountEqual(self.events(), before)
        else:
            delivered = json.loads(stderr)
            self.assertEqual(delivered["operation"], "monitor")
            self.assertEqual(delivered["event"], event)
            self.assertIsInstance(delivered["event_id"], str)
            self.assertTrue(delivered["event_id"])
            self.assertNotIn(delivered["event_id"], {item["event_id"] for item in before})
            stamp = datetime.fromisoformat(delivered["timestamp"].replace("Z", "+00:00"))
            self.assertEqual(stamp.utcoffset(), timedelta(0))
            self.assertIsInstance(delivered["issues"], list)
            self.assertCountEqual(delivered["issues"], health["issues"])
            self.assertCountEqual(self.events(), [*before, delivered])
        return health

    def snapshot(self, directory):
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in directory.iterdir() if p.is_file()}

    def create_archive(self, *, with_study=False):
        db = self.root / "PRIVATE-live.db"
        svc = MemoryService(db)
        if with_study:
            study = StudyLedgerService(svc)
            study.capture_note(
                Access("PRIVATE-owner", "PRIVATE-session", "PRIVATE-project", frozenset(DEFAULT_PERMS)),
                question="PRIVATE-question", raw_transcript="PRIVATE-notes", source_key="PRIVATE-source",
                summary="PRIVATE-summary", canonical_key="PRIVATE-topic", reflection="PRIVATE-reflection", now=1,
            )
        args = ["auto", "--db", db, "--dir", self.store, "--password-file", self.key]
        if with_study:
            args.append("--drill")
        result, stderr = self.invoke(*args)
        self.assertEqual(stderr, "")
        self.assertTrue(result["created"])
        if with_study:
            self.assertTrue(result["drill"]["has_study"])
        return self.store / result["archive"]

    def test_failure_threshold_and_deduplication_survive_process_exit(self):
        first = self.tick("failing", process=True)
        self.assertIn("repository_unavailable", first["issues"])
        self.tick("open", "backup_failure", process=True)
        self.tick("open", process=True)
        self.assertFalse(self.store.exists())
        self.assertEqual(len(self.events()), 1)
        if os.name == "posix":
            for directory in (self.state, self.alerts):
                self.assertEqual(directory.stat().st_mode & 0o077, 0)

    def test_status_reports_saved_result_without_credentials_recheck_or_delivery(self):
        self.tick("failing")
        self.tick("open", "backup_failure")
        self.key.unlink()
        state, alerts = self.snapshot(self.state), self.snapshot(self.alerts)
        with (patch("layered_memory.backup_monitor.check_backup_health") as check,
              patch("layered_memory.backup_monitor._password_file") as credentials,
              patch("layered_memory.backup_monitor._deliver") as deliver):
            report, stderr = self.invoke("monitor-status", "--state-dir", self.state)
            check.assert_not_called()
            credentials.assert_not_called()
            deliver.assert_not_called()
        self.assertEqual(stderr, "")
        self.assertEqual(report["phase"], "open")
        self.assertEqual(report["pending"], 0)
        self.assertTrue(report["last_check"])
        self.assertEqual(self.snapshot(self.state), state)
        self.assertEqual(self.snapshot(self.alerts), alerts)
        self.assertFalse(self.store.exists())

    def test_status_does_not_initialize_missing_or_unrelated_state(self):
        self.invoke("monitor-status", "--state-dir", self.state, expected=2)
        self.assertFalse(self.state.exists())
        self.state.mkdir(mode=0o700)
        (self.state / "unrelated").write_bytes(b"PRIVATE-not-monitor-state")
        before = self.snapshot(self.state)
        self.invoke("monitor-status", "--state-dir", self.state, expected=2)
        self.assertEqual(self.snapshot(self.state), before)
        self.assertFalse(self.alerts.exists())

    def test_unreadable_credentials_use_the_same_failure_threshold(self):
        self.key.unlink()
        self.assertIn("credentials_failed", self.tick("failing")["issues"])
        self.key.write_bytes(b"  \n")
        self.assertIn("credentials_failed", self.tick("open", "backup_failure")["issues"])
        self.tick("open")
        self.assertFalse(self.store.exists())

    def test_repository_and_policy_changes_cannot_reuse_an_incident(self):
        self.tick("failing")
        before = self.snapshot(self.state)
        for change in ({"dir": self.root / "PRIVATE-other"}, {"alert_dir": self.root / "PRIVATE-moved"},
                       {"fail_after": 1}, {"recover_after": 3},
                       {"remind_hours": 12}, {"min_copies": 3}, {"max_age_hours": 96}, {"min_free_mib": 2}):
            with self.subTest(option=next(iter(change))):
                self.monitor(expected=2, **change)
                self.assertEqual(self.snapshot(self.state), before)
        for flag in ("--require-study", "--require-drill"):
            with self.subTest(flag=flag):
                self.monitor(flag, expected=2)
                self.assertEqual(self.snapshot(self.state), before)
        self.tick("open", "backup_failure")

    def test_overlapping_directories_cannot_initialize_a_missing_repository(self):
        for change in ({"state_dir": self.store}, {"state_dir": self.store / "private"},
                       {"dir": self.state / "backups"}, {"alert_dir": self.state}, {"alert_dir": self.store},
                       {"password_file": self.state / "key"}):
            with self.subTest(options=change):
                self.monitor(expected=2, **change)
                self.assertFalse(self.store.exists())
                self.assertFalse(self.state.exists())

    def test_invalid_thresholds_cannot_start_an_incident(self):
        for key in ("fail_after", "recover_after", "min_copies", "max_age_hours", "remind_hours", "min_free_mib"):
            with self.subTest(key=key):
                self.monitor(expected=2, **{key: -1})
                self.assertFalse(self.state.exists())

    @needs_crypto
    def test_dual_database_drill_closes_incident_after_two_healthy_processes(self):
        flags = ("--require-study", "--require-drill")
        self.tick("failing", flags=flags)
        self.tick("open", "backup_failure", flags=flags, process=True)
        archive = self.create_archive(with_study=True)
        before = self.snapshot(self.store)
        health = self.tick("recovering", flags=flags, process=True)
        self.assertTrue(health["drill_current"])
        self.assertEqual(health["verified_with_study"], 1)
        self.tick("healthy", "backup_recovered", flags=flags, process=True)
        self.tick("healthy", flags=flags)
        self.assertEqual(self.snapshot(self.store), before)
        for directory in (self.state, self.alerts):
            for data, _ in self.snapshot(directory).values():
                self.assertNotIn(b"PRIVATE-", data)
                self.assertNotIn(archive.name.encode(), data)

    @needs_crypto
    def test_insufficient_coverage_prevents_recovery_even_when_archive_verifies(self):
        self.create_archive()
        self.options["min_copies"] = 2
        health = self.tick("failing", flags=("--require-study", "--require-drill"))
        self.assertEqual(health["verified"], 1)
        self.assertCountEqual(health["issues"], ["insufficient_copies", "study_required", "drill_required"])

    @needs_crypto
    def test_interrupted_recovery_resets_streak_without_reopening_incident(self):
        self.create_archive()
        self.options["fail_after"] = 1
        self.key.unlink()
        self.tick("open", "backup_failure")
        self.key.write_bytes(KEY)
        self.tick("recovering")
        self.key.unlink()
        self.tick("open")
        self.key.write_bytes(KEY)
        self.tick("recovering")
        self.tick("healthy", "backup_recovered")
        self.key.unlink()
        self.tick("open", "backup_failure")
