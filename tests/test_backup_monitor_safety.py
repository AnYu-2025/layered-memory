# SPDX-License-Identifier: MIT
"""Distinguish competing monitor operations from invalid locks and corrupt queues."""

import errno
import json
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import backup, backup_auto, backup_monitor
from layered_memory.backup_incident import IncidentPolicy
from layered_memory.backup_monitor_store import monitor_store


class MonitorSafetyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.state = self.root / "monitor"
        self.record = self.state / ".lm-monitor.json"
        self.key = self.root / "key"
        self.repo = self.root / "repo"
        self.args = list(map(str, ["monitor", "--dir", self.repo, "--state-dir", self.state,
                                   "--password-file", self.key]))
        self.errors = StringIO()
        self.output = StringIO()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(redirect_stderr(self.errors))
        stack.enter_context(redirect_stdout(self.output))

    def test_watch_survives_busy_retry_without_incrementing_failure_streak(self):
        backup_monitor.monitor_backups(self.repo, self.state, password_file=self.key)
        before = self.record.read_bytes()
        retry = ExitStack()
        self.addCleanup(retry.close)
        retry.enter_context(monitor_store(self.state, create=False, writable=True))
        delays = []

        def wait(seconds):
            delays.append(seconds)
            if len(delays) <= 2:
                self.assertEqual(self.record.read_bytes(), before)
                if len(delays) == 2:
                    retry.close()
            else:
                raise KeyboardInterrupt

        with patch.object(backup.time, "sleep", side_effect=wait):
            self.assertEqual(backup.main([*self.args, "--watch", "--check-minutes", "2"]), 130)
        self.assertEqual(delays, [30, 30, 120])
        self.assertEqual(json.loads(self.output.getvalue())["failures"], 2)
        notice, event = map(json.loads, self.errors.getvalue().splitlines())
        self.assertEqual(notice, {"event": "monitor_deferred", "code": "state_busy", "retry_in_seconds": 30})
        self.assertEqual(event["event"], "backup_failure")

    def test_single_check_fails_fast_on_busy_monitor(self):
        with monitor_store(self.state, create=True), patch.object(backup.time, "sleep") as wait:
            self.assertEqual(backup.main(self.args), 2)
        wait.assert_not_called()
        self.assertFalse(self.record.exists())
        self.assertEqual(json.loads(self.errors.getvalue())["code"], "state_unavailable")

    def test_watch_does_not_retry_permanent_lock_errors(self):
        with (patch.object(backup_auto, "_lock_once", side_effect=OSError(errno.EIO, "PRIVATE-error")),
              patch.object(backup.time, "sleep", side_effect=AssertionError("unexpected wait"))):
            self.assertEqual(backup.main([*self.args, "--watch", "--lock-wait-seconds", "1"]), 2)
        self.assertEqual(json.loads(self.errors.getvalue())["code"], "state_unavailable")
        self.assertNotIn("PRIVATE", self.errors.getvalue())
        self.assertFalse(self.record.exists())

    def queue(self, policy):
        with (patch.object(backup_monitor, "_deliver", side_effect=OSError),
              patch.object(backup_monitor.time, "time", return_value=10)):
            backup_monitor.monitor_backups(self.repo, self.state, password_file=self.key, policy=policy)
        return json.loads(self.record.read_bytes())

    def assert_blocked(self, policy, data):
        self.record.write_text(json.dumps(data))
        before = self.record.read_bytes()
        with (patch.object(backup_monitor, "_deliver") as send,
              patch.object(backup_monitor, "_password_file") as key):
            with self.assertRaises(backup.BackupError):
                backup_monitor.retry_notifications(self.repo, self.state, policy=policy, execute=True)
            with self.assertRaises(backup.BackupError):
                backup_monitor.monitor_backups(self.repo, self.state, password_file=self.key, policy=policy)
            send.assert_not_called()
            key.assert_not_called()
        self.assertEqual(self.record.read_bytes(), before)

    def test_disabled_or_premature_reminders_block_all_channels(self):
        for hours in (0, 24):
            with self.subTest(hours=hours):
                self.state = self.root / str(hours)
                self.record = self.state / ".lm-monitor.json"
                policy = IncidentPolicy(1, 1, hours)
                data = self.queue(policy)
                data["incident"].update(last_check=11, last_alert=11, failures=2)
                data["pending"].append({**data["pending"][0], "id": "a" * 32, "at": 11, "kind": "backup_reminder"})
                self.assert_blocked(policy, data)

    def test_late_reminder_cannot_hide_impossible_queue_history(self):
        policy = IncidentPolicy(1, 1, 1)
        data = self.queue(policy)
        data["incident"].update(last_check=7200, last_alert=7200, failures=3)
        first = data["pending"][0]
        for index, at in enumerate((3610, 7200)):
            data["pending"].append({**first, "id": str(index) * 32, "at": at, "kind": "backup_reminder"})
        self.assert_blocked(policy, data)
        data["pending"].pop(1)
        first["at"] += 1
        self.assert_blocked(policy, data)
        # An already acknowledged failure may legitimately leave a lone reminder.
        data["pending"].pop(0)
        self.record.write_text(json.dumps(data))
        result = backup_monitor.retry_notifications(self.repo, self.state, policy=policy, execute=True)
        self.assertEqual(result["pending"], 0)

    def test_streak_inconsistent_with_bound_threshold_cannot_be_replayed(self):
        policy = IncidentPolicy(2, 2, 0)
        data = self.queue(policy)
        data["incident"]["failures"] = 2
        self.assert_blocked(policy, data)
