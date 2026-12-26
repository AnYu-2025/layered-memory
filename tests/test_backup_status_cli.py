# SPDX-License-Identifier: MIT
"""Independent watchdog probes of real monitor state. Never contact an external service."""

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO, TextIOWrapper
from pathlib import Path
from unittest.mock import patch

from layered_memory import backup, backup_alerts, backup_auto, backup_monitor
from layered_memory.backup_monitor_store import monitor_store


class MonitorStatusCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.state = self.root / "PRIVATE-monitor"
        self.record = self.state / ".lm-monitor.json"
        self.key = self.root / "PRIVATE-key"
        self.key.write_bytes(b"PRIVATE-password")
        self.repo = self.root / "PRIVATE-repo"
        self.now = 1_700_000_000

    def tick(self, healthy=True, **kwargs):
        report = {"status": "ok", "issues": []} if healthy else {"status": "error", "issues": ["stale"]}
        with (patch.object(backup_monitor.time, "time", return_value=self.now),
              patch.object(backup_monitor, "check_backup_health", return_value=report),
              redirect_stderr(StringIO())):
            return backup_monitor.monitor_backups(self.repo, self.state, password_file=self.key, **kwargs)

    def status(self, *flags, expected=0, error=None):
        with (patch.object(backup_monitor.time, "time", return_value=self.now),
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
            code = backup.main(["monitor-status", "--state-dir", str(self.state), *flags])
        self.assertEqual(code, expected, err.getvalue())
        self.assertNotIn("PRIVATE-", out.getvalue() + err.getvalue())
        if error:
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(json.loads(err.getvalue()),
                             {"event": "monitor_failed", "operation": "monitor-status", "code": error})
            return None
        self.assertEqual(err.getvalue(), "")
        return out.getvalue() if "prometheus" in flags else json.loads(out.getvalue())

    def test_expired_healthy_snapshot_does_not_mask_a_stopped_monitor(self):
        self.tick()
        before = self.record.read_bytes()
        self.key.unlink()
        self.now += 90 * 60
        args = ["--max-check-age-minutes", "90"]
        self.assertEqual(self.status(*args)["status"], "ok")
        self.now += 1
        expired = self.status(*args, expected=1)
        self.assertEqual(expired["phase"], "healthy")
        self.assertEqual(expired["status"], "error")
        self.assertTrue(expired["check_overdue"])
        self.assertEqual(expired["check_age_seconds"], 5401)
        self.assertEqual(self.status()["status"], "ok")
        self.assertEqual(self.record.read_bytes(), before)
        self.assertFalse(self.repo.exists())

    def test_freshness_probe_is_independent_of_incident_and_recovery(self):
        for healthy, phase in ((False, "failing"), (False, "open"), (True, "recovering"), (True, "healthy")):
            self.tick(healthy)
            self.assertEqual(self.status("--max-check-age-minutes", "1")["phase"], phase)
            strict = self.status("--fail-on-error", expected=0 if phase == "healthy" else 1)
            self.assertEqual(strict["phase"], phase)
            self.now += 5

    def test_pending_age_tracks_original_event_after_later_checks(self):
        with patch.object(backup_alerts, "_stderr", return_value=False):
            self.tick(False)
            self.tick(False)
            self.now += 60
            self.tick()
            self.tick()
        self.assertEqual(self.status("--max-pending-age-minutes", "1")["phase"], "healthy")
        self.assertEqual(self.status("--fail-on-error", expected=1)["pending"], 2)
        self.now += 1
        self.status("--max-check-age-minutes", "1")
        report = self.status("--max-pending-age-minutes", "1", expected=1)
        self.assertTrue(report["delivery_overdue"])
        self.assertEqual((report["check_age_seconds"], report["oldest_pending_age_seconds"]), (1, 61))
        self.assertEqual(report["pending_by_channel"]["stderr"], 2)

    def test_clock_rollback_is_visible_and_fails_age_probes(self):
        self.tick()
        self.now -= 1
        result = self.status()
        self.assertTrue(result["clock_rollback"])
        self.assertEqual(result["check_age_seconds"], 0)
        self.status("--max-check-age-minutes", "10", expected=1)
        self.status("--max-pending-age-minutes", "10", expected=1)
        self.status("--fail-on-error", expected=1)

    def test_prometheus_probes_are_read_only_even_with_missing_webhook(self):
        target = self.root / "PRIVATE-webhook"
        self.tick(False, webhook_file=target)
        self.tick(False, webhook_file=target)
        before = self.record.read_bytes()
        self.key.unlink()
        self.now += 61
        with (patch.object(backup_monitor, "_deliver") as send,
              patch.object(backup_monitor, "_password_file") as read,
              patch.object(backup_monitor, "check_backup_health") as scan):
            output = self.status("--format", "prometheus", "--max-pending-age-minutes", "1", expected=1)
        for call in (send, read, scan):
            call.assert_not_called()
        self.assertIn('layered_memory_backup_monitor_phase{phase="open"} 1\n', output)
        self.assertIn('layered_memory_backup_monitor_pending_by_channel{channel="webhook"} 1\n', output)
        self.assertIn("layered_memory_backup_monitor_delivery_overdue 1\n", output)
        self.assertNotIn("stale", output)
        self.assertEqual(self.record.read_bytes(), before)

    def test_corrupt_state_never_emits_partial_metrics_or_creates_a_store(self):
        self.status("--format", "prometheus", expected=2, error="state_unavailable")
        self.assertFalse(self.state.exists())
        self.tick()
        data = json.loads(self.record.read_bytes())
        data["incident"]["phase"] = "PRIVATE-injected"
        self.record.write_text(json.dumps(data))
        self.status("--format", "prometheus", expected=2, error="state_unavailable")

    def test_prometheus_uses_lf_and_ascii_despite_windows_or_terminal_settings(self):
        self.tick()
        expected = self.status("--format", "prometheus").encode("ascii")
        for encoding in ("utf-16", "utf-8"):
            with (TextIOWrapper(BytesIO(), encoding=encoding, newline="\r\n") as out,
                  redirect_stdout(out), patch.object(backup_monitor.time, "time", return_value=self.now)):
                self.assertEqual(backup.main(["monitor-status", "--state-dir", str(self.state),
                                              "--format", "prometheus"]), 0)
                self.assertEqual(out.buffer.getvalue(), expected)

    def test_incomplete_metrics_write_fails_closed(self):
        self.tick()
        with (redirect_stdout(StringIO()) as out, patch.object(out, "write", return_value=1),
              redirect_stderr(StringIO()) as err):
            self.assertEqual(backup.main(["monitor-status", "--state-dir", str(self.state),
                                          "--format", "prometheus"]), 2)
        self.assertEqual(json.loads(err.getvalue())["code"], "output_failed")

    def test_invalid_limits_return_configuration_error(self):
        with patch.object(backup_monitor, "monitor_store") as store:
            for option in ("--max-check-age-minutes", "--max-pending-age-minutes"):
                for limit in ("0", "-1", "5256001"):
                    self.status(option, limit, "--lock-wait-seconds", "300", expected=2, error="configuration_failed")
            store.assert_not_called()
        self.status("--lock-wait-seconds", "301", expected=2, error="configuration_failed")
        with self.assertRaises(backup.BackupError):
            self.tick(lock_wait_seconds=True)

    def test_status_can_wait_for_published_update_without_skipping_lock(self):
        with (monitor_store(self.state, create=True) as owner,
              patch.object(backup_auto, "time") as clock):
            owner.read()
            self.status(expected=2, error="state_unavailable")
            clock.sleep.assert_not_called()
            clock.monotonic.return_value = 100.0
            clock.sleep.side_effect = lambda _: setattr(clock.monotonic, "return_value", 105.0)
            self.status("--lock-wait-seconds", "3", expected=2, error="state_unavailable")
            clock.sleep.assert_called_once()
        self.tick(lock_wait_seconds=1)
        self.assertEqual(self.status("--lock-wait-seconds", "1")["status"], "ok")
