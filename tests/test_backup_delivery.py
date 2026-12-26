# SPDX-License-Identifier: MIT
"""Monitor delivery contracts across restarts, failed transports and partial acknowledgements."""

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import backup, backup_alerts, backup_monitor
from layered_memory.backup_incident import IncidentPolicy
from layered_memory.backup_monitor import monitor_backups, monitor_status
from layered_memory.backup_monitor_store import MonitorStore


class MonitorDeliveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.backups = self.root / "PRIVATE-备份"
        self.alerts = self.root / "PRIVATE-alerts"
        self.state = self.root / "PRIVATE-state"
        self.record = self.state / ".lm-monitor.json"
        self.key = self.root / "PRIVATE-key"
        self.key.write_bytes(b"PRIVATE-test-password")
        self.webhook = self.root / "PRIVATE-webhook"
        self.webhook.write_text("https://alerts.invalid/PRIVATE-target")
        self.webhook.chmod(0o600)
        self.clock = 1_700_000_000
        self.healthy = False
        self.stderr = StringIO()
        output = redirect_stderr(self.stderr)
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)
        https = patch.object(backup_alerts, "HTTPSConnection")
        self.request = https.start().return_value
        self.addCleanup(https.stop)
        self.request.getresponse.return_value.status = 204
        scan = patch.object(backup_monitor, "check_backup_health", side_effect=self.health)
        self.scan = scan.start()
        self.addCleanup(scan.stop)

    def health(self, *_args, **_kwargs):
        return {"status": "ok", "issues": []} if self.healthy else {"status": "error", "issues": ["stale"]}

    def tick(self, **kwargs):
        options = dict(password_file=self.key, policy=IncidentPolicy(1, 1, 1),
                       alert_dir=self.alerts, webhook_file=self.webhook)
        options.update(kwargs)
        with patch.object(backup_monitor.time, "time", return_value=self.clock):
            return monitor_backups(self.backups, self.state, **options)

    def sent(self):
        events = []
        for sent in self.request.request.call_args_list:
            item = json.loads(sent.kwargs["body"])
            self.assertEqual(sent.kwargs["headers"]["Idempotency-Key"], item["event_id"])
            self.assertNotIn("PRIVATE-", str(item))
            events.append(item)
        return events

    def local(self):
        return [json.loads(path.read_bytes()) for path in self.alerts.glob("lm-alert-*.json")]

    def test_failing_webhook_does_not_repeat_other_deliveries_or_reorder_recovery(self):
        self.request.getresponse.return_value.status = 503
        first = self.tick()
        self.assertEqual(first["pending_by_channel"], {"stderr": 0, "spool": 0, "webhook": 1})
        self.healthy = True
        self.clock += 10
        second = self.tick()
        self.assertEqual(second["phase"], "healthy")
        self.assertEqual(second["status"], "error")
        self.assertEqual(second["pending"], 2)
        self.assertEqual(second["oldest_pending_at"], first["last_check"])
        self.assertEqual(len(self.local()), 2)
        self.assertEqual(self.sent()[0], self.sent()[1])
        self.request.getresponse.return_value.status = 200
        final = self.tick()
        self.assertEqual((final["status"], final["pending"], final["event"]), ("ok", 0, None))
        calls = self.sent()
        self.assertEqual([i["event"] for i in calls], ["backup_failure"] * 3 + ["backup_recovered"])
        self.assertCountEqual(self.local(), calls[-2:])
        self.assertEqual(calls[2], calls[0])
        self.assertEqual(self.stderr.getvalue().count('"event":"backup_failure"'), 1)
        self.assertEqual(self.stderr.getvalue().count('"event":"backup_recovered"'), 1)
        self.assertNotIn("PRIVATE-", self.record.read_text() + self.stderr.getvalue())

    def test_spool_failure_does_not_resend_acknowledged_webhook(self):
        self.alerts.write_bytes(b"operator data")
        self.assertEqual(self.tick()["pending_by_channel"]["spool"], 1)
        self.assertEqual(self.alerts.read_bytes(), b"operator data")
        self.alerts.rename(self.root / "other")
        self.assertEqual(self.tick()["pending"], 0)
        self.assertEqual(self.local(), self.sent())
        self.assertEqual(len(self.sent()), 1)

    def test_reminders_are_due_by_incident_time_not_delivery_attempts(self):
        self.request.getresponse.side_effect = OSError("PRIVATE-no-route")
        self.assertEqual(self.tick()["event"], "backup_failure")
        self.clock += 3599
        self.assertIsNone(self.tick()["event"])
        self.clock += 1
        self.assertEqual(self.tick()["event"], "backup_reminder")
        self.request.getresponse.side_effect = None
        self.assertEqual(self.tick()["pending"], 0)
        self.assertEqual([e["event"] for e in self.sent()[-2:]], ["backup_failure", "backup_reminder"])
        self.assertCountEqual(self.local(), self.sent()[-2:])
        self.assertNotIn("PRIVATE-", self.stderr.getvalue())

    def test_crash_after_spooling_reuses_exact_file_and_identifier(self):
        save = MonitorStore.write
        calls = []

        def crash(store, data):
            calls.append(1)
            if len(calls) == 3:
                raise KeyboardInterrupt
            save(store, data)

        with patch.object(MonitorStore, "write", crash), self.assertRaises(KeyboardInterrupt):
            self.tick()
        self.request.request.assert_not_called()
        notice, = self.local()
        self.assertEqual(monitor_status(self.state)["pending_by_channel"]["spool"], 1)
        self.assertEqual(self.tick()["pending"], 0)
        self.assertEqual(self.local(), [notice])
        self.assertEqual(self.sent(), [notice])

    def test_webhook_replay_after_uncertain_acknowledgement_keeps_id(self):
        self.request.getresponse.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.tick()
        self.assertEqual(monitor_status(self.state)["pending"], 1)
        self.request.getresponse.side_effect = None
        self.assertIsNone(self.tick()["event"])
        self.assertEqual(self.sent(), self.local() * 2)
        self.assertEqual(monitor_status(self.state)["pending"], 0)

    def test_conflicting_spool_entry_is_not_overwritten_or_acknowledged(self):
        with patch.object(backup_alerts, "_spool", side_effect=PermissionError):
            self.tick()
        self.alerts.mkdir(mode=0o700)
        conflict = self.alerts / f"lm-alert-{self.sent()[0]['event_id']}.json"
        conflict.write_bytes(b"unrelated data")
        self.assertEqual(self.tick()["pending"], 1)
        self.assertEqual(conflict.read_bytes(), b"unrelated data")
        self.assertEqual(len(self.sent()), 1)

    def test_invalid_queued_data_stops_delivery_before_any_channel(self):
        self.request.getresponse.return_value.status = 404
        self.tick()
        self.request.request.reset_mock()
        self.scan.reset_mock()
        original = self.record.read_bytes()
        for edit in ({"kind": "PRIVATE-free-text"}, {"at": True}, {"id": "../bad"}, {"additional": "field"},
                     {"issues": ["PRIVATE-invalid"]}, {"channels": ["webhook", "webhook"]}, {"channels": []},
                     {"kind": "backup_recovered", "issues": []}, {"kind": "backup_reminder"}):
            with self.subTest(field=list(edit)):
                data = json.loads(original)
                data["pending"][0].update(edit)
                self.record.write_text(json.dumps(data))
                with self.assertRaises(backup.BackupError):
                    self.tick()
                with self.assertRaises(backup.BackupError):
                    monitor_status(self.state)
        self.request.request.assert_not_called()
        self.scan.assert_not_called()

    def test_new_webhook_target_cannot_receive_another_monitors_pending_events(self):
        self.request.getresponse.return_value.status = 503
        self.tick()
        before = self.record.read_bytes()
        other = self.root / "other-webhook"
        other.write_bytes(self.webhook.read_bytes())
        other.chmod(0o600)
        for path in (None, other):
            with self.subTest(path=path), self.assertRaises(backup.BackupError):
                self.tick(webhook_file=path)
        self.assertEqual(self.record.read_bytes(), before)
        self.assertEqual(len(self.sent()), 1)

    def test_out_of_order_or_noncontiguous_delivery_checkpoint_is_rejected(self):
        self.request.getresponse.return_value.status = 503
        self.tick()
        self.healthy = True
        self.tick()
        before = self.record.read_bytes()
        self.request.request.reset_mock()
        for edit in ({"channels": ["stderr", "webhook"]}, {"kind": "backup_recovered", "issues": []}):
            data = json.loads(before)
            data["pending"][0].update(edit)
            self.record.write_text(json.dumps(data))
            with self.assertRaises(backup.BackupError):
                self.tick()
        self.request.request.assert_not_called()

    def test_nonlocal_directories_are_refused_before_path_resolution(self):
        with (patch.object(Path, "resolve", side_effect=AssertionError("unexpected path lookup")),
              self.assertRaises(backup.BackupError)):
            self.tick(webhook_file="//host.invalid/share/config")
        self.assertFalse(self.state.exists())

    def test_queue_limit_does_not_drop_old_notices_or_advance_unreported_transition(self):
        with patch.object(backup_monitor, "_MAX_PENDING", 2):
            self.request.getresponse.return_value.status = 503
            self.tick()
            self.healthy = True
            self.tick()
            before = self.record.read_bytes()
            self.healthy = False
            with self.assertRaises(backup.BackupError):
                self.tick()
            self.assertEqual(before, self.record.read_bytes())
            self.request.getresponse.return_value.status = 200
            with patch.object(backup_monitor, "_BATCH", 1):
                result = self.tick()
                self.assertEqual(result["pending_by_channel"], {"webhook": 2, "stderr": 0, "spool": 0})
                self.assertEqual(len(self.local()), 3)
                self.assertEqual(self.tick()["pending"], 1)
                self.assertEqual(self.tick()["pending"], 0)
        self.assertEqual([item["event"] for item in self.sent()[-3:]],
                         ["backup_failure", "backup_recovered", "backup_failure"])

    def test_read_only_status_records_backlog_without_live_credentials(self):
        self.request.getresponse.return_value.status = 429
        self.tick()
        self.webhook.unlink()
        self.key.unlink()
        before = self.record.read_bytes()
        self.assertEqual(monitor_status(self.state)["pending"], 1)
        self.assertEqual(before, self.record.read_bytes())
        self.assertEqual(len(self.sent()), 1)

    def test_no_publication_or_network_before_durable_checkpoint(self):
        with patch.object(MonitorStore, "write", side_effect=OSError("disk full")), self.assertRaises(OSError):
            self.tick()
        self.assertFalse(self.record.exists())
        self.assertEqual(self.local(), [])
        self.request.request.assert_not_called()
        self.assertEqual(self.stderr.getvalue(), "")

    def test_clock_rollback_preserves_state_and_does_not_send_pending_events(self):
        self.request.getresponse.return_value.status = 503
        self.tick()
        before = self.record.read_bytes()
        self.clock -= 1
        with self.assertRaises(backup.BackupError) as err:
            self.tick()
        self.assertEqual(err.exception.alert_code, "clock_rollback")
        self.assertEqual(self.record.read_bytes(), before)
        self.assertEqual(len(self.sent()), 1)

    def test_cli_distinguishes_pending_delivery_from_active_incident(self):
        args = list(map(str, ["monitor", "--dir", self.backups, "--state-dir", self.state,
                             "--password-file", self.key, "--alert-webhook-file", self.webhook,
                             "--fail-after", 1, "--recover-after", 1]))
        self.request.getresponse.return_value.status = 429
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(backup.main(args), 2)
        self.assertEqual(json.loads(out.getvalue())["pending"], 1)
        self.request.getresponse.return_value.status = 204
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(backup.main(args), 1)
        self.assertEqual(json.loads(out.getvalue())["pending"], 0)
        self.healthy = True
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(backup.main(args), 0)
        self.assertEqual(json.loads(out.getvalue())["event"], "backup_recovered")
        with redirect_stderr(StringIO()) as err:
            self.assertEqual(backup.main([*args, "--min-copies", "10"]), 2)
        self.assertEqual(json.loads(err.getvalue())["code"], "configuration_changed")
        self.assertEqual(len(self.sent()), 3)

    def test_watch_waits_between_checks_and_reloads_password(self):
        args = ["monitor", "--dir", self.backups, "--state-dir", self.state, "--password-file", self.key,
                "--watch", "--check-minutes", "3", "--fail-after", "1"]
        sleeps = []

        def wait(seconds):
            sleeps.append(seconds)
            if len(sleeps) == 2:
                raise KeyboardInterrupt
            self.key.write_bytes(b"PRIVATE-rotated")

        with redirect_stdout(StringIO()) as out, patch.object(backup.time, "sleep", side_effect=wait):
            self.assertEqual(backup.main(list(map(str, args))), 130)
        self.assertEqual(sleeps, [180, 180])
        self.assertEqual([call.kwargs["password"] for call in self.scan.call_args_list],
                         [b"PRIVATE-test-password", b"PRIVATE-rotated"])
        self.assertEqual([json.loads(row)["event"] for row in out.getvalue().splitlines()],
                         ["backup_failure", None])
        self.assertNotIn("PRIVATE-", out.getvalue() + self.stderr.getvalue())

    def test_malformed_watch_options_fail_before_state_creation(self):
        base = ["monitor", "--dir", self.backups, "--state-dir", self.state]
        for extra in (["--watch", "--password-file", "-"], ["--password-file", self.key, "--check-minutes", "2"],
                      ["--watch", "--password-file", self.key, "--check-minutes", "0"]):
            with self.subTest(extra=extra):
                self.assertEqual(backup.main(list(map(str, [*base, *extra]))), 2)
        self.scan.assert_not_called()
        self.assertFalse(self.state.exists())
