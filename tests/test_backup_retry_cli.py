# SPDX-License-Identifier: MIT
"""Exercise standalone notification retries against real on-disk monitor queues."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import backup, backup_alerts, backup_monitor
from layered_memory.backup_incident import IncidentPolicy


ZERO = {"stderr": 0, "spool": 0, "webhook": 0}


class RetryCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "PRIVATE-备份 #1%"
        self.state = self.root / "PRIVATE-state"
        self.spool = self.root / "PRIVATE-spool"
        self.key = self.root / "PRIVATE-key"
        self.key.write_bytes(b"PRIVATE-passphrase")
        self.base = ("--dir", self.repo, "--state-dir", self.state)
        self.options = (*self.base, "--alert-dir", self.spool, "--fail-after", 1, "--recover-after", 1)
        post = patch.object(backup_alerts, "_post", side_effect=OSError("PRIVATE-endpoint"))
        self.post = post.start()
        self.addCleanup(post.stop)

    def invoke(self, *args, expected=0, child=False):
        argv = list(map(str, args))
        if child:
            self.assertNotIn("--alert-webhook-file", argv)
            env = dict(os.environ, PYTHONPATH=str(Path(backup.__file__).resolve().parents[1]), PYTHONUTF8="1")
            proc = subprocess.run(
                [sys.executable, "-m", "layered_memory.backup", *argv], cwd=self.root, env=env,
                stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", timeout=30,
            )
            code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
        else:
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                code = backup.main(argv)
            stdout, stderr = out.getvalue(), err.getvalue()
        self.assertEqual(code, expected, stderr)
        for marker in ("PRIVATE-", self.root.name, "Traceback"):
            self.assertNotIn(marker, stdout + stderr)
        return json.loads(stdout) if stdout else None, [json.loads(line) for line in stderr.splitlines()]

    def enqueue(self):
        with patch.object(backup_alerts, "_spool", side_effect=PermissionError("PRIVATE-local")):
            report, events = self.invoke("monitor", *self.options, "--password-file", self.key, expected=2)
        self.assertEqual(events[0]["event"], report["event"])
        return events[0]

    def retry(self, *args, expected=0, child=False):
        return self.invoke("monitor-retry", *self.options, *args, expected=expected, child=child)

    def rejected(self, *args):
        result, errors = self.retry(*args, expected=2)
        self.assertIsNone(result)
        error, = errors
        self.assertEqual((error["event"], error["operation"]), ("monitor_failed", "monitor-retry"))
        return error["code"]

    def snapshot(self):
        return {p.name: (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes()) for p in self.state.iterdir()}

    def test_preview_is_read_only_even_with_an_undelivered_webhook(self):
        self.options += ("--alert-webhook-file", self.root / "PRIVATE-webhook")
        self.enqueue()
        before = self.snapshot()
        self.post.reset_mock()
        with (patch.object(backup_monitor, "_password_file") as password,
              patch.object(backup_monitor, "check_backup_health") as health,
              patch.object(backup_monitor, "_deliver") as deliver,
              patch.object(backup_monitor.time, "time", return_value=0)):
            # Clock rollback blocks delivery but must leave the queue inspectable.
            preview, errors = self.retry()
            self.assertEqual(self.rejected("--execute"), "clock_rollback")
        for operation in (password, health, deliver, self.post):
            operation.assert_not_called()
        self.assertEqual(errors, [])
        self.assertIs(preview["executed"], False)
        self.assertEqual((preview["pending_before"], preview["pending"]), (1, 1))
        self.assertEqual(preview["eligible_by_channel"], {**ZERO, "spool": 1, "webhook": 1})
        self.assertEqual(preview["delivered_by_channel"], ZERO)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.spool.exists())

    def test_subprocess_drains_an_open_incident_after_repository_and_key_disappear(self):
        self.repo.mkdir()
        event = self.enqueue()
        record = self.state / ".lm-monitor.json"
        original = json.loads(record.read_bytes())
        self.repo.rmdir()
        self.key.unlink()
        result, errors = self.retry("--execute", child=True)
        self.assertEqual(errors, [])
        self.assertIs(result["executed"], True)
        self.assertEqual((result["pending_before"], result["pending"], result["phase"]), (1, 0, "open"))
        self.assertEqual(result["delivered_by_channel"], {**ZERO, "spool": 1})
        self.assertEqual(json.loads(record.read_bytes()), {**original, "pending": []})
        for field, value in original["incident"].items():
            self.assertEqual(result[field], value)
        self.assertEqual(result["issues"], original["issues"])
        again, errors = self.retry("--execute", child=True)
        self.assertEqual((again["pending_before"], again["delivered_by_channel"], errors), (0, ZERO, []))
        path, = self.spool.glob("lm-alert-*.json")
        self.assertEqual(json.loads(path.read_bytes()), event)
        self.assertFalse(self.repo.exists())
        self.assertFalse(self.key.exists())

    def test_limit_applies_independently_to_each_unacknowledged_channel(self):
        self.options += ("--alert-webhook-file", self.root / "PRIVATE-webhook")
        failure = self.enqueue()
        with patch.object(backup_monitor, "check_backup_health", return_value={"status": "ok", "issues": []}):
            recovery = self.enqueue()
        self.post.reset_mock()
        first, errors = self.retry("--execute", "--limit", 1, expected=2)
        self.assertEqual(errors, [{"event": "alert_delivery_failed", "channel": "webhook"}])
        self.assertEqual(first["delivered_by_channel"], {**ZERO, "spool": 1})
        self.assertEqual(first["pending_by_channel"], {**ZERO, "spool": 1, "webhook": 2})
        self.post.side_effect = None
        second, errors = self.retry("--execute", "--limit", 1, expected=2)
        self.assertEqual(errors, [])
        self.assertEqual(second["delivered_by_channel"], {**ZERO, "spool": 1, "webhook": 1})
        self.assertEqual((second["pending_before"], second["pending"]), (2, 1))
        last, errors = self.retry("--execute")
        self.assertEqual((last["pending"], last["status"], errors), (0, "ok", []))
        self.assertEqual(last["delivered_by_channel"], {**ZERO, "webhook": 1})
        self.assertEqual([json.loads(call.args[1]) for call in self.post.call_args_list], [failure, failure, recovery])
        self.assertCountEqual([json.loads(p.read_bytes()) for p in self.spool.glob("*.json")], [failure, recovery])

    def test_default_batch_drains_only_eight_stderr_notices(self):
        self.options = self.base
        with (patch.object(backup_alerts, "_stderr", return_value=False),
              patch.object(backup_monitor.time, "time") as clock):
            for day in range(10):
                clock.return_value = 1_700_000_000 + 86400 * day
                self.invoke("monitor", *self.options, "--password-file", self.key, expected=2 if day else 1)
        first, events = self.retry("--execute", expected=2)
        self.assertEqual((first["pending_before"], first["pending"]), (9, 1))
        self.assertEqual(first["eligible_by_channel"], {**ZERO, "stderr": 8})
        self.assertEqual(first["delivered_by_channel"], {**ZERO, "stderr": 8})
        self.assertEqual([e["event"] for e in events], ["backup_failure"] + ["backup_reminder"] * 7)
        last, tail = self.retry("--execute")
        self.assertEqual(last["delivered_by_channel"], {**ZERO, "stderr": 1})
        self.assertEqual(len({e["event_id"] for e in events + tail}), 9)

    def test_retry_requires_matching_repository_channels_and_policy(self):
        self.options += ("--min-copies", 3, "--max-age-hours", 48, "--require-study", "--require-drill")
        self.enqueue()
        before = self.snapshot()
        for flag, value in (("--dir", self.root / "other"), ("--alert-dir", self.root / "different"),
                            ("--fail-after", 2), ("--min-copies", 1), ("--remind-hours", 0)):
            with self.subTest(flag=flag):
                self.assertEqual(self.rejected("--execute", flag, value), "configuration_changed")
                self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.spool.exists())
        self.assertFalse((self.root / "different").exists())
        self.retry("--execute")

    def test_missing_or_corrupt_state_never_initializes_or_delivers(self):
        self.rejected()
        self.rejected("--execute")
        self.assertFalse(self.state.exists())
        self.state.mkdir(mode=0o700)
        self.rejected("--execute")
        self.assertEqual(list(self.state.iterdir()), [])
        self.enqueue()
        (self.state / ".lm-monitor.json").write_bytes(b'{"PRIVATE-broken":')
        before = self.snapshot()
        self.rejected()
        self.rejected("--execute")
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.spool.exists())

    def test_out_of_range_limits_and_waits_preserve_backlog(self):
        self.enqueue()
        before = self.snapshot()
        for flag, value in (("--limit", 0), ("--limit", 65), ("--lock-wait-seconds", -1), ("--lock-wait-seconds", 301)):
            with self.subTest(flag=flag, value=value):
                self.assertEqual(self.rejected("--execute", flag, value), "configuration_failed")
                self.assertEqual(self.snapshot(), before)
        for options in ({"execute": 1}, {"limit": True}, {"lock_wait_seconds": False}):
            with self.subTest(options=options), self.assertRaises(backup.BackupError):
                backup_monitor.retry_notifications(
                    self.repo, self.state, policy=IncidentPolicy(1, 1), alert_dir=self.spool, **options,
                )
        self.assertFalse(self.spool.exists())
        self.retry("--execute", "--limit", 64, "--lock-wait-seconds", 300)

    def test_parser_requires_both_directories_and_refuses_password_options(self):
        for args in (("--state-dir", self.state), ("--dir", self.repo), (*self.base, "--password-file", "-")):
            with self.subTest(args=args), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as result:
                backup.main(["monitor-retry", *map(str, args)])
            self.assertEqual(result.exception.code, 2)
        self.assertFalse(self.state.exists())
