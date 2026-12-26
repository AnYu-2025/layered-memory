# SPDX-License-Identifier: MIT
"""End-to-end backup health, recovery drill scheduling and failure delivery."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import MemoryService, backup, backup_auto
from layered_memory.backup_auto import auto_backup, drill_latest
from layered_memory.backup_health import check_backup_health
from layered_memory.backup_retention import RetentionPolicy
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None

KEY = b"PRIVATE-operator-key"
ONE = RetentionPolicy(1, 0, 0, 0, 0)


class MonitoringCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root / "PRIVATE-backups"
        self.key = self.root / "PRIVATE-key"
        self.key.write_bytes(KEY)
        self.alerts = self.root / "PRIVATE-alerts"
        self.db = self.root / "PRIVATE-source.db"
        self.options = ["--dir", self.store, "--password-file", self.key, "--alert-dir", self.alerts]

    def invoke(self, *args, expected=0):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            result = backup.main(list(map(str, args)))
        self.assertEqual(result, expected, err.getvalue())
        for text in (out.getvalue(), err.getvalue()):
            self.assertNotIn("PRIVATE-", text)
            self.assertNotIn("Traceback", text)
        if expected:
            self.assertIn("backup_failure", err.getvalue())
        else:
            self.assertEqual(err.getvalue(), "")
        return json.loads(out.getvalue()) if out.getvalue() else None

    def events(self):
        result = []
        for path in self.alerts.glob("*.json"):
            data = json.loads(path.read_bytes())
            self.assertEqual(set(data), {"event", "operation", "code", "timestamp"})
            self.assertEqual(data["event"], "backup_failure")
            self.assertNotIn("PRIVATE-", str(data))
            result.append((data["operation"], data["code"]))
        return result

    def test_unhealthy_and_unavailable_credentials_have_distinct_exit_codes(self):
        result = self.invoke("health", *self.options, expected=1)
        self.assertIn("repository_unavailable", result["issues"])
        self.assertFalse(self.store.exists())
        self.key.unlink()
        self.assertIsNone(self.invoke("auto", "--db", self.db, *self.options, expected=2))
        self.assertCountEqual(self.events(), [("health", "unhealthy"), ("auto", "credentials_failed")])

    def test_default_alert_does_not_repeat_private_exception_to_stderr(self):
        self.key.unlink()
        with redirect_stderr(StringIO()) as err:
            result = backup.main(["health", "--dir", str(self.store), "--password-file", str(self.key)])
        self.assertEqual(result, 2)
        self.assertEqual(json.loads(err.getvalue())["code"], "credentials_failed")
        self.assertNotIn("PRIVATE-", err.getvalue())

    def test_failure_spool_cannot_create_database_or_schedule_paths(self):
        for target in (self.db, Path(str(self.db) + "-wal"), self.db.with_suffix(".study.db"), self.store):
            with self.subTest(target=target), redirect_stderr(StringIO()) as err:
                status = backup.main(["auto", "--db", str(self.db), "--dir", str(self.store),
                                      "--password-file", str(self.root / "absent"), "--alert-dir", str(target)])
            self.assertEqual(status, 2)
            self.assertEqual(json.loads(err.getvalue().splitlines()[-1])["channel"], "spool")
            self.assertFalse(target.exists())

    def test_auto_watch_failure_terminates_and_does_not_report_a_success(self):
        with (patch.object(backup_auto, "auto_backup", side_effect=OSError("PRIVATE-db-detail")),
              patch.object(backup.time, "sleep") as sleep):
            self.assertIsNone(self.invoke("auto", "--db", self.db, "--watch", *self.options, expected=2))
            sleep.assert_not_called()
        self.assertEqual(self.events(), [("auto", "backup_failed")])

    def test_manual_create_failure_is_reported_without_exposing_paths(self):
        self.invoke("create", "--db", self.db, "--password-file", self.key, "--alert-dir", self.alerts,
                    "-o", self.root / "PRIVATE-archive.lmb", expected=2)
        self.assertEqual(self.events(), [("create", "backup_failed")])

    def test_webhook_and_spooled_event_match_without_endpoint_or_error_details(self):
        endpoint = self.root / "PRIVATE-config"
        endpoint.write_text("https://alerts.invalid/PRIVATE-endpoint")
        endpoint.chmod(0o600)
        with patch("layered_memory.backup_alerts.HTTPSConnection") as client:
            request = client.return_value.request
            client.return_value.getresponse.return_value.status = 204
            self.invoke("health", *self.options, "--alert-webhook-file", endpoint, expected=1)
            request.assert_called_once()
            posted = json.loads(request.call_args.kwargs["body"])
        event, = self.alerts.glob("lm-alert-*.json")
        self.assertEqual(posted, json.loads(event.read_bytes()))
        self.assertNotIn("PRIVATE-", str(posted))
        self.assertEqual(self.events(), [("health", "unhealthy")])

    def test_invalid_delivery_does_not_mask_original_failure(self):
        self.alerts.write_text("unrelated")
        with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
            status = backup.main(["health", *map(str, self.options)])
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out.getvalue())["status"], "error")
        self.assertEqual([json.loads(line)["event"] for line in err.getvalue().splitlines()],
                         ["backup_failure", "alert_delivery_failed"])
        self.assertEqual(self.alerts.read_text(), "unrelated")

    def test_module_entrypoint_routes_policy_failure_without_traceback(self):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(backup.__file__).resolve().parents[1])
        proc = subprocess.run(
            [sys.executable, "-m", "layered_memory.backup", "auto", "--db", str(self.db),
             "--keep-last", "0", *map(str, self.options)], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(json.loads(proc.stderr)["code"], "configuration_failed")
        self.assertEqual(self.events(), [("auto", "configuration_failed")])
        self.assertFalse(self.store.exists())

    @unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
    def test_dual_database_monitoring_and_standalone_drill(self):
        StudyLedgerService(MemoryService(self.db))
        created = self.invoke("auto", "--db", self.db, *self.options)
        self.assertIsNone(created["drill"])
        archive = self.store / created["archive"]
        standalone = self.invoke("drill", "--archive", archive, "--password-file", self.key)
        self.assertTrue(standalone["has_study"])
        self.assertFalse((self.store / ".lm-drill.json").exists())
        args = ["health", *self.options, "--require-drill", "--require-study"]
        self.assertIn("drill_required", self.invoke(*args, expected=1)["issues"])
        self.assertEqual(self.invoke("drill", *self.options)["status"], "ok")
        ready = self.invoke(*args)
        self.assertTrue(ready["drill_current"])
        self.assertEqual(ready["verified_with_study"], 1)
        self.assertEqual(self.events(), [("health", "unhealthy")])

    @unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
    def test_drill_fails_before_cleanup_and_is_retried_when_not_due(self):
        MemoryService(self.db)
        yesterday = datetime.now(timezone.utc) - timedelta(days=2)
        with patch.object(backup, "datetime", wraps=datetime) as clock:
            clock.now.return_value = yesterday
            old = auto_backup(self.db, self.store, password=KEY)["archive"]
        args = ["auto", "--db", self.db, *self.options, "--drill", "--prune", "--keep-last", 1,
                "--keep-daily", 0, "--keep-weekly", 0, "--keep-monthly", 0, "--min-age-hours", 0]
        with (patch("layered_memory.backup_drill.drill_backup", side_effect=backup.BackupError("PRIVATE-error")),
              patch.object(backup_auto, "_prune") as prune):
            self.invoke(*args, expected=2)
            prune.assert_not_called()
        self.assertEqual(self.events(), [("auto", "drill_failed")])
        self.assertEqual(len(list(self.store.glob("*.lmb"))), 2)
        self.assertFalse(check_backup_health(self.store, password=KEY)["drill_current"])
        retried = self.invoke(*args)
        self.assertFalse(retried["created"])
        self.assertIsNone(retried["prune"])
        self.assertEqual(retried["drill"]["status"], "ok")
        self.assertTrue((self.store / old).exists())
        with patch("layered_memory.backup_drill.drill_backup") as drill:
            self.assertIsNone(self.invoke(*args)["drill"])
            drill.assert_not_called()
        self.assertEqual(len(self.events()), 1)

    @unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
    def test_cleanup_failure_is_distinct_from_failed_drill(self):
        MemoryService(self.db)
        with patch.object(backup_auto, "_prune", side_effect=OSError("PRIVATE-prune")):
            self.invoke("auto", "--db", self.db, *self.options, "--prune", "--drill", expected=2)
        self.assertEqual(self.events(), [("auto", "prune_failed")])
        self.assertTrue(check_backup_health(self.store, password=KEY)["drill_current"])


@unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
class DrillReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root / "store"
        self.db = self.root / "live.db"
        MemoryService(self.db)
        self.marker = self.store / ".lm-drill.json"

    def tick(self, **options):
        return auto_backup(self.db, self.store, password=KEY, policy=ONE, **options)

    def test_new_generation_requires_fresh_drill_and_can_prune_after_success(self):
        with patch.object(backup, "datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.now(timezone.utc) - timedelta(days=2)
            old = self.tick(drill=True)
        self.assertEqual(old["drill"]["status"], "ok")
        old_receipt = self.marker.read_bytes()
        new = self.tick(drill=True, prune=True)
        self.assertEqual(new["prune"]["remove"], [old["archive"]])
        self.assertEqual(new["drill"]["status"], "ok")
        self.assertNotEqual(old_receipt, self.marker.read_bytes())
        self.marker.write_bytes(old_receipt)
        self.assertEqual(check_backup_health(self.store, password=KEY, require_drill=True)["issues"],
                         ["drill_required"])
        self.assertEqual(self.tick(drill=True)["drill"]["status"], "ok")

    def test_interrupted_forced_rerun_does_not_reuse_previous_success(self):
        self.tick(drill=True)
        with patch("layered_memory.backup_drill.drill_backup", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                drill_latest(self.store, password=KEY)
        self.assertIsNone(json.loads(self.marker.read_bytes())["completed_at"])
        report = check_backup_health(self.store, password=KEY, require_drill=True)
        self.assertEqual(report["issues"], ["drill_required"])
        self.assertEqual(report["verified"], 1)

    def test_untrusted_receipt_is_never_overwritten_or_accepted(self):
        self.tick()
        for invalid in (b"unrelated", b'{"completed_at": true}', b"x" * 2049):
            self.marker.write_bytes(invalid)
            self.assertFalse(check_backup_health(self.store, password=KEY)["drill_current"])
            with self.assertRaises(backup.BackupError):
                drill_latest(self.store, password=KEY)
            self.assertEqual(self.marker.read_bytes(), invalid)
        os.link(self.marker, self.root / "other")
        with self.assertRaises(backup.BackupError):
            self.tick(drill=True)
        self.assertEqual(self.marker.read_bytes(), invalid)

    def test_future_or_wrong_digest_receipt_does_not_satisfy_health(self):
        self.tick(drill=True)
        receipt = json.loads(self.marker.read_bytes())
        for edit in ({"sha256": "0" * 64}, {"completed_at": "2099-01-01T00:00:00+00:00"},
                     {"completed_at": "2000-01-01T00:00:00+00:00"}):
            self.marker.write_text(json.dumps({**receipt, **edit}))
            self.assertFalse(check_backup_health(self.store, password=KEY)["drill_current"])

    def test_concurrent_drill_cannot_invalidate_owner_receipt(self):
        self.tick(drill=True)
        receipt = self.marker.read_bytes()
        with backup_auto._locked(self.store, create=False):
            with self.assertRaises(backup.BackupError):
                drill_latest(self.store, password=KEY)
        self.assertEqual(self.marker.read_bytes(), receipt)
