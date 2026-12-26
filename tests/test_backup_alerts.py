# SPDX-License-Identifier: MIT
"""Failure notifications use a fixed schema and independent, optional channels."""

import json
import os
import ssl
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import backup_alerts


class BackupAlertsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.spool = self.root / "PRIVATE-通知"
        self.config = self.root / "PRIVATE-config"
        self.config.write_bytes(b"https://alerts.invalid:8443/PRIVATE-hook?key=PRIVATE-secret\r\n")
        self.config.chmod(0o600)
        client = patch.object(backup_alerts, "HTTPSConnection")
        self.https = client.start()
        self.addCleanup(client.stop)
        self.conn = self.https.return_value
        self.response = self.conn.getresponse.return_value
        self.response.status = 204

    def emit(self, operation="auto", code="backup_failed", *, expected=True, **kwargs):
        with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
            delivered = backup_alerts.emit_alert(operation, code, **kwargs)
        self.assertIs(delivered, expected)
        self.assertEqual(out.getvalue(), "")
        text = err.getvalue()
        for marker in ("PRIVATE-", "alerts.invalid", self.root.name, "Traceback"):
            self.assertNotIn(marker, text)
        reports = [json.loads(line) for line in text.splitlines()]
        self.assertEqual(set(reports[0]), {"event", "operation", "code", "timestamp"})
        self.assertEqual(reports[0]["event"], "backup_failure")
        self.assertEqual(datetime.fromisoformat(reports[0]["timestamp"]).utcoffset(), timedelta(0))
        for failure in reports[1:]:
            self.assertEqual(set(failure), {"event", "channel"})
            self.assertEqual(failure["event"], "alert_delivery_failed")
        return reports

    def test_stderr_only_by_default_for_every_operation_and_code(self):
        operations = ("auto", "health", "drill", "prune", "create", "verify", "restore", "retire", "rekey", "plan")
        codes = ("operation_failed", "credentials_failed", "configuration_failed", "backup_failed",
                 "drill_failed", "prune_failed", "health_failed", "unhealthy", "output_failed")
        for i, operation in enumerate(operations):
            code = codes[i % len(codes)]
            report, = self.emit(operation, code)
            self.assertEqual((report["operation"], report["code"]), (operation, code))
        self.https.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [self.config])

    def test_untrusted_values_never_reach_payload_or_external_channels(self):
        for unsafe in ("PRIVATE-error\nnew line", ["PRIVATE-input"], None):
            report, = self.emit(unsafe, unsafe, alert_dir=self.spool, webhook_file=self.config, expected=False)
            self.assertEqual((report["operation"], report["code"]), ("unknown", "operation_failed"))
        self.https.assert_not_called()
        self.assertFalse(self.spool.exists())

    def test_private_unique_json_files_match_stderr(self):
        first, = self.emit(alert_dir=str(self.spool))
        second, = self.emit("drill", "drill_failed", alert_dir=self.spool)
        files = list(self.spool.iterdir())
        self.assertEqual(len(files), 2)
        self.assertTrue(all(path.suffix == ".json" for path in files))
        self.assertCountEqual([json.loads(path.read_bytes()) for path in files], [first, second])
        if os.name == "posix":
            self.assertEqual(self.spool.stat().st_mode & 0o077, 0)
            for path in files:
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_collision_and_sync_failure_never_replace_or_publish_partial_json(self):
        with patch.object(backup_alerts.secrets, "token_hex", return_value="same"):
            self.emit(alert_dir=self.spool)
            prior, = self.spool.iterdir()
            original = prior.read_bytes()
            _, failure = self.emit("plan", alert_dir=self.spool, expected=False)
            self.assertEqual(failure["channel"], "spool")
        with patch("os.fsync", side_effect=OSError("PRIVATE-device")):
            self.emit(alert_dir=self.spool, expected=False)
        self.assertEqual(list(self.spool.iterdir()), [prior])
        self.assertEqual(prior.read_bytes(), original)

    def test_direct_https_post_has_verified_tls_timeout_and_no_proxy(self):
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://PRIVATE-proxy.invalid"}):
            report, = self.emit(webhook_file=str(self.config))
        self.assertEqual(self.https.call_args.args, ("alerts.invalid",))
        options = self.https.call_args.kwargs
        self.assertEqual(options["port"], 8443)
        self.assertTrue(0 < options["timeout"] <= 10)
        self.assertEqual(options["context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(options["context"].check_hostname)
        self.conn.set_tunnel.assert_not_called()
        request = self.conn.request.call_args
        self.assertEqual(request.args, ("POST", "/PRIVATE-hook?key=PRIVATE-secret"))
        self.assertEqual(request.kwargs["headers"]["Content-Type"], "application/json")
        self.assertEqual(json.loads(request.kwargs["body"]), report)
        self.response.read.assert_not_called()
        self.response.close.assert_called_once()
        self.conn.close.assert_called_once()

    def test_malformed_or_insecure_webhook_targets_never_connect(self):
        for target in (
            b"", b" https://alerts.invalid", b"http://alerts.invalid", b"https://",
            b"https://user:PRIVATE-pass@alerts.invalid", b"https://alerts.invalid/#PRIVATE-secret",
            b"https://alerts.invalid:0", b"https://alerts.invalid:65536", b"https://alerts.invalid:",
            b"https://alerts.invalid\nhttps://second.invalid", b"https://alerts.invalid\r\n\r\n",
            b"https://alerts.invalid/\t", b"https://alerts.invalid/\x00", b"https://alerts.invalid/\xff",
            b"https://alerts.invalid/" + b"x" * 4096,
        ):
            self.config.write_bytes(target)
            _, failure = self.emit(webhook_file=self.config, expected=False)
            self.assertEqual(failure["channel"], "webhook")
        self.https.assert_not_called()

    def test_redirects_and_http_errors_do_not_read_bodies_or_retry(self):
        for i, status in enumerate((301, 302, 307, 308, 400, 500), 1):
            self.response.status = status
            _, failure = self.emit(webhook_file=self.config, expected=False)
            self.assertEqual(failure["channel"], "webhook")
            self.assertEqual(self.https.call_count, i)
            self.assertEqual(self.conn.request.call_count, i)
        self.response.read.assert_not_called()

    def test_delivery_failures_are_independent_and_redacted(self):
        _, failure = self.emit(alert_dir=self.config, webhook_file=self.config, expected=False)
        self.assertEqual(failure["channel"], "spool")
        self.conn.request.assert_called_once()
        self.conn.getresponse.side_effect = TimeoutError("PRIVATE-url or response")
        report, failure = self.emit(alert_dir=self.spool, webhook_file=self.config, expected=False)
        self.assertEqual(failure["channel"], "webhook")
        notice, = self.spool.iterdir()
        self.assertEqual(json.loads(notice.read_bytes()), report)
        self.assertEqual(self.conn.close.call_count, 2)

    def test_broken_stderr_does_not_disable_other_channels(self):
        with patch("sys.stderr") as err:
            err.write.side_effect = BrokenPipeError("PRIVATE-pipe")
            self.assertFalse(backup_alerts.emit_alert(
                "health", "unhealthy", alert_dir=self.spool, webhook_file=self.config,
            ))
        self.conn.request.assert_called_once()
        self.assertEqual(len(list(self.spool.iterdir())), 1)

    @unittest.skipUnless(os.name == "posix", "Unix permissions")
    def test_non_private_existing_paths_are_rejected_without_permission_changes(self):
        self.spool.mkdir()
        self.spool.chmod(0o755)
        self.config.chmod(0o644)
        _, first, second = self.emit(alert_dir=self.spool, webhook_file=self.config, expected=False)
        self.assertEqual([first["channel"], second["channel"]], ["spool", "webhook"])
        self.assertEqual(self.spool.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o644)
        self.assertEqual(list(self.spool.iterdir()), [])
        self.https.assert_not_called()

    def test_aliases_to_webhook_credentials_and_spool_are_rejected(self):
        self.spool.mkdir(mode=0o700)
        alias = self.root / "alias"
        alias.hardlink_to(self.config)
        self.emit(webhook_file=alias, expected=False)
        self.https.assert_not_called()
        alias.unlink()
        try:
            alias.symlink_to(self.config)
            linked = self.root / "linked"
            linked.symlink_to(self.spool, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        _, first, second = self.emit(alert_dir=linked, webhook_file=alias, expected=False)
        self.assertEqual([first["channel"], second["channel"]], ["spool", "webhook"])
        self.emit(alert_dir=linked / "new", expected=False)
        self.assertEqual(list(self.spool.iterdir()), [])
        self.https.assert_not_called()
