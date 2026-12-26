# SPDX-License-Identifier: MIT
"""List verified recovery points and publish approved copies through the operator CLI."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

from layered_memory import Access, MemoryService, backup
from layered_memory.backup_auto import auto_backup
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    HAS_CRYPTO = False
else:
    HAS_CRYPTO = True

PASSWORD = b"PRIVATE-passphrase"


class RecoveryCliCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.store = self.root / "PRIVATE-备份 #1%"
        self.target = self.root / "PRIVATE-隔离副本 #2%"
        self.alerts = self.root / "PRIVATE-alerts"
        self.key = self.root / "PRIVATE-key"
        self.key.write_bytes(PASSWORD + b"\r\n")

    def invoke(self, command, *args, expected=0, child=False):
        options = ["--dir", self.store, "--password-file", self.key]
        if command == "recover":
            options.extend(["--to", self.target])
        argv = [command, *map(str, options), *map(str, args)]
        if child:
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
        for marker in ("PRIVATE-", self.root.name, "Traceback", "lm-auto-", ".lmb", "DNS 53"):
            self.assertNotIn(marker, stdout + stderr)
        if hasattr(self, "mid"):
            self.assertNotIn(self.mid, stdout + stderr)
        if expected:
            event = json.loads(stderr)
            self.assertEqual((event["event"], event["operation"]), ("backup_failure", command))
            if expected == 1:
                self.assertEqual(event["code"], "points_unavailable" if command == "points" else "recovery_blocked")
            if "--alert-dir" in args:
                self.assertIn(event, [json.loads(f.read_bytes()) for f in self.alerts.glob("lm-alert-*.json")])
            self.assertFalse(self.target.exists())
        else:
            self.assertEqual(stderr, "")
        if expected == 2:
            self.assertEqual(stdout, "")
            return None
        return json.loads(stdout)


class RecoveryInputTests(RecoveryCliCase):
    def test_requires_password_and_new_destination_and_exclusive_selectors(self):
        base = ["--dir", "backups", "--password-file", "key"]
        for args in (["points", "--dir", "backups"], ["recover", *base],
                     ["recover", *base, "--to", "copy", "--point-id", "0" * 64,
                      "--at-or-before", "2025-01-01T00:00:00Z"]):
            with self.subTest(args=args), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as ex:
                backup.main(args)
            self.assertEqual(ex.exception.code, 2)

    def test_missing_repository_and_unreadable_credentials_are_redacted_and_spooled(self):
        for command in ("points", "recover"):
            self.invoke(command, "--alert-dir", self.alerts, expected=2)
        self.key.unlink()
        self.invoke("recover", "--alert-dir", self.alerts, expected=2)
        self.assertEqual(len(list(self.alerts.glob("lm-alert-*.json"))), 3)
        self.assertFalse(self.store.exists())


@unittest.skipUnless(HAS_CRYPTO, "requires layered-memory[backup]")
class VerifiedRecoveryTests(RecoveryCliCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        cls.seed, cls.live = root / "backups", root / "live.db"
        cls.access = Access("PRIVATE-owner", "PRIVATE-session", "PRIVATE-course", frozenset(DEFAULT_PERMS))
        svc = MemoryService(cls.live)
        cls.pid = svc.record_point(cls.access, "PRIVATE-question", "PRIVATE-answer", source_key="PRIVATE-old", now=1)
        cls.old = auto_backup(cls.live, cls.seed, password=PASSWORD)
        # Adding the first sidecar makes the next backup due immediately.
        study = StudyLedgerService(svc)
        cls.mid = study.capture_note(
            cls.access, question="PRIVATE-quiz", raw_transcript="PRIVATE-notes", source_key="PRIVATE-new",
            summary="DNS 53", canonical_key="PRIVATE-topic", reflection="PRIVATE-reflection", now=2,
        )["memory_id"]
        study.submit_recall_attempt(cls.access, cls.mid, "DNS 53", now=3)
        cls.latest = auto_backup(cls.live, cls.seed, password=PASSWORD, drill=True)
        cls.expected = study.get_workspace_snapshot(cls.access, now=4)

    def setUp(self):
        super().setUp()
        shutil.copytree(self.seed, self.store)
        self.db = self.root / "PRIVATE-current.db"
        self.side = self.root / "PRIVATE-课程 #3%.sqlite"
        shutil.copyfile(self.live, self.db)
        shutil.copyfile(self.live.with_suffix(".study.db"), self.side)
        self.against = ("--against", self.db, "--sidecar", self.side)

    def test_drilled_pair_is_approved_and_restored_to_an_isolated_directory(self):
        before = {p: p.read_bytes() for p in (*self.store.iterdir(), self.db, self.side)}
        listing = self.invoke("points", "--limit", 1, "--lock-wait-seconds", 1)
        self.assertEqual((listing["status"], listing["registered"], listing["matching"]), ("ok", 2, 2))
        point, = listing["points"]
        self.assertEqual((point["status"], point["issue"]), ("ok", None))
        self.assertRegex(point["point_id"], r"^[0-9a-f]{64}$")
        self.assertEqual(point["created_at"], self.latest["created_at"])
        self.assertTrue(point["has_study"] and point["drill_current"])
        args = ("--point-id", point["point_id"], "--require-study", "--require-drill", *self.against)
        plan = self.invoke("recover", *args)
        self.assertFalse(self.target.exists())
        self.assertFalse(plan["executed"])
        self.assertFalse(plan["blocked"])
        self.assertEqual(plan["blockers"], [])
        self.assertRegex(plan["plan_id"], r"^[0-9a-f]{64}$")
        self.assertFalse(any(plan["comparison"]["changes"].values()))
        result = self.invoke("recover", *args, "--execute", "--expect-plan", plan["plan_id"], child=True)
        self.assertIs(result["executed"], True)
        self.assertEqual(result["point_id"], point["point_id"])
        self.assertEqual(result["plan_id"], plan["plan_id"])
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        self.assertEqual({p.name for p in self.target.iterdir()}, {backup.PRIMARY, backup.STUDY})
        restored = StudyLedgerService(MemoryService(self.target / backup.PRIMARY))
        self.assertEqual(restored.get_workspace_snapshot(self.access, now=4), self.expected)
        ticket = restored.reveal_reflection_ticket(self.access, self.mid, 1, now=4)
        self.assertEqual(ticket["values"]["reflection"], "PRIVATE-reflection")

    def test_corrupt_latest_never_falls_back_without_an_explicit_cutoff(self):
        (self.store / self.latest["archive"]).write_bytes(b"PRIVATE-damaged")
        report = self.invoke("points", "--alert-dir", self.alerts, expected=1)
        self.assertEqual((report["status"], report["verified"]), ("error", 1))
        bad, good = report["points"]
        self.assertEqual((bad["status"], good["status"]), ("error", "ok"))
        self.assertTrue(bad["issue"])
        self.assertIsNone(bad["has_study"])
        self.assertFalse(bad["drill_current"])
        self.invoke("recover", expected=2)
        self.invoke("recover", "--point-id", bad["point_id"], expected=2)
        old_time = datetime.fromisoformat(self.old["created_at"])
        cutoff = old_time.astimezone(timezone(timedelta(hours=8))).isoformat()
        args = ("--at-or-before", cutoff)
        filtered = self.invoke("points", *args)
        self.assertEqual(filtered["matching"], 1)
        self.assertEqual(filtered["points"], [good])
        plan = self.invoke("recover", *args)
        self.assertIsNone(plan["comparison"])
        self.assertEqual(plan["point_id"], good["point_id"])
        self.invoke("recover", *args, "--execute", "--expect-plan", plan["plan_id"])
        self.assertEqual(list(self.target.iterdir()), [self.target / backup.PRIMARY])
        restored = MemoryService(self.target / backup.PRIMARY, read_only=True)
        self.assertEqual(restored.read_point(self.access, self.pid, now=4), ("PRIVATE-question", "PRIVATE-answer"))

    def test_missing_match_is_a_listing_warning_but_not_a_recovery_candidate(self):
        args = ("--at-or-before", "2000-01-01T00:00:00Z")
        listing = self.invoke("points", *args, expected=1)
        self.assertEqual((listing["matching"], listing["verified"], listing["points"]), (0, 0, []))
        self.invoke("recover", *args, expected=2)
        self.invoke("recover", "--point-id", "0" * 64, expected=2)

    def test_wrong_key_reports_failed_rows_without_usable_recovery(self):
        self.key.write_bytes(b"PRIVATE-wrong")
        result = self.invoke("points", expected=1)
        self.assertEqual(result["verified"], 0)
        self.assertEqual([p["status"] for p in result["points"]], ["error", "error"])
        self.invoke("recover", "--alert-dir", self.alerts, expected=2)

    def test_old_single_database_is_blocked_by_each_requested_guarantee(self):
        for flag, blocker in (("--require-study", "study_required"), ("--require-drill", "drill_required")):
            args = ("--at-or-before", self.old["created_at"], flag)
            with self.subTest(flag=flag):
                report = self.invoke("recover", *args, expected=1)
                self.assertTrue(report["blocked"])
                self.assertEqual(report["blockers"], [blocker])
                self.assertFalse(report["executed"])
                self.invoke("recover", *args, "--execute", "--expect-plan", report["plan_id"], expected=2)

    def test_erase_from_custom_live_sidecar_blocks_previously_drilled_point(self):
        study = StudyLedgerService(MemoryService(self.db), self.side)
        self.assertTrue(study.forget_note(self.access, self.mid, erase_text=True, now=5)["sidecar_erased"])
        plan = self.invoke("recover", *self.against, "--alert-dir", self.alerts, expected=1)
        self.assertTrue(plan["blocked"])
        self.assertTrue(plan["drill_current"])
        self.assertEqual(plan["comparison"]["risks"]["erased_study_cards"], 1)
        self.invoke("recover", *self.against, "--execute", "--expect-plan", plan["plan_id"], expected=2)

    def test_invalid_options_or_incomplete_approval_never_publish(self):
        self.invoke("points", "--limit", 0, expected=2)
        self.invoke("points", "--at-or-before", "2025-01-01T12:00:00", expected=2)
        for args in (("--execute",), ("--expect-plan", "0" * 64), ("--execute", "--expect-plan", "0" * 64),
                     ("--sidecar", self.side), ("--lock-wait-seconds", 301)):
            with self.subTest(args=args):
                self.invoke("recover", *args, expected=2)
