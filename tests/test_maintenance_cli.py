# SPDX-License-Identifier: MIT
"""End-to-end operator maintenance commands."""

from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from layered_memory import Access, DAY, Detail, Draft, MemoryService
from layered_memory.cli import DEFAULT_PERMS, main


class MaintenanceCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "working #1.db"
        self.svc = MemoryService(self.db)
        self.access = Access("u", "s", "p", frozenset(DEFAULT_PERMS))
        pid = self.svc.record_point(self.access, "question", "personal note", source_key="one", now=0)
        self.mid = self.svc.consolidate(
            self.access, pid, Draft("private summary", "one", scope="project",
                                    details=(Detail("key", "label", "private detail"),)),
            admission_score=1, now=0,
        ).memory_id
        self.args = ["--db", str(self.db), "--owner", "u", "--session", "s", "--project", "p"]

    def invoke(self, command, args, expected=0):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = command([str(a) for a in args])
        self.assertEqual(code, expected, err.getvalue())
        if expected:
            self.assertFalse(out.getvalue())
            self.assertNotIn("Traceback", err.getvalue())
            return err.getvalue()
        self.assertNotIn("private", out.getvalue())
        return json.loads(out.getvalue())

    def test_backup_verify_restore_without_owner_or_session(self):
        from layered_memory.backup import main as backup

        archive = self.root / "full.lmb"
        target = self.root / "clean"
        created = self.invoke(backup, ["create", "--db", self.db, "-o", archive])
        checked = self.invoke(backup, ["verify", archive])
        restored = self.invoke(backup, ["restore", archive, "--to", target])
        self.assertEqual(created["files"], checked["files"])
        self.assertEqual(restored["files"], checked["files"])
        replica = MemoryService(target / "memory.db")
        self.assertEqual(replica.get_memory(self.access, self.mid, now=1).summary, "private summary")
        self.invoke(backup, ["restore", archive, "--to", target], 2)

    def test_malformed_archive_reports_failure_without_creating_destination(self):
        from layered_memory.backup import main as backup

        broken = self.root / "broken.zip"
        broken.write_bytes(b"not a zip")
        self.invoke(backup, ["verify", broken], 2)
        self.invoke(backup, ["restore", broken, "--to", self.root / "failed"], 2)
        self.assertFalse((self.root / "failed").exists())

    def test_preview_and_guarded_apply_share_scope_time_and_actions(self):
        args = self.args + ["--now", 90 * DAY, "decay", "--only-project", "p"]
        preview = self.invoke(main, args + ["--dry-run"])
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["point_count"], 1)
        self.assertEqual(preview["memory_count"], 1)
        self.assertIsNotNone(self.svc.get_memory(self.access, self.mid, now=1))
        done = self.invoke(main, args + ["--expect-plan", preview["plan_id"]])
        self.assertEqual(done["actions"], preview["actions"])
        self.assertIsNone(self.svc.get_memory(self.access, self.mid, now=1))

    def test_stale_plan_rejected_and_unrelated_writes_preserved(self):
        args = self.args + ["--now", 90 * DAY, "decay"]
        preview = self.invoke(main, args + ["--dry-run"])
        self.svc.confirm_memory(self.access, self.mid, 1, now=1)
        self.invoke(main, args + ["--expect-plan", preview["plan_id"]], 2)
        self.assertEqual(self.svc.get_memory(self.access, self.mid, now=1).version, 2)
        self.assertIsNotNone(self.svc.issue_detail_ticket(self.access, self.mid, 2, now=1))

    def test_guard_requires_frozen_time_and_existing_database(self):
        self.invoke(main, self.args + ["decay", "--expect-plan", "bad"], 2)
        missing = self.root / "missing.db"
        args = ["--db", missing, "--owner", "u", "--session", "s", "--now", 5, "decay"]
        for flags in (["--dry-run"], ["--expect-plan", "bad"]):
            self.invoke(main, args + flags, 2)
            self.assertFalse(missing.exists())
