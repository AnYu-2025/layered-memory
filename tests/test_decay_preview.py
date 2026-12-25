# SPDX-License-Identifier: MIT
"""Read-only retention forecasts and optimistic application of a reviewed plan."""

import json
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.cli import DEFAULT_PERMS


class DecayPreviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "memory.db"
        self.svc = MemoryService(self.path)
        self.acc = Access("u", "s", "p", frozenset(DEFAULT_PERMS))

    def make(self, key, *, access=None, **draft):
        acc = access or self.acc
        pid = self.svc.record_point(acc, "private question", "private answer", source_key=key, now=0)
        adm = self.svc.consolidate(
            acc, pid, Draft("private summary", key, **draft), admission_score=1, now=0,
        )
        return pid, adm.memory_id

    def rows(self, sql):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(sql).fetchall()

    def test_preview_uses_only_reads_and_returns_no_text(self):
        pid, mid = self.make("one", details=(Detail("a", "private label", "private value"),))
        real_connect = sqlite3.connect

        def read_only(*args, **kwargs):
            db = real_connect(*args, **kwargs)
            db.execute("PRAGMA query_only=ON")
            return db

        with patch("layered_memory.service.sqlite3.connect", side_effect=read_only):
            plan = self.svc.preview_decay(self.acc, now=90 * DAY)
        self.assertNotIn("private", json.dumps(plan))
        self.assertEqual(plan["actions"], (
            (mid, "delete", "field", "a"),
            (mid, "external", "summary", None),
            (mid, "forget", "memory", None),
        ))
        self.assertEqual((plan["action_count"], plan["memory_count"], plan["point_count"]), (3, 1, 1))
        self.assertEqual(self.rows("SELECT * FROM retention_jobs"), [])
        self.assertEqual(self.rows("SELECT * FROM tombstones"), [])
        self.assertEqual(self.rows("SELECT version, revision, forgotten FROM memories"), [(1, 1, 0)])
        self.assertEqual(self.svc.read_point(self.acc, pid), ("private question", "private answer"))
        self.assertEqual(plan, MemoryService(self.path).preview_decay(self.acc, now=plan["now"]))
        self.assertEqual(self.svc.run_decay(
            self.acc, now=plan["now"], expected_plan_id=plan["plan_id"],
        ), plan["actions"])
        self.assertIsNone(self.svc.read_point(self.acc, pid))
        with self.assertRaises(ValueError):
            self.svc.run_decay(self.acc, now=plan["now"], expected_plan_id=plan["plan_id"])

    def test_expiry_and_multiple_stages_preserve_grouped_revision_bumps(self):
        _, mid = self.make("multi", expires_at=5, details=(
            Detail("a", "a", "old", expires_at=5),
            Detail("b", "b", "old", expires_at=5),
            *(Detail(key, key, key, depth=d) for key, d in zip("cdefghij", [1, 1, 1, 1, 3, 4, 4, 4])),
        ))
        plan = self.svc.preview_decay(self.acc, now=60 * DAY)
        self.assertEqual([row[1::2] for row in plan["actions"]], [
            ("expire", None), ("expire", "a"), ("expire", "b"),
            ("delete", "h"), ("delete", "i"), ("partial", "j"),
            ("partial", "g"), ("partial", "c"), ("partial", "d"),
        ])
        self.assertEqual(plan["point_count"], 0)
        self.assertEqual(plan["actions"], self.svc.run_decay(self.acc, now=60 * DAY))
        self.assertEqual(self.rows("SELECT version, revision, summary_revision FROM memories"), [(6, 6, 1)])
        self.assertEqual(self.rows("SELECT stage FROM retention_jobs ORDER BY stage"), [(30,), (45,), (60,)])
        self.assertEqual(self.svc.preview_decay(self.acc, now=75 * DAY)["actions"], (
            (mid, "details", "field", "e"), (mid, "details", "field", "f"),
        ))

    def test_version_change_with_identical_actions_invalidates_plan(self):
        _, mid = self.make("edit", details=(Detail("tip", "tip", "old"),))
        plan = self.svc.preview_decay(self.acc, now=30 * DAY)
        self.svc.correct_detail(self.acc, mid, 1, "tip", "new", now=1)
        current = self.svc.preview_decay(self.acc, now=30 * DAY)
        self.assertEqual(current["actions"], plan["actions"])
        self.assertNotEqual(current["plan_id"], plan["plan_id"])
        with self.assertRaisesRegex(ValueError, "plan"):
            self.svc.run_decay(self.acc, now=30 * DAY, expected_plan_id=plan["plan_id"])
        self.assertEqual(self.rows("SELECT value, deleted FROM fields"), [("new", None)])
        self.assertEqual(self.rows("SELECT * FROM retention_jobs"), [])

    def test_count_distinct_unhidden_points_including_adoptions(self):
        pid, mid = self.make("a")
        pid2, mid2 = self.make("b")
        first = self.svc.preview_decay(self.acc, now=90 * DAY)
        self.assertTrue(self.svc.record_adoption(self.acc, mid, 1, pid2, now=1))
        second = self.svc.preview_decay(self.acc, now=90 * DAY)
        self.assertNotEqual(first["plan_id"], second["plan_id"])
        self.assertEqual(second["point_count"], 2)
        self.svc.erase_point_text(self.acc, pid, now=1)
        third = self.svc.preview_decay(self.acc, now=90 * DAY)
        self.assertEqual((third["memory_count"], third["point_count"]), (2, 1))
        self.assertNotEqual(second["plan_id"], third["plan_id"])
        self.assertEqual({row[0] for row in third["actions"]}, {mid, mid2})
        self.assertEqual(third["actions"], self.svc.run_decay(
            self.acc, now=90 * DAY, expected_plan_id=third["plan_id"],
        ))
        self.assertEqual(self.rows("SELECT COUNT(*) FROM tombstones"), [(2,)])

    def test_validation_permissions_scope_and_clock_binding(self):
        _, mid = self.make("current", scope="session")
        self.make("global")
        self.make("other-session", access=replace(self.acc, session="s2"), scope="session")
        self.make("other-project", access=replace(self.acc, project="p2"), scope="session")
        self.make("project", scope="project")
        limited = replace(self.acc, permissions=frozenset({"memory:decay"}))
        for method in (self.svc.preview_decay, self.svc.run_decay):
            with self.assertRaises(PermissionError):
                method(limited, now=0)
            for invalid in ({"session": "s"}, {"project": " "}, {"now": True}, {"now": float("nan")}):
                with self.assertRaises(ValueError):
                    method(self.acc, **invalid)
        plan = self.svc.preview_decay(self.acc, now=90 * DAY, project=" p ", session="s")
        self.assertEqual((plan["project"], plan["session"]), ("p", "s"))
        self.assertEqual({row[0] for row in plan["actions"]}, {mid})
        self.assertEqual(self.svc.preview_decay(self.acc, now=90 * DAY, project="p")["memory_count"], 3)
        self.assertEqual(self.svc.preview_decay(self.acc, now=90 * DAY)["memory_count"], 5)
        for wrong in ({"now": 91 * DAY, "project": "p", "session": "s"},
                      {"now": 90 * DAY, "project": "p"}, {"now": 90 * DAY}):
            with self.assertRaises(ValueError):
                self.svc.run_decay(self.acc, expected_plan_id=plan["plan_id"], **wrong)
        for invalid_id in ("", False, "invalid", 1, []):
            with self.assertRaises(ValueError):
                self.svc.run_decay(self.acc, now=90 * DAY, expected_plan_id=invalid_id)
        self.assertEqual(self.rows("SELECT * FROM retention_jobs"), [])

    def test_owner_and_scope_isolation_even_with_no_actions(self):
        other = replace(self.acc, owner="other")
        self.make("empty")
        before = self.svc.preview_decay(self.acc, now=30 * DAY)
        self.assertEqual(before["actions"], ())
        self.assertEqual(before["memory_count"], 0)
        self.assertEqual(before["stage_count"], 1)
        self.assertNotEqual(before["plan_id"], self.svc.preview_decay(other, now=30 * DAY)["plan_id"])
        self.make("other", access=other)
        self.assertEqual(before, self.svc.preview_decay(self.acc, now=30 * DAY))
        self.assertEqual(self.svc.run_decay(self.acc, now=30 * DAY, expected_plan_id=before["plan_id"]), ())
        self.assertEqual(self.rows("SELECT stage FROM retention_jobs"), [(30,)])
        after = self.svc.preview_decay(self.acc, now=30 * DAY)
        self.assertEqual(after["stage_count"], 0)
        self.assertNotEqual(before["plan_id"], after["plan_id"])

    def test_preview_in_atomic_session_sees_pending_state_and_does_not_mutate(self):
        pid, mid = self.make("count")
        with self.svc.atomic() as tx:
            tx.append_details(self.acc, mid, 1, [Detail("k", "k", "v")], now=1)
            plan = tx.preview_decay(self.acc, now=30 * DAY)
            self.assertEqual(plan["actions"], ((mid, "delete", "field", "k"),))
            self.assertEqual(tx.get_memory(self.acc, mid, now=30 * DAY).version, 2)
            self.assertEqual(tx.run_decay(
                self.acc, now=plan["now"], expected_plan_id=plan["plan_id"],
            ), plan["actions"])
        self.assertEqual(self.svc.get_memory(self.acc, mid, now=30 * DAY).version, 3)

    def test_concurrent_application_rejects_stale_second_writer(self):
        self.make("race")
        plan = self.svc.preview_decay(self.acc, now=90 * DAY)
        barrier = threading.Barrier(2, timeout=5)

        def apply(svc):
            barrier.wait()
            try:
                return svc.run_decay(self.acc, now=plan["now"], expected_plan_id=plan["plan_id"])
            except ValueError:
                return "stale"

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(apply, [self.svc, MemoryService(self.path)]))
        self.assertCountEqual(results, [plan["actions"], "stale"])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM tombstones"), [(1,)])

    def test_read_only_service_can_preview_while_another_writer_is_active(self):
        _, mid = self.make("current")
        with closing(sqlite3.connect(self.path)) as other:
            other.execute("BEGIN IMMEDIATE")
            other.execute("UPDATE memories SET forgotten=1 WHERE id=?", (mid,))
            reader = MemoryService(self.path, read_only=True)
            plan = reader.preview_decay(self.acc, now=90 * DAY)
            self.assertEqual(plan["memory_count"], 1)
            self.assertIsNotNone(reader.get_memory(self.acc, mid, now=1))
            with self.assertRaises(PermissionError):
                reader.run_decay(self.acc, now=90 * DAY)
            with self.assertRaises(PermissionError):
                reader.record_point(self.acc, "q", "a", source_key="new")
            with self.assertRaises(PermissionError):
                with reader.atomic():
                    self.fail("read-only transaction opened for writing")

    def test_read_only_mode_never_initializes_or_upgrades_databases(self):
        missing = self.path.parent / "new" / "absent.db"
        with self.assertRaises(sqlite3.OperationalError):
            MemoryService(missing, read_only=True)
        self.assertFalse(missing.parent.exists())
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA user_version=3")
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            MemoryService(self.path, read_only=True)
        self.assertEqual(self.path.read_bytes(), before)
