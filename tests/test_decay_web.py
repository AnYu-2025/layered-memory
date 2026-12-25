# SPDX-License-Identifier: MIT
"""Decay plans in both local consoles, including read-only simulated clocks."""

import http.client
import json
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path

from layered_memory import DAY, Access, Detail, Draft
from layered_memory.study_web import StudyWebApp, make_study_handler
from layered_memory.web import MemoryWebApp, make_handler


class DecayWebTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "notes.db"
        self.web = MemoryWebApp(path, initial_now=0, default_project="os")
        self.study = StudyWebApp(
            path, owner=self.web.owner, default_course="os", initial_now=0,
        )
        self.os_id = self.add("os")
        self.net_id = self.add("net")

    def add(self, project, session="s", scope="project"):
        access = Access(self.web.owner, session, project, self.web.allowed_permissions)
        key = f"{project}-{session}-{scope}"
        point = self.web.service.record_point(access, "q", "a", source_key=key, now=0)
        draft = Draft("private answer", key, scope=scope, details=(Detail("k", "label", "private value"),))
        return self.web.service.consolidate(access, point, draft, admission_score=1, now=0).memory_id

    def test_console_previews_future_without_advancing_and_commits_exact_plan(self):
        request = {"now": 90 * DAY, "only_project": "os"}
        before = self.web.db_path.read_bytes()
        plan = self.web.dispatch_post("/api/decay", {**request, "dry_run": True})
        self.assertTrue(plan["dry_run"])
        self.assertEqual((plan["memory_count"], plan["point_count"]), (1, 1))
        self.assertEqual(plan["count"], len(plan["actions"]))
        self.assertEqual({row["memory_id"] for row in plan["actions"]}, {self.os_id})
        self.assertEqual(self.web.current_now, 0)
        self.assertEqual(self.web.db_path.read_bytes(), before)
        self.assertNotIn("private", str(plan))
        applied = self.web.dispatch_post("/api/decay", {
            **request, "expected_clock": 0, "expected_plan_id": plan["plan_id"],
        })
        self.assertFalse(applied["dry_run"])
        self.assertEqual(applied["actions"], plan["actions"])
        self.assertEqual(self.web.current_now, 90 * DAY)
        self.assertEqual(self.web.dispatch_post("/api/decay", request)["count"], 0)

    def test_console_session_filter_and_stale_plan_rejection(self):
        sid = self.add("os", "lab", "session")
        request = {"now": 90 * DAY, "only_project": "os", "only_session": "lab"}
        plan = self.web.dispatch_post("/api/decay", {**request, "dry_run": True})
        self.assertEqual({row["memory_id"] for row in plan["actions"]}, {sid})
        self.web.service.confirm_memory(
            Access(self.web.owner, "lab", "os", self.web.allowed_permissions), sid, 1, now=1,
        )
        before = self.web.db_path.read_bytes()
        with self.assertRaises(ValueError):
            self.web.dispatch_post("/api/decay", {**request, "expected_plan_id": plan["plan_id"]})
        self.assertEqual(self.web.current_now, 0)
        self.assertEqual(self.web.db_path.read_bytes(), before)

    def test_study_defaults_to_current_course_and_rejects_scope_changes(self):
        self.add(None, scope="user")
        plan = self.study.dispatch_post("/api/study/decay", {"dry_run": True, "now": 90 * DAY})["result"]
        self.assertEqual(plan["scoped_project"], "os")
        self.assertEqual(plan["memory_count"], 1)
        self.assertEqual({row[0] for row in plan["actions"]}, {self.os_id})
        self.assertNotIn(self.net_id, str(plan))
        self.assertEqual(self.study.current_now, 0)
        apply = {"now": plan["now"], "expected_plan_id": plan["plan_id"]}
        with self.assertRaises(ValueError):
            self.study.dispatch_post("/api/study/decay", {**apply, "course": "net"})
        with self.assertRaises(ValueError):
            self.study.dispatch_post("/api/study/decay", {**apply, "scoped": False})
        actions = self.study.dispatch_post("/api/study/decay", apply)["result"]["actions"]
        self.assertEqual(actions, plan["actions"])
        self.assertEqual(self.study.current_now, 0)
        self.assertEqual(self.study.dispatch_post("/api/study/decay", {
            "now": 90 * DAY, "scoped": False, "dry_run": True,
        })["result"]["memory_count"], 2)

    def test_malformed_options_never_execute_or_change_clocks(self):
        before = self.web.db_path.read_bytes()
        for app, path in [(self.study, "/api/study/decay"), (self.web, "/api/decay")]:
            options = [
                {"dry_run": "false"}, {"dry_run": 0}, {"dry_run": None},
                {"expected_plan_id": ""}, {"expected_plan_id": False}, {"expected_plan_id": None},
                {"dry_run": True, "expected_plan_id": "stale"}, {"expected_clock": False},
            ]
            if app is self.study:
                options.extend([{"scoped": "false"}, {"course": " "}, {"course": []}])
            else:
                options.extend([
                    {"only_project": False}, {"only_session": []}, {"only_project": " "},
                    {"only_project": "os", "only_session": ""}, {"only_project": "os", "only_session": " "},
                ])
            for option in options:
                with self.subTest(path=path, option=option), self.assertRaises(ValueError):
                    app.dispatch_post(path, {**option, "now": 90 * DAY})
            self.assertEqual(app.current_now, 0)
        self.assertEqual(self.web.db_path.read_bytes(), before)

    def test_operator_permissions_required_for_preview_as_well_as_execution(self):
        for app, path, key in [(self.study, "/api/study/decay", "permissions"),
                               (self.web, "/api/decay", "active_permissions")]:
            for dry in (True, False):
                with self.subTest(path=path, dry=dry), self.assertRaises(PermissionError):
                    app.dispatch_post(path, {key: [], "now": 90 * DAY, "dry_run": dry})
            self.assertEqual(app.current_now, 0)

    def test_http_plan_rejected_when_another_tab_moves_clock(self):
        for app, path, handler in [(self.web, "/api", make_handler),
                                   (self.study, "/api/study", make_study_handler)]:
            with self.subTest(path=path), ThreadingHTTPServer(("127.0.0.1", 0), handler(app)) as server:
                thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
                thread.start()

                def post(endpoint, payload, expected=200):
                    with closing(http.client.HTTPConnection(*server.server_address, timeout=5)) as conn:
                        conn.request("POST", path + endpoint, json.dumps(payload), {
                            "Content-Type": "application/json", "X-LM-Operator-Token": app.operator_token,
                        })
                        response = conn.getresponse()
                        data = json.loads(response.read())
                        self.assertEqual(response.status, expected, data)
                        return data

                try:
                    response = post("/decay", {"now": 90 * DAY, "dry_run": True})
                    plan = response.get("result", response)
                    post("/clock", {"now": DAY})
                    post("/decay", {"now": plan["now"], "expected_clock": 0,
                                    "expected_plan_id": plan["plan_id"]}, expected=400)
                    self.assertEqual(app.current_now, DAY)
                    fresh = post("/decay", {"now": plan["now"], "dry_run": True})
                    self.assertEqual(fresh.get("result", fresh)["plan_id"], plan["plan_id"])
                finally:
                    server.shutdown()
                    thread.join(timeout=2)
