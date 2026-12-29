# SPDX-License-Identifier: MIT
"""StudyLedger corrections, versioned recall and sidecar upgrade contracts."""

import http.client
import json
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path

from layered_memory import DAY, Access, Detail, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_web import StudyWebApp, make_study_handler


class StudyRevisionTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "study.db"
        self.svc = MemoryService(str(self.db))
        self.study = StudyLedgerService(self.svc)
        self.acc = Access("stu", "L1", "net", frozenset(DEFAULT_PERMS))
        self.now = 100 * DAY

    def capture(self, concepts=()):
        return self.study.capture_note(
            self.acc, question="DNS port?", raw_transcript="DNS 54", source_key="dns",
            summary="DNS 54", canonical_key="dns", key_concepts=concepts,
            details=[Detail("example", "Example", "old")], now=self.now,
        )["memory_id"]

    def card(self):
        return self.study.get_workspace_snapshot(self.acc, now=self.now)["cards"][0]

    def test_summary_correction_restarts_schedule_and_invalidates_old_pass(self):
        mid = self.capture()
        for _ in range(3):
            self.study.submit_recall_attempt(self.acc, mid, "DNS 54", now=self.now)
        self.assertTrue(self.card()["schedule"]["mastered"])
        result = self.study.correct_note(
            self.acc, mid, 1, new_summary="DNS 53", detail_updates={"missing": "value"}, now=self.now
        )
        self.assertIn("partial_error", result)
        self.assertFalse(self.study.confirm_after_recall(self.acc, mid, 2, now=self.now)["confirmed"])
        card = self.card()
        self.assertEqual(card["raw_answer"], "DNS 54")
        self.assertEqual(card["key_concepts"], ["DNS", "53"])
        self.assertTrue(card["concepts_auto"])
        schedule = card["schedule"]
        self.assertEqual(schedule["stage_index"], 0)
        self.assertEqual(schedule["next_review_at"], self.now + DAY)
        self.assertFalse(schedule["mastered"])
        self.assertIsNone(schedule["last_passed"])
        self.assertEqual((schedule["attempt_count"], schedule["pass_count"]), (3, 3))
        self.assertFalse(self.study.submit_recall_attempt(self.acc, mid, "DNS 54", now=self.now)["passed"])
        passed = self.study.submit_recall_attempt(self.acc, mid, "DNS 53", now=self.now)
        self.assertEqual(passed["score"], 1.0)
        self.assertTrue(self.study.confirm_after_recall(self.acc, mid, 2, now=self.now)["confirmed"])

    def test_custom_concepts_are_preserved_even_if_equal_to_original_fallback(self):
        mid = self.capture(["DNS", "54"])
        self.study.correct_note(self.acc, mid, 1, new_summary="DNS 53", now=self.now)
        self.assertEqual(self.card()["key_concepts"], ["DNS", "54"])
        self.assertFalse(self.card()["concepts_auto"])
        self.study.correct_note(
            self.acc, mid, 2, new_summary="UDP 53", key_concepts=["udp", "UDP"], now=self.now
        )
        self.assertEqual(self.card()["key_concepts"], ["udp"])
        self.study.correct_note(self.acc, mid, 3, new_summary="DNS 53", key_concepts=[], now=self.now)
        self.assertEqual(self.card()["key_concepts"], ["DNS", "53"])
        self.assertTrue(self.card()["concepts_auto"])

    def test_noop_and_rejected_corrections_preserve_eligibility(self):
        mid = self.capture()
        self.study.submit_recall_attempt(self.acc, mid, "DNS 54", now=self.now)
        original = self.card()
        for args in ({"new_summary": "  DNS 54  "}, {"detail_updates": {"example": "old"}}):
            res = self.study.correct_note(self.acc, mid, 1, now=self.now, **args)
            self.assertFalse(res["updated"])
        refused = self.study.correct_note(self.acc, mid, 2, new_summary="DNS 53", now=self.now)
        self.assertFalse(refused["updated"])
        denied = Access("stu", "L1", "net", self.acc.permissions - {"memory:write"})
        with self.assertRaises(PermissionError):
            self.study.correct_note(denied, mid, 1, new_summary="DNS 53", key_concepts=["53"], now=self.now)
        self.assertEqual(self.card(), original)
        self.assertTrue(self.study.confirm_after_recall(self.acc, mid, 1, now=self.now)["confirmed"])

    def test_corrected_detail_cannot_be_confirmed_by_previous_pass(self):
        mid = self.capture()
        self.study.submit_recall_attempt(self.acc, mid, "DNS 54", now=self.now)
        self.study.correct_note(self.acc, mid, 1, detail_updates={"example": "new"}, now=self.now)
        result = self.study.confirm_after_recall(self.acc, mid, 2, field_keys=["example"], now=self.now)
        self.assertFalse(result["confirmed"])
        self.assertEqual(self.card()["key_concepts"], ["DNS", "54"])
        forced = self.study.confirm_after_recall(self.acc, mid, 2, force_unverified=True, now=self.now)
        self.assertTrue(forced["forced"])
        self.assertTrue(forced["confirmed"])

    def test_direct_memory_edit_requires_recall_on_the_new_version(self):
        mid = self.capture()
        self.study.submit_recall_attempt(self.acc, mid, "DNS 54", now=self.now)
        self.svc.correct_summary(self.acc, mid, 1, "DNS 53", now=self.now)
        self.assertFalse(self.study.confirm_after_recall(self.acc, mid, 2, now=self.now)["confirmed"])
        result = self.study.submit_recall_attempt(self.acc, mid, "DNS 53", now=self.now, auto_confirm=True)
        self.assertTrue(result["confirmed"])
        self.assertEqual(result["matched_concepts"], ["DNS", "53"])

    def test_legacy_upgrade_preserves_records_but_requires_versioned_pass(self):
        mid = self.capture()
        self.study.submit_recall_attempt(self.acc, mid, "DNS 54", now=self.now)
        custom = self.study.capture_note(
            self.acc, question="UDP?", raw_transcript="UDP", source_key="udp",
            summary="UDP 54", canonical_key="udp", key_concepts=["datagram"], now=self.now - 1,
        )["memory_id"]
        # Simulate both original tables by copying the pre-upgrade columns only.
        with closing(sqlite3.connect(self.study.sidecar_path)) as db:
            for table, added in (("review_attempts", "memory_version"), ("study_cards", "concepts_auto")):
                cols = [r[1] for r in db.execute(f"PRAGMA table_info({table})") if r[1] != added]
                db.execute(f"CREATE TABLE old AS SELECT {', '.join(cols)} FROM {table}")
                db.execute(f"DROP TABLE {table}")
                db.execute(f"ALTER TABLE old RENAME TO {table}")
        for _ in range(2):
            self.study = StudyLedgerService(self.svc)
        self.assertFalse(self.study.confirm_after_recall(self.acc, mid, 1, now=self.now)["confirmed"])
        self.assertEqual(self.card()["schedule"]["pass_count"], 1)
        self.study.correct_note(self.acc, custom, 1, new_summary="UDP 53", now=self.now)
        self.assertTrue(self.study.submit_recall_attempt(self.acc, custom, "datagram", now=self.now)["passed"])
        self.study.correct_note(self.acc, mid, 1, new_summary="DNS 53", now=self.now)
        self.assertEqual(self.card()["key_concepts"], ["DNS", "53"])
        self.assertTrue(self.study.submit_recall_attempt(self.acc, mid, "DNS 53", now=self.now)["passed"])
        self.assertTrue(self.study.confirm_after_recall(self.acc, mid, 2, now=self.now)["confirmed"])

    def test_concurrent_attempts_have_unique_counts_and_no_lost_updates(self):
        mid = self.capture()
        workers = 8
        barrier = threading.Barrier(workers, timeout=10)

        def submit(i):
            barrier.wait()
            attempt = self.study.submit_recall_attempt(self.acc, mid, "DNS 54" if i % 2 else "?", now=self.now)
            return attempt["schedule"]["attempt_count"]

        with ThreadPoolExecutor(max_workers=workers) as pool:
            counts = sorted(pool.map(submit, range(workers)))
        self.assertEqual(counts, list(range(1, workers + 1)))
        schedule = self.card()["schedule"]
        self.assertEqual((schedule["attempt_count"], schedule["pass_count"]), (workers, workers // 2))
        with closing(sqlite3.connect(self.study.sidecar_path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM review_attempts").fetchone()[0], workers)

    def test_http_rejects_stale_quiz_before_grading_or_confirmation(self):
        mid = self.capture()
        app = StudyWebApp(self.db, owner="stu", default_course="net", default_lecture="L1")
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_study_handler(app))
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)

        def post(route, status=200, **args):
            with closing(http.client.HTTPConnection(*server.server_address, timeout=5)) as conn:
                conn.request(
                    "POST", "/api/study/" + route, json.dumps({"memory_id": mid, **args}),
                    {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                body = json.loads(resp.read())
                self.assertEqual(resp.status, status, body)
                return body.get("result")

        quiz = post("quiz/start")
        post("correct", 400, version=quiz["version"], new_summary="DNS 53", key_concepts=[True])
        post("quiz/submit", 400, version=quiz["version"], response_text="DNS 54", auto_confirm="false")
        post("correct", version=quiz["version"], new_summary="DNS 53", key_concepts=["53"])
        post("quiz/submit", 400, version=quiz["version"], response_text="53", auto_confirm=True)
        post("confirm", 400, version=2, force_unverified="false")
        self.assertEqual(self.card()["schedule"]["attempt_count"], 0)
        self.assertFalse(self.card()["permanent"])
        answer = post("quiz/submit", version=2, response_text="53", auto_confirm=True)
        self.assertEqual(answer["matched_concepts"], ["53"])
        self.assertTrue(answer["confirmed"])

    def test_bad_capture_or_correction_does_not_leave_partial_primary_writes(self):
        with self.assertRaises(ValueError):
            self.study.capture_note(
                self.acc, question="oops", raw_transcript="bad", source_key="dns",
                summary="bad", canonical_key="dns", expires_at=self.now, now=self.now,
            )
        mid = self.capture()
        with self.assertRaises(ValueError):
            self.study.correct_note(self.acc, mid, 1, new_summary="DNS 53", detail_updates={"example": ""}, now=self.now)
        self.assertEqual(self.card()["summary"], "DNS 54")
        self.assertEqual(self.card()["version"], 1)

    def test_sidecar_cannot_share_the_primary_file(self):
        with self.assertRaisesRegex(ValueError, "separate"):
            StudyLedgerService(self.svc, self.db)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertFalse(db.execute("SELECT name FROM sqlite_master WHERE name = 'study_cards'").fetchall())
