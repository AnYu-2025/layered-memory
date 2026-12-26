# SPDX-License-Identifier: MIT
"""Course imports commit the core records and their StudyLedger rows together."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from layered_memory import Access, DAY, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_glossary import COURSE_BUNDLE_FORMAT, StudyGlossary
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_relay import DELTA_PACKET_FORMAT, StudyRelayService, compute_packet_sha256
from layered_memory.study_transaction import generation


class AtomicStudyImportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.svc = MemoryService(self.root / "primary.db")
        self.study = StudyLedgerService(self.svc, self.root / "custom.study.db")
        self.relay = StudyRelayService(self.study)
        self.access = Access("stu", "lesson", "network", frozenset(DEFAULT_PERMS))
        self.bundle = {
            "format": COURSE_BUNDLE_FORMAT,
            "course_id": "network",
            "glossary_terms": [{"canonical_key": "dns", "term": "DNS", "aliases": ["域名系统"]}],
            "import_ops": [{
                "op": "record", "question": "port?", "answer": "53", "source_key": "dns",
                "summary": "DNS port 53", "canonical_key": "dns", "fields": {"tip": "UDP"},
            }],
        }

    def packet(self):
        packet = dict(self.bundle, format=DELTA_PACKET_FORMAT, packet_id="net-1",
                      source_device="phone", since_ts=1, until_ts=2)
        packet["sha256"] = compute_packet_sha256(packet)
        return packet

    def check_rows(self, expected, *, history=0):
        with closing(sqlite3.connect(self.svc.path)) as db:
            db.execute("ATTACH DATABASE ? AS study", (str(self.study.sidecar_path),))
            self.assertEqual(generation(db), generation(db, "study"))
            if expected:
                self.assertIsNotNone(generation(db))
            for table in ("points", "memories", "membership", "fields",
                          "study.study_cards", "study.review_schedule"):
                self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], expected, table)
            joined = db.execute(
                """SELECT COUNT(*) FROM membership m
                   JOIN study.study_cards c USING(memory_id, point_id)
                   JOIN study.review_schedule s USING(memory_id, owner, course_id)"""
            ).fetchone()[0]
            self.assertEqual(joined, expected)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM study.relay_history").fetchone()[0], history)

    def test_bundle_schedule_abort_rolls_back_then_retry_preserves_schedule(self):
        with closing(sqlite3.connect(self.study.sidecar_path)) as db:
            db.execute("""CREATE TRIGGER fail BEFORE INSERT ON review_schedule
                          BEGIN SELECT RAISE(ABORT, 'schedule failure'); END""")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "schedule failure"):
                self.study.glossary.import_course_bundle(self.svc, self.access, self.bundle, now=10)
            self.check_rows(0)
            self.assertEqual(self.study.glossary.list_terms("stu"), [])
            db.execute("DROP TRIGGER fail")
            db.execute("""CREATE TRIGGER skip BEFORE INSERT ON review_schedule
                          BEGIN SELECT RAISE(IGNORE); END""")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "card and schedule"):
                self.study.glossary.import_course_bundle(self.svc, self.access, self.bundle, now=15)
            self.check_rows(0)
            db.execute("DROP TRIGGER skip")
            for now, expected in [(20, 1), (30, 0)]:
                result = self.study.glossary.import_course_bundle(self.svc, self.access, self.bundle, now=now)
                self.assertEqual(result["registered_cards"], expected)
                self.check_rows(1)
            self.assertEqual(db.execute("SELECT next_review_at FROM review_schedule").fetchone()[0], 20 + DAY)

    def test_delta_history_failure_restores_existing_glossary_and_both_databases(self):
        glossary = self.study.glossary
        old = glossary.upsert_term("stu", "network", "dns", "previous", now=1)
        self.assertEqual(glossary.list_terms("stu"), [old])
        packet = self.packet()
        with closing(sqlite3.connect(self.study.sidecar_path)) as db:
            db.execute("""CREATE TRIGGER fail AFTER INSERT ON relay_history
                          BEGIN SELECT RAISE(ABORT, 'history failure'); END""")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "history failure"):
                self.relay.apply_delta_packet(self.access, packet, now=3)
            self.check_rows(0)
            self.assertEqual(glossary.list_terms("stu"), [old])
            db.execute("DROP TRIGGER fail")
        self.assertTrue(self.relay.apply_delta_packet(self.access, packet, now=4)["history_recorded"])
        self.check_rows(1, history=1)
        entry, = glossary.list_terms("stu")
        self.assertEqual((entry.term, entry.created_at, entry.updated_at), ("DNS", 1, 4))

    def test_primary_error_rolls_back_standalone_glossary(self):
        glossary = StudyGlossary(self.root / "terms.db")
        with closing(sqlite3.connect(self.svc.path)) as db:
            db.execute("""CREATE TRIGGER fail BEFORE INSERT ON membership
                          BEGIN SELECT RAISE(ABORT, 'membership failure'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "membership failure"):
            glossary.import_course_bundle(self.svc, self.access, self.bundle, now=10)
        self.assertEqual(glossary.list_terms("stu"), [])
        self.check_rows(0)

    def test_row_validation_errors_keep_valid_pairs_and_allow_delta_retry(self):
        ops = self.bundle["import_ops"]
        ops.append(dict(ops[0], source_key="bad", expires_at=1))
        result = self.relay.apply_delta_packet(self.access, self.packet(), now=5)
        self.assertEqual([r["line"] for r in result["errors"]], [2])
        self.assertFalse(result["history_recorded"])
        self.check_rows(1)
        del ops[1]["expires_at"]
        result = self.relay.apply_delta_packet(self.access, self.packet(), now=6)
        self.assertTrue(result["history_recorded"])
        self.assertEqual(result["registered_cards"], 1)
        self.check_rows(2, history=1)

    def test_concurrent_duplicate_delta_only_applies_once(self):
        packet = self.packet()
        barrier = threading.Barrier(4, timeout=10)

        def deliver(i):
            barrier.wait()
            return self.relay.apply_delta_packet(self.access, packet, now=10 + i)

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(deliver, range(4)))
        self.assertEqual(sum(r["already_applied"] for r in results), 3)
        self.assertEqual(sum(r["history_recorded"] for r in results), 1)
        self.check_rows(1, history=1)

    def test_reused_packet_id_with_new_payload_fails_without_writing(self):
        self.relay.apply_delta_packet(self.access, self.packet(), now=5)
        self.bundle["glossary_terms"][0]["term"] = "replacement"
        with self.assertRaisesRegex(ValueError, "packet_id"):
            self.relay.apply_delta_packet(self.access, self.packet(), now=6)
        self.check_rows(1, history=1)
        self.assertEqual(self.study.glossary.list_terms("stu")[0].term, "DNS")
