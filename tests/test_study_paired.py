# SPDX-License-Identifier: MIT
"""Cross-database transaction boundaries for StudyLedger operations."""

import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, Detail, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_transaction import PairMismatch, generation


class PairedStudyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.primary = Path(temp.name) / "memory.db"
        self.sidecar = Path(temp.name) / "separate folder" / "my study.db"
        self.study = StudyLedgerService(MemoryService(self.primary), self.sidecar)
        self.access = Access("u", "s", "net", frozenset(DEFAULT_PERMS))

    def capture(self):
        return self.study.capture_note(
            self.access, question="DNS port?", raw_transcript="54", source_key="note",
            summary="DNS 54", canonical_key="dns", details=[Detail("tip", "Tip", "before")], now=1,
        )

    @staticmethod
    def install_failure(path, event):
        with closing(sqlite3.connect(path)) as conn:
            conn.execute(f"""CREATE TRIGGER inject_failure AFTER {event}
                              BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END""")

    def snapshot(self):
        # Reopen each file and compare all durable records, including tombstones and logs.
        rows = []
        for path in (self.primary, self.sidecar):
            with closing(sqlite3.connect(path)) as db:
                rows.append(list(db.iterdump()))
        return rows

    @contextmanager
    def assert_rollback(self, reason="simulated write failure"):
        before = self.snapshot()
        with self.assertRaisesRegex(sqlite3.IntegrityError, reason):
            yield
        self.assertEqual(self.snapshot(), before)

    def test_failed_schedule_insert_leaves_no_point_or_card_and_can_retry(self):
        self.install_failure(self.sidecar, "INSERT ON review_schedule")
        with self.assert_rollback():
            self.capture()
        with closing(sqlite3.connect(self.sidecar)) as db:
            db.execute("DROP TRIGGER inject_failure")
        self.assertEqual(self.capture()["status"], "created")

    def test_correction_rolls_back_primary_on_deferred_sidecar_commit_failure(self):
        mid = self.capture()["memory_id"]
        # The entire body succeeds. Only COMMIT can detect this constraint.
        with closing(sqlite3.connect(self.sidecar)) as db:
            db.executescript("""
                CREATE TABLE missing(id INTEGER PRIMARY KEY);
                CREATE TABLE test_fk(id INTEGER REFERENCES missing(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER reject_commit AFTER INSERT ON correction_logs
                BEGIN INSERT INTO test_fk VALUES (1); END;
            """)
        with self.assert_rollback("FOREIGN KEY"):
            self.study.correct_note(self.access, mid, 1, new_summary="DNS 53", detail_updates={"tip": "after"}, now=2)

    def test_erase_failure_restores_primary_and_all_sidecar_text(self):
        mid = self.capture()["memory_id"]
        self.study.correct_note(self.access, mid, 1, new_summary="DNS 53", now=2)
        self.study.submit_recall_attempt(self.access, mid, "DNS 53", now=3)
        self.install_failure(self.sidecar, "UPDATE ON review_attempts")
        with self.assert_rollback():
            self.study.forget_note(self.access, mid, erase_text=True, now=4)

    def test_failed_auto_confirmation_discards_attempt_and_schedule_update(self):
        mid = self.capture()["memory_id"]
        self.install_failure(self.primary, "UPDATE OF permanent ON memories")
        with self.assert_rollback():
            self.study.submit_recall_attempt(self.access, mid, "DNS 54", auto_confirm=True, now=2)
        self.assertFalse(self.study.confirm_after_recall(self.access, mid, 1, now=3)["confirmed"])

    def test_errata_storage_error_discards_new_point_and_card(self):
        self.capture()
        self.install_failure(self.primary, "INSERT ON attestations")
        with self.assert_rollback():
            self.study.submit_errata(
                self.access, canonical_key="dns", question="Correct DNS port?",
                raw_errata_text="53", source_key="errata", new_summary="DNS 53", evidence_key="ref", now=2,
            )

    def test_concurrent_retries_create_exactly_one_complete_pair(self):
        workers = 6
        barrier = threading.Barrier(workers, timeout=10)

        def retry(_):
            barrier.wait()
            return self.capture()

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(retry, range(workers)))
        self.assertEqual(len({r["memory_id"] for r in results}), 1)
        self.assertEqual(sum(not r["deduplicated"] for r in results), 1)
        with closing(sqlite3.connect(self.primary)) as db:
            db.execute("ATTACH DATABASE ? AS study", (str(self.sidecar),))
            rows = db.execute("""
                SELECT m.id, p.id FROM main.points p
                JOIN main.membership g ON g.point_id = p.id
                JOIN main.memories m ON g.memory_id = m.id
                JOIN study.study_cards c ON c.memory_id = m.id AND c.point_id = p.id
                JOIN study.review_schedule r ON r.memory_id = c.memory_id
            """).fetchall()
            self.assertEqual(rows, [(results[0]["memory_id"], results[0]["point_id"])])

    def test_outer_atomic_scope_can_roll_back_multiple_paired_operations(self):
        before = self.snapshot()
        with self.assertRaisesRegex(RuntimeError, "cancel session"):
            with self.study.svc.atomic() as tx:
                session = StudyLedgerService(tx, self.sidecar)
                mid = session.capture_note(
                    self.access, question="DNS port?", raw_transcript="54", source_key="note",
                    summary="DNS 54", canonical_key="dns", now=1,
                )["memory_id"]
                # Opening another service on the same handle must not try to
                # acquire the already attached sidecar's write lock separately.
                session = StudyLedgerService(tx, self.sidecar)
                corrected = session.correct_note(self.access, mid, 1, new_summary="DNS 53", now=2)
                self.assertEqual(corrected["summary_revision"], 2)
                attempt = session.submit_recall_attempt(self.access, mid, "DNS 53", now=3)
                self.assertTrue(attempt["passed"])
                confirmed = session.confirm_after_recall(self.access, mid, 2, now=4)
                self.assertTrue(confirmed["confirmed"])
                errata = session.submit_errata(
                    self.access, canonical_key="dns", question="Protocol?", raw_errata_text="UDP",
                    source_key="erratum", new_summary="DNS UDP 53", evidence_key="ref", now=5,
                )
                self.assertTrue(errata["attested"])
                self.assertEqual(errata["previous_cards"][0]["summary"], "DNS 53")
                self.assertEqual(len(session.get_workspace_snapshot(self.access, now=5)["cards"]), 2)
                raise RuntimeError("cancel session")
        self.assertEqual(self.snapshot(), before)

    def test_stale_sidecar_after_wal_update_refuses_followup_writes(self):
        for path in (self.primary, self.sidecar):
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
        mid = self.capture()["memory_id"]
        with closing(sqlite3.connect(self.sidecar)) as db:
            old_generation = generation(db)
            self.assertIsNotNone(old_generation)
        self.study.submit_recall_attempt(self.access, mid, "DNS 54", now=2)
        with closing(sqlite3.connect(self.primary)) as db:
            current = generation(db)
            self.assertNotEqual(old_generation, current)
        with closing(sqlite3.connect(self.sidecar)) as db:
            self.assertEqual(generation(db), current)
            # Simulate a torn commit where one file still bears the previous ID.
            db.execute("UPDATE memory_pair_state SET generation = ?", (old_generation,))
            db.commit()
        before = self.snapshot()
        with self.assertRaises(PairMismatch):
            self.study.get_recall_quiz(self.access, mid, now=3)
        with self.assertRaises(PairMismatch):
            self.study.get_workspace_snapshot(self.access, now=3)
        with self.assertRaises(PairMismatch):
            self.study.confirm_after_recall(self.access, mid, 1, now=3)
        self.assertEqual(self.snapshot(), before)

    def test_snapshot_pins_card_memory_schedule_logs_terms_and_forecast_under_wal(self):
        for path in (self.primary, self.sidecar):
            with closing(sqlite3.connect(path)) as db:
                db.execute("PRAGMA journal_mode=WAL")
        mid = self.capture()["memory_id"]
        self.study.glossary.upsert_term("u", "net", "dns", "old", now=1)
        self.study.submit_recall_attempt(self.access, mid, "DNS 54", now=2)
        before = self.study.get_workspace_snapshot(self.access, now=4)
        read_rows = self.study._read_memory_rows

        def edit_during_read(*args, **kwargs):
            # The reader has collected cards and schedules. A different
            # connection now commits corrections before reading memories.
            self.study.correct_note(self.access, mid, 1, new_summary="DNS 53", now=3)
            self.study.glossary.upsert_term("u", "net", "dns", "new", now=3)
            return read_rows(*args, **kwargs)

        with patch.object(self.study, "_read_memory_rows", side_effect=edit_during_read):
            during = self.study.get_workspace_snapshot(self.access, now=4)
        self.assertEqual(during, before)
        persisted = self.snapshot()
        after = self.study.get_workspace_snapshot(self.access, now=4)
        self.assertEqual(self.snapshot(), persisted)
        self.assertEqual(after["cards"][0]["summary"], "DNS 53")
        self.assertEqual(after["cards"][0]["schedule"]["stage_index"], 0)
        self.assertEqual(after["correction_logs"][0]["new_value"], "DNS 53")
        self.assertEqual(after["decay_forecasts"][0]["summary_preview"], "DNS 53")
        self.assertEqual(after["glossary_terms"][0]["term"], "new")

    def test_capture_rejects_silently_skipped_or_mismatched_registration(self):
        for table in ("study_cards", "review_schedule"):
            with self.subTest(table=table), closing(sqlite3.connect(self.sidecar)) as db:
                db.execute(f"""CREATE TRIGGER skip_insert BEFORE INSERT ON {table}
                               BEGIN SELECT RAISE(IGNORE); END""")
                try:
                    with self.assert_rollback("card and schedule"):
                        self.capture()
                finally:
                    db.execute("DROP TRIGGER skip_insert")
        mid = self.capture()["memory_id"]
        attempt = self.study.submit_recall_attempt(self.access, mid, "DNS 54", now=2)
        self.assertEqual(self.capture()["next_review_at"], attempt["schedule"]["next_review_at"])
        with closing(sqlite3.connect(self.sidecar)) as db:
            db.execute("UPDATE review_schedule SET course_id = 'other'")
            db.commit()
        with self.assert_rollback("card and schedule"):
            self.capture()

    def test_quiz_pins_visible_memory_and_schedule_in_one_read(self):
        for path in (self.primary, self.sidecar):
            with closing(sqlite3.connect(path)) as db:
                db.execute("PRAGMA journal_mode=WAL")
        mid = self.capture()["memory_id"]
        self.study.submit_recall_attempt(self.access, mid, "DNS 54", now=2)
        original = MemoryService.get_memory

        def edit_after_lookup(service, *args, **kwargs):
            live = original(service, *args, **kwargs)
            self.study.correct_note(self.access, mid, 1, new_summary="DNS 53", now=3)
            return live

        with patch.object(MemoryService, "get_memory", edit_after_lookup):
            quiz = self.study.get_recall_quiz(self.access, mid, now=4)
        self.assertEqual((quiz["version"], quiz["schedule"]["stage_index"]), (1, 1))
        before = self.snapshot()
        next_quiz = self.study.get_recall_quiz(self.access, mid, now=4)
        self.assertEqual((next_quiz["version"], next_quiz["schedule"]["stage_index"]), (2, 0))
        self.assertEqual(self.snapshot(), before)
