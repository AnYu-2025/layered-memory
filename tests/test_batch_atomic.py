# SPDX-License-Identifier: MIT
"""Exercise batch replay against real SQLite databases."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path

from layered_memory import Access, MemoryService
from layered_memory.batch import import_jsonl
from layered_memory.cli import DEFAULT_PERMS, main
from layered_memory.web import MemoryWebApp


RECORD = dict(op="record", source_key="meal", question="q", answer="饭",
              summary="午饭", fields={"shop": "甲"}, alias="lunch")


def batch(*ops):
    return StringIO("\n".join(op if isinstance(op, str) else json.dumps(op) for op in ops))


class AtomicImportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "main.db"
        self.svc = MemoryService(self.path)
        self.acc = Access("u", "s", "p", frozenset(DEFAULT_PERMS))

    def replay(self, *ops, **kwargs):
        return import_jsonl(self.svc, self.acc, batch(*ops), now=100, **kwargs)

    def points(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT id FROM points").fetchall()

    def test_default_keeps_valid_rows_without_failed_record_or_alias(self):
        rows = self.replay(RECORD, dict(RECORD, source_key="bad", fields=["oops"], alias="bad"),
                           {"op": "erase_point", "point_id": "$bad_point_id"},
                           {"op": "confirm"}, stop_on_error=False)
        self.assertEqual([r["line"] for r in rows if "error" in r], [2, 3])
        self.assertEqual(rows[3]["version"], 2)
        self.assertEqual(len(self.points()), 1)

    def test_atomic_reads_own_writes_commits_and_supports_placeholders(self):
        rows = self.replay(RECORD, {"op": "confirm", "memory_id": "$lunch_memory_id"},
                           {"op": "search", "query": "午饭"}, atomic=True)
        self.assertTrue(rows[2]["hits"][0]["permanent"])
        self.assertEqual(rows[2]["hits"][0]["version"], 2)
        self.assertEqual(len(self.points()), 1)

    def test_rollback_restores_existing_text_tombstone_and_version(self):
        first = self.replay(RECORD)[0]
        mid = first["admission"]["memory_id"]
        rows = self.replay({"op": "forget", "memory_id": mid, "erase_text": True},
                           "# skip", "", "{bad", RECORD, atomic=True)
        self.assertEqual(rows[-1]["line"], 4)
        self.assertIn("error", rows[-1])
        self.assertTrue(rows[0]["rolled_back"])
        self.assertEqual(self.svc.read_point(self.acc, first["point_id"]), ("q", "饭"))
        self.assertEqual(self.replay(RECORD)[0]["admission"]["memory_id"], mid)
        self.assertEqual(self.svc.get_memory(self.acc, mid, now=100).version, 1)

    def test_misses_abort_atomic_even_without_exception_from_service(self):
        for op in ({"op": "confirm", "version": 99}, {"op": "forget", "memory_id": "absent"},
                   dict(RECORD, source_key="another", admission_score=0.1),
                   {"op": "classify", "version": 3}, {"op": "erase_point", "point_id": 99}):
            with self.subTest(op=op):
                rows = self.replay(RECORD, op, atomic=True)
                self.assertIn("error", rows[1])
                self.assertEqual(self.points(), [])

    def test_preview_collects_errors_and_can_continue_after_bad_record(self):
        rows = self.replay("# header", RECORD, dict(RECORD, alias="lunch", source_key="b", expires_at=5),
                           {"op": "adopt", "point_id": "$lunch_point_id"},
                           {"op": "confirm", "version": 99}, {"op": "search", "query": "午饭"},
                           dry_run=True, stop_on_error=False)
        self.assertEqual([r["line"] for r in rows if "error" in r], [3, 5])
        self.assertEqual(rows[-1]["point_ids"], [rows[0]["point_id"]])
        self.assertTrue(all(r["rolled_back"] for r in rows))
        self.assertFalse(self.points())

    def test_permission_denial_and_interrupted_stream_roll_back(self):
        limited = Access("u", "s", "p", frozenset({"conversation:write"}))
        rows = import_jsonl(self.svc, limited, batch(RECORD), atomic=True)
        self.assertIn("PermissionError", rows[0]["error"])

        def interrupted():
            yield json.dumps(RECORD)
            raise OSError("stream failed")

        with self.assertRaisesRegex(OSError, "stream failed"):
            import_jsonl(self.svc, self.acc, interrupted(), atomic=True)
        self.assertFalse(self.points())

    def test_reject_string_boolean_before_erasing_and_bool_versions(self):
        rows = self.replay(RECORD, {"op": "confirm", "version": True},
                           {"op": "forget", "erase_text": "false"}, stop_on_error=False)
        self.assertEqual([r["line"] for r in rows if "error" in r], [2, 3])
        self.assertIsNotNone(self.svc.read_point(self.acc, rows[0]["point_id"]))

    def test_session_isolation_and_nested_savepoint(self):
        with self.svc.atomic() as tx:
            point = tx.record_point(self.acc, "q", "a", source_key="1")
            self.assertIsNone(self.svc.read_point(self.acc, point))
            with self.assertRaisesRegex(ValueError, "abort"):
                with tx.atomic() as inner:
                    inner.erase_point_text(self.acc, point)
                    raise ValueError("abort")
            self.assertEqual(tx.read_point(self.acc, point), ("q", "a"))
        self.assertEqual(self.svc.read_point(self.acc, point), ("q", "a"))
        with self.assertRaises(RuntimeError):
            tx.read_point(self.acc, point)

    def test_cli_preview_never_creates_target_and_reports_zero_applied(self):
        target = self.path.with_name("new.db")
        source = self.path.with_suffix(".jsonl")
        source.write_text(batch(RECORD).read(), encoding="utf-8")
        args = ["--db", str(target), "--owner", "u", "--session", "s", "import", str(source)]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(main(args + ["--dry-run"]), 0)
        report = json.loads(out.getvalue())
        self.assertEqual((report["mode"], report["applied"], report["ok"]), ("dry_run", 0, 1))
        self.assertFalse(target.exists())
        source.write_text(batch(RECORD, "invalid").read(), encoding="utf-8")
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(main(args + ["--atomic"]), 1)
        report = json.loads(out.getvalue())
        self.assertEqual((report["applied"], report["errors"], report["rolled_back"]), (0, 1, True))

    def test_cli_preview_reads_latest_wal_state(self):
        source = self.path.with_suffix(".jsonl")
        source.write_text(batch(dict(RECORD, answer="changed")).read(), encoding="utf-8")
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            self.replay(RECORD)
            with redirect_stdout(StringIO()) as out:
                code = main(["--db", str(self.path), "--owner", "u", "--session", "s", "--project", "p",
                             "import", str(source), "--dry-run"])
            self.assertEqual(code, 1)
            self.assertIn("source_key already belongs", json.loads(out.getvalue())["results"][0]["error"])
            self.assertEqual(len(self.points()), 1)

    def test_web_preview_commit_and_rollback(self):
        app = MemoryWebApp(self.path)

        def submit(**payload):
            return app.dispatch_post("/api/batch/import", payload)

        for key in ("atomic", "dry_run", "continue_on_error"):
            with self.assertRaises(ValueError):
                submit(jsonl=batch(RECORD).read(), **{key: "false"})
        result = submit(jsonl=batch(RECORD).read(), dry_run=True)
        self.assertEqual((result["applied"], result["errors"]), (0, 0))
        self.assertFalse(self.points())
        result = submit(jsonl=batch(RECORD, "oops").read(), atomic=True)
        self.assertEqual((result["applied"], result["errors"]), (0, 1))
        self.assertFalse(self.points())
        self.assertEqual(submit(jsonl=batch(RECORD).read(), atomic=True)["applied"], 1)
        self.assertEqual(len(self.points()), 1)

    def test_single_record_admission_error_does_not_consume_source_key(self):
        from contextlib import redirect_stderr

        args = ["--db", str(self.path), "--owner", "u", "--session", "s", "record",
                "--question", "q", "--answer", "a", "--source-key", "key", "--summary", "fact"]
        with redirect_stderr(StringIO()):
            self.assertEqual(main(args + ["--field", "bad"]), 2)
        self.assertFalse(self.points())
        app = MemoryWebApp(self.path)
        with self.assertRaises(ValueError):
            app.dispatch_post("/api/record", {**RECORD, "details": ["oops"]})
        self.assertFalse(self.points())

    def test_session_tickets_do_not_escape_rollback(self):
        mid = self.replay(RECORD)[0]["admission"]["memory_id"]
        with self.assertRaisesRegex(RuntimeError, "abort"):
            with self.svc.atomic() as tx:
                token = tx.issue_detail_ticket(self.acc, mid, 1, now=100)
                self.assertEqual(tx.open_details(self.acc, token, ["shop"], now=100), {"shop": "甲"})
                raise RuntimeError("abort")
        self.assertIsNone(self.svc.open_details(self.acc, token, ["shop"], now=100))

    def test_malformed_memory_id_is_a_row_error_and_does_not_abort_diagnostics(self):
        rows = self.replay(RECORD, {"op": "forget", "memory_id": []},
                           {"op": "search", "query": "午饭"}, atomic=True, stop_on_error=False)
        self.assertIn("memory_id", rows[1]["error"])
        self.assertEqual(len(rows[2]["hits"]), 1)
        self.assertFalse(self.points())

    def test_cli_stdout_exports_one_json_object_per_line(self):
        self.replay(RECORD, dict(RECORD, source_key="two", summary="第二条"))
        with redirect_stdout(StringIO()) as out:
            code = main(["--db", str(self.path), "--owner", "u", "--session", "s", "--project", "p",
                         "--now", "100", "export", "--all-owner"])
        self.assertEqual(code, 0)
        rows = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertCountEqual([r["summary"] for r in rows], ["午饭", "第二条"])
