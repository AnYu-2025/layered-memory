# SPDX-License-Identifier: MIT
"""Batch export preserves public visibility and bounds full-owner searches."""

import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, DAY, Detail, Draft, MemoryService
from layered_memory.batch import export_memories, export_memory, write_jsonl
from layered_memory.cli import main


class BatchExportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.svc = MemoryService(Path(temp.name) / "memories.db")
        self.access = Access("u", "s", "p", frozenset({
            "conversation:write", "conversation:read", "memory:write",
            "memory:read_pinned", "memory:confirm",
        }))

    def record(self, key, summary):
        point = self.svc.record_point(
            self.access, key, summary, source_key=key, now=0,
        )
        draft = Draft(summary, key, details=(
            Detail("name", "Name", key),
            Detail("note", "Note", summary),
        ))
        return self.svc.consolidate(
            self.access, point, draft, admission_score=1, now=0,
        ).memory_id

    def test_owner_and_id_exports_without_query_never_scan_search(self):
        mids = [self.record(str(i), f"note {i}") for i in range(4)]
        with patch.object(self.svc, "_search", wraps=self.svc._search) as search:
            rows = export_memories(
                self.svc, self.access, all_owner=True, now=0,
                memory_ids=iter([mids[1], mids[0], mids[1]]),
                field_keys=iter(["name", "name"]),
            )
            single = export_memory(self.svc, self.access, mids[0], now=0)
        search.assert_not_called()
        ids = [r["memory_id"] for r in rows]
        self.assertEqual(ids, [mids[1], mids[0], *sorted(mids[2:])])
        self.assertEqual(single["level"], "ID")
        for row in rows:
            self.assertEqual(row["fields"], {"name": str(mids.index(row["memory_id"]))})

    def test_one_query_preserves_l1_redaction_and_by_id_fallback(self):
        weak = self.record("weak", "apple banana cherry date")
        strong = self.record("strong", "banana fig")
        other = self.record("other", "unrelated")
        with patch.object(self.svc, "_search", wraps=self.svc._search) as search:
            rows = export_memories(
                self.svc, self.access, memory_ids=[weak], query="banana fig",
                all_owner=True, now=50 * DAY, field_keys=("name",),
            )
        search.assert_called_once()
        self.assertEqual([r["memory_id"] for r in rows], [weak, strong, other])
        self.assertEqual([r["level"] for r in rows], ["L1", "L3", "ID"])
        self.assertIsNone(rows[0]["summary"])
        self.assertEqual(rows[0]["fields"], {})
        self.assertEqual(rows[1]["fields"], {"name": "strong"})

    def test_mixed_pinned_and_ticket_fields(self):
        mid = self.record("one", "notes")
        self.svc.confirm_memory(
            self.access, mid, 1, include_summary=False, field_keys=["name"], now=1,
        )
        row = export_memory(
            self.svc, self.access, mid, now=2, field_keys=["name", "note"],
        )
        self.assertEqual(row["permanent_fields"], {"name": "one"})
        self.assertEqual(row["fields"], {"note": "notes"})
        self.assertNotIn("fields_error", row)

    def test_catalog_version_change_never_blends_revisions(self):
        mid = self.record("one", "notes")
        catalog = self.svc.permanent_field_catalog

        def confirm_before_catalog(*args, **kwargs):
            self.svc.confirm_memory(
                self.access, mid, 1, include_summary=False, field_keys=["name"], now=1,
            )
            return catalog(*args, **kwargs)

        with patch.object(self.svc, "permanent_field_catalog", side_effect=confirm_before_catalog):
            row = export_memory(self.svc, self.access, mid, query="notes", now=1)
        self.assertEqual(row["version"], 1)
        self.assertEqual(row["fields_error"], "version_changed")
        self.assertEqual(row["permanent_fields"], {})

    def test_partial_ticket_failure_does_not_release_requested_subset(self):
        mid = self.record("item", "notes")
        row = export_memory(
            self.svc, self.access, mid, now=0, field_keys=["note", "missing"],
        )
        self.assertEqual(row["fields_error"], "ticket_open_failed")
        self.assertEqual(row["fields"], {})

    def test_valid_selector_without_matches_returns_empty_rows(self):
        self.assertEqual(export_memories(self.svc, self.access, all_owner=True), [])
        self.assertEqual(export_memories(self.svc, self.access, query="unknown"), [])


class ExportFileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "my database.db"
        self.dest = self.root / "results.jsonl"
        self.dest.write_text("previous", encoding="utf-8")

    def run_export(self, output):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", str(self.db), "--owner", "u", "--session", "s",
                "export", "--all-owner", "-o", str(output),
            ])
        return code, out.getvalue(), err.getvalue()

    def test_cli_rejects_sqlite_paths_before_opening_database(self):
        for suffix in ("", "-wal", "-shm", "-journal"):
            with self.subTest(suffix=suffix):
                output = Path(str(self.db) + suffix)
                code, out, err = self.run_export(output)
                self.assertEqual(code, 2)
                self.assertIn("SQLite", err)
                self.assertEqual(out, "")
                self.assertFalse(output.exists())
                self.assertFalse(self.db.exists())
        MemoryService(self.db)
        before = self.db.read_bytes()
        self.assertEqual(self.run_export(self.db)[0], 2)
        self.assertEqual(self.db.read_bytes(), before)

    def test_export_rejects_links_without_altering_target(self):
        alias = self.root / "alias"
        for create_link in (alias.hardlink_to, alias.symlink_to):
            with self.subTest(link=create_link.__name__):
                try:
                    create_link(self.dest)
                except (OSError, NotImplementedError) as exc:
                    self.skipTest(f"filesystem does not support this link: {exc}")
                with self.assertRaises(ValueError):
                    write_jsonl(alias, [{"value": 1}])
                self.assertTrue(alias.samefile(self.dest))
                self.assertEqual(self.dest.read_text(encoding="utf-8"), "previous")
                alias.unlink()

    def test_replacement_preserves_permissions_and_utf8(self):
        if os.name == "posix":
            self.dest.chmod(0o640)
        prior_mode = stat.S_IMODE(self.dest.stat().st_mode)
        rows = [{"id": 1, "text": "学迹"}, {"id": 2}]
        self.assertEqual(write_jsonl(self.dest, iter(rows)), 2)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), prior_mode)
        lines = self.dest.read_text(encoding="utf-8").splitlines()
        self.assertIn("学迹", lines[0])
        self.assertEqual([json.loads(line) for line in lines], rows)

    def test_serialization_error_retains_existing_file_and_cleans_temp(self):
        with self.assertRaises(TypeError):
            write_jsonl(self.dest, [{"valid": 1}, {"unsupported": object()}])
        self.assertEqual(self.dest.read_text(encoding="utf-8"), "previous")
        self.assertEqual(list(self.root.iterdir()), [self.dest])

    def test_cli_replace_failure_retains_existing_file_and_reports_error(self):
        MemoryService(self.db)
        with patch("os.replace", side_effect=OSError("cannot replace")):
            code, out, err = self.run_export(self.dest)
        self.assertEqual(code, 2)
        self.assertIn("cannot replace", err)
        self.assertEqual(out, "")
        self.assertEqual(self.dest.read_text(encoding="utf-8"), "previous")
        self.assertEqual(set(self.root.iterdir()), {self.dest, self.db})
