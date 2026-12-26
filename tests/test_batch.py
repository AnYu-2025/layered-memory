"""Batch import/export tests (public API only)."""

from __future__ import annotations

import json
import tempfile
import unittest
from io import StringIO
from pathlib import Path

from layered_memory import Access, DAY, Detail, Draft, MemoryService
from layered_memory.batch import (
    export_memories,
    import_jsonl,
    list_owner_memory_ids,
    write_jsonl,
)
from layered_memory.cli import main


ALL = frozenset({
    "conversation:read", "conversation:write", "conversation:erase",
    "memory:write", "memory:manage_fields", "memory:confirm",
    "memory:read_pinned", "memory:forget", "memory:decay_owner",
    "memory:evidence", "memory:attest",
})


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.path)
        self.access = Access("u", "s", "p", ALL)
        self.t = 100 * DAY

    def test_import_jsonl_record_confirm_append_attest_and_placeholders(self):
        payload = "\n".join([
            json.dumps({
                "op": "record",
                "question": "meal",
                "answer": "猪脚饭",
                "source_key": "meal",
                "summary": "猪脚饭",
                "fields": {"address": "新港西路"},
                "alias": "m",
                "now": self.t,
            }),
            json.dumps({
                "op": "confirm",
                "memory_id": "$m_memory_id",
                "version": "$m_version",
                "fields_only": True,
                "field_keys": ["address"],
                "now": self.t,
            }),
            json.dumps({
                "op": "append",
                "memory_id": "$last_memory_id",
                "version": "$last_version",
                "fields": {"phone": "10086"},
                "now": self.t,
            }),
            json.dumps({
                "op": "attest",
                "memory_id": "$last_memory_id",
                "version": "$last_version",
                "evidence_key": "ev1",
                "observed_at": self.t,
                "now": self.t,
            }),
            json.dumps({
                "op": "search",
                "query": "猪脚饭",
                "now": self.t,
            }),
        ])
        results = import_jsonl(
            self.svc, self.access, StringIO(payload), now=self.t
        )
        self.assertTrue(all("error" not in row for row in results), results)
        self.assertEqual(results[0]["admission"]["status"], "created")
        self.assertEqual(results[1]["version"], 2)
        self.assertEqual(results[2]["version"], 3)
        self.assertTrue(results[3]["attested"])
        self.assertEqual(results[4]["hits"][0]["summary"], "猪脚饭")

    def test_import_stops_on_bad_row_with_clear_error(self):
        payload = "\n".join([
            json.dumps({
                "op": "record",
                "question": "q",
                "answer": "a",
                "source_key": "k",
                "now": self.t,
            }),
            json.dumps({"op": "nope"}),
            json.dumps({
                "op": "record",
                "question": "q2",
                "answer": "a2",
                "source_key": "k2",
                "now": self.t,
            }),
        ])
        results = import_jsonl(
            self.svc, self.access, StringIO(payload), stop_on_error=True
        )
        self.assertEqual(len(results), 2)
        self.assertIn("error", results[1])
        self.assertIn("unsupported op", results[1]["error"])

    def test_export_query_and_all_owner_with_fields(self):
        point = self.svc.record_point(
            self.access, "meal", "猪脚饭", source_key="meal", now=self.t
        )
        adm = self.svc.consolidate(
            self.access,
            point,
            Draft(
                "猪脚饭",
                "meal",
                details=(Detail("address", "地址", "新港西路"),),
            ),
            admission_score=1,
            now=self.t,
        )
        self.svc.confirm_memory(
            self.access, adm.memory_id, adm.version,
            include_summary=False, field_keys=("address",), now=self.t,
        )
        ids = list_owner_memory_ids(self.path, "u")
        self.assertEqual(ids, [adm.memory_id])
        rows = export_memories(
            self.svc,
            self.access,
            all_owner=True,
            query="猪脚饭",
            now=self.t,
            field_keys=("address",),
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["memory_id"], adm.memory_id)
        self.assertEqual(rows[0]["permanent_fields"].get("address"), "新港西路")
        # Non-permanent open of a now-permanent key fails via ticket path.
        self.assertEqual(rows[0]["fields"], {})

        path = Path(self.temp.name) / "out.jsonl"
        write_jsonl(path, rows)
        loaded = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(loaded[0]["memory_id"], adm.memory_id)

    def test_cli_import_and_export_roundtrip(self):
        src = Path(self.temp.name) / "batch.jsonl"
        src.write_text(
            json.dumps({
                "op": "record",
                "question": "shop",
                "answer": "面馆",
                "source_key": "shop",
                "summary": "面馆",
                "fields": {"addr": "road"},
                "now": self.t,
            })
            + "\n"
            + json.dumps({
                "op": "append",
                "fields": {"phone": "1"},
                "now": self.t,
            })
            + "\n",
            encoding="utf-8",
        )
        out, err = StringIO(), StringIO()
        from contextlib import redirect_stdout, redirect_stderr
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", str(self.path), "--owner", "u", "--session", "s",
                "--project", "p", "--now", str(self.t),
                "import", str(src),
            ])
        self.assertEqual(code, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["errors"], 0)
        mid = payload["results"][0]["admission"]["memory_id"]

        export_path = Path(self.temp.name) / "export.jsonl"
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", str(self.path), "--owner", "u", "--session", "s",
                "--project", "p", "--now", str(self.t),
                "export", "--memory-id", mid, "--field", "phone",
                "--query", "面馆", "-o", str(export_path),
            ])
        self.assertEqual(code, 0, err.getvalue())
        rows = [json.loads(line) for line in export_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(rows[0]["fields"].get("phone"), "1")


    def test_import_continue_on_error_and_more_ops(self):
        payload = "\n".join([
            json.dumps({
                "op": "record",
                "question": "a",
                "answer": "地址甲",
                "source_key": "aa",
                "summary": "地址甲",
                "details": [{"key": "note", "value": "alpha", "label": "Note"}],
                "alias": "a",
                "now": self.t,
            }),
            json.dumps({
                "op": "record",
                "question": "b",
                "answer": "地址乙",
                "source_key": "bb",
                "now": self.t,
            }),
            json.dumps({"op": "bogus"}),
            json.dumps({
                "op": "adopt",
                "memory_id": "$a_memory_id",
                "version": "$a_version",
                "point_id": "$last_point_id",
                "now": self.t,
            }),
            json.dumps({
                "op": "correct_detail",
                "memory_id": "$a_memory_id",
                "version": "$a_version",
                "key": "note",
                "value": "beta",
                "now": self.t,
            }),
            json.dumps({
                "op": "correct_summary",
                "memory_id": "$a_memory_id",
                "version": "$last_version",
                "summary": "地址甲改",
                "now": self.t,
            }),
            json.dumps({
                "op": "forget",
                "memory_id": "$a_memory_id",
                "now": self.t,
            }),
            json.dumps({
                "op": "erase_point",
                "point_id": "$last_point_id",
                "now": self.t,
            }),
        ])
        results = import_jsonl(
            self.svc, self.access, StringIO(payload),
            now=self.t, stop_on_error=False,
        )
        errors = [r for r in results if "error" in r]
        self.assertEqual(len(errors), 1)
        self.assertTrue(any(r.get("adopted") for r in results))
        self.assertTrue(any(r.get("forgotten") for r in results))
        self.assertTrue(any(r.get("erased") for r in results))
        self.assertTrue(
            any(r.get("observed_at_omitted") for r in results if r.get("op") == "correct_summary")
        )

    def test_export_missing_memory_reports_error_row(self):
        rows = export_memories(
            self.svc, self.access, memory_ids=["deadbeef"], now=self.t
        )
        self.assertEqual(rows[0]["error"], "not_visible_via_public_api")


    def test_import_records_json_parse_errors(self):
        lines = "{not json\n" + json.dumps({
            "op": "record",
            "question": "q",
            "answer": "a",
            "source_key": "parse-k",
            "now": self.t,
        }) + "\n"
        results = import_jsonl(
            self.svc, self.access, StringIO(lines), stop_on_error=False
        )
        self.assertIn("error", results[0])
        self.assertTrue(
            "JSON" in results[0]["error"] or "JSONDecodeError" in results[0]["error"]
        )
        self.assertEqual(results[1]["op"], "record")


class FuzzPublicApiTests(unittest.TestCase):
    """Deterministic seeded loop over public API edges."""

    def test_seeded_record_search_forget_decay_loop(self):
        import random

        rng = random.Random(20261205)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        svc = MemoryService(Path(temp.name) / "fuzz.db")
        access = Access("fuzz", "s", "p", ALL)
        base = 50 * DAY
        created = []
        for i in range(20):
            now = base + i
            key = f"k{i}"
            summary = f"fact-{i}-{rng.randint(0, 3)}"
            point = svc.record_point(
                access, key, summary, source_key=key, now=now
            )
            adm = svc.consolidate(
                access,
                point,
                Draft(
                    summary,
                    key,
                    details=(Detail("n", "n", str(i)),) if i % 2 == 0 else (),
                ),
                admission_score=1,
                now=now,
            )
            self.assertEqual(adm.status, "created")
            created.append((adm.memory_id, now, point))
            hits = svc.search(access, summary, now=now).hits
            self.assertTrue(any(h.memory_id == adm.memory_id for h in hits))

        # Forget a fixed subset.
        for mid, now, _point in created[0:5]:
            self.assertTrue(svc.forget_memory(access, mid, now=now))
            self.assertFalse(
                any(h.memory_id == mid for h in svc.search(access, "fact", now=now + 1).hits)
            )

        # Decay far in the future for remaining owner memories.
        actions = svc.run_decay(access, now=base + 90 * DAY)
        self.assertIsInstance(actions, tuple)
        # Ids are never reused after forget.
        ids = {mid for mid, _now, _p in created}
        self.assertEqual(len(ids), 20)


if __name__ == "__main__":
    unittest.main()


class BatchGapTests(unittest.TestCase):
    """Error branches + --all-owner / get_memory visibility."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.path)
        self.access = Access("u", "s", "p", ALL)
        self.t = 100 * DAY

    def test_export_requires_a_selector(self):
        with self.assertRaises(ValueError) as ctx:
            export_memories(self.svc, self.access, now=self.t)
        self.assertIn("export requires", str(ctx.exception))

    def test_all_owner_without_query_uses_get_memory(self):
        """--all-owner + get_memory exports summary-live rows without a query."""
        point = self.svc.record_point(
            self.access, "meal", "猪脚饭", source_key="ao1", now=self.t
        )
        adm = self.svc.consolidate(
            self.access,
            point,
            Draft("猪脚饭", "ao1", details=(Detail("note", "n", "alpha"),)),
            admission_score=1,
            now=self.t,
        )
        rows = export_memories(
            self.svc, self.access, all_owner=True, now=self.t
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["memory_id"], adm.memory_id)
        self.assertEqual(rows[0]["summary"], "猪脚饭")
        self.assertEqual(rows[0]["level"], "ID")
        self.assertNotIn("error", rows[0])

        # Gated summary without holding permission stays not_visible (and no permanent).
        point2 = self.svc.record_point(
            self.access, "secret", "hidden meal", source_key="ao2", now=self.t
        )
        gated = self.svc.consolidate(
            self.access,
            point2,
            Draft("hidden meal", "ao2", permission="memory:confirm"),
            admission_score=1,
            now=self.t,
        )
        limited = Access(
            "u", "s", "p",
            frozenset({"conversation:write", "memory:write", "conversation:read"}),
        )
        # Re-open export with limited perms against the gated id only.
        blocked = export_memories(
            self.svc, limited, memory_ids=[gated.memory_id], now=self.t
        )
        self.assertEqual(blocked[0]["error"], "not_visible_via_public_api")
        self.assertIn("summary-live", blocked[0]["hint"])

    def test_export_summaries_only_skips_field_reads(self):
        point = self.svc.record_point(
            self.access, "q", "sum", source_key="sum1", now=self.t
        )
        adm = self.svc.consolidate(
            self.access,
            point,
            Draft("sum", "sum1", details=(Detail("k", "k", "v"),)),
            admission_score=1,
            now=self.t,
        )
        rows = export_memories(
            self.svc, self.access,
            memory_ids=[adm.memory_id], query="sum",
            now=self.t, include_details=False, field_keys=("k",),
        )
        self.assertEqual(rows[0]["fields"], {})
        self.assertEqual(rows[0]["permanent_fields"], {})

    def test_details_dict_list_forms_and_errors(self):
        from layered_memory.batch import _details_dict, apply_import_op

        self.assertEqual(_details_dict(None), ())
        self.assertEqual(_details_dict({}), ())
        details = _details_dict(["a=1", "b=two"])
        self.assertEqual(details[0].key, "a")
        self.assertEqual(details[1].value, "two")
        with self.assertRaises(ValueError):
            _details_dict(["nope"])
        with self.assertRaises(ValueError):
            _details_dict([123])

        point = self.svc.record_point(
            self.access, "c", "cls", source_key="cls1", now=self.t
        )
        adm = self.svc.consolidate(
            self.access,
            point,
            Draft("cls", "cls1", details=(Detail("x", "x", "1"),)),
            admission_score=1,
            now=self.t,
        )
        ctx = {
            "last_memory_id": adm.memory_id,
            "last_version": adm.version,
            "now": self.t,
        }
        classified = apply_import_op(
            self.svc,
            self.access,
            {
                "op": "classify",
                "fields": ["x=1", "y=2"],
                "now": self.t,
            },
            ctx,
        )
        self.assertEqual(classified["classification"]["x"], "unchanged")
        self.assertEqual(classified["classification"]["y"], "new")

        with self.assertRaises(ValueError) as ctx_err:
            apply_import_op(
                self.svc, self.access,
                {"op": "confirm", "memory_id": "$missing", "version": 1},
                {},
            )
        self.assertIn("unknown placeholder", str(ctx_err.exception))

    def test_iter_jsonl_skips_comments_and_rejects_non_objects(self):
        from layered_memory.batch import iter_jsonl, _parse_jsonl_line

        self.assertIsNone(_parse_jsonl_line(1, "  "))
        self.assertIsNone(_parse_jsonl_line(2, "# comment"))
        rows = list(iter_jsonl(StringIO("# c\n\n{\"op\":\"search\",\"query\":\"q\"}\n")))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1]["op"], "search")
        with self.assertRaises(ValueError):
            list(iter_jsonl(StringIO("[1,2,3]\n")))
        with self.assertRaises(ValueError):
            list(iter_jsonl(StringIO("{not json\n")))

    def test_import_skips_comments_and_classify_op(self):
        payload = "\n".join([
            "# seed",
            json.dumps({
                "op": "record",
                "question": "q",
                "answer": "ans",
                "source_key": "gap-cls",
                "summary": "ans",
                "fields": {"a": "1"},
                "now": self.t,
            }),
            "",
            json.dumps({
                "op": "classify",
                "fields": {"a": "1", "b": "2"},
                "now": self.t,
            }),
            "[1,2,3]",
        ])
        results = import_jsonl(
            self.svc, self.access, StringIO(payload),
            now=self.t, stop_on_error=False,
        )
        self.assertEqual(results[0]["op"], "record")
        self.assertEqual(results[1]["op"], "classify")
        self.assertEqual(results[1]["classification"]["b"], "new")
        self.assertIn("error", results[2])
        self.assertIn("JSON object", results[2]["error"])

    def test_export_missing_includes_hint(self):
        rows = export_memories(
            self.svc, self.access, memory_ids=["deadbeef"], now=self.t
        )
        self.assertEqual(rows[0]["error"], "not_visible_via_public_api")
        self.assertIn("summary-live", rows[0]["hint"])


class BatchMissBranchTests(unittest.TestCase):
    """Honest coverage for previously unreachable batch branches."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.path)
        # No read_pinned so permanent path stays None and empty-search fallback can run.
        self.access = Access(
            "u", "s", "p",
            frozenset({"conversation:read", "conversation:write", "memory:write"}),
        )
        self.t = 100 * DAY

    def test_unsupported_op_raises_via_final_dispatch(self):
        from layered_memory.batch import apply_import_op
        with self.assertRaises(ValueError) as ctx:
            apply_import_op(self.svc, self.access, {"op": "nope"}, {})
        self.assertIn("unsupported op", str(ctx.exception))

    def test_export_empty_query_fallback_when_search_returns_hit(self):
        """Reach empty-query fallback by stubbing search: id-query miss, '' hit.

        Real MemoryService empty search returns no hits; this characterizes
        batch.py's defensive fallback without changing service semantics.
        """
        from unittest import mock
        from layered_memory.batch import export_memory
        from layered_memory.service import Hit, Search

        mid = "mem-fallback-1"
        hit = Hit(mid, 1, "L3", 1.0, "headline", False)

        def fake_search(access, query, *, limit=10, now=None):
            if query == "":
                return Search((), (hit,), ())
            return Search((), (), ())

        with mock.patch.object(self.svc, "search", side_effect=fake_search):
            with mock.patch.object(self.svc, "permanent_field_catalog", return_value=None):
                row = export_memory(
                    self.svc, self.access, mid,
                    query="", now=self.t, include_details=False,
                )
        self.assertIsNotNone(row)
        self.assertEqual(row["memory_id"], mid)
        self.assertEqual(row["summary"], "headline")
        self.assertEqual(row["version"], 1)

    def test_export_permanent_only_when_hit_missing(self):
        """When search/get_memory miss but permanent catalog hits, export still works."""
        from unittest import mock
        from layered_memory.batch import export_memory
        from layered_memory.service import Search

        mid = "mem-perm-only"
        access = Access(
            "u", "s", "p",
            frozenset({
                "conversation:read", "conversation:write", "memory:write",
                "memory:read_pinned",
            }),
        )

        with mock.patch.object(
            self.svc, "search", return_value=Search((), (), ()),
        ), mock.patch.object(
            self.svc, "get_memory", return_value=None,
        ), mock.patch.object(
            self.svc, "permanent_field_catalog",
            return_value=(7, (("address", "address", 1),)),
        ), mock.patch.object(
            self.svc, "read_permanent_details",
            return_value={"address": "新港西路"},
        ):
            row = export_memory(
                self.svc, access, mid,
                query="nope", now=self.t, include_details=True,
            )
        self.assertIsNotNone(row)
        self.assertEqual(row["memory_id"], mid)
        self.assertEqual(row["version"], 7)
        self.assertIsNone(row["summary"])
        self.assertTrue(row["permanent"])
        self.assertIsNone(row["level"])
        self.assertIsNone(row["score"])
        self.assertEqual(row["permanent_fields"]["address"], "新港西路")

    def test_write_jsonl_retries_transient_replace_permission_error_on_win32(self):
        from unittest import mock
        from layered_memory import batch as batch_mod

        target = Path(self.temp.name) / "retry.jsonl"
        attempts = 0
        real_replace = batch_mod.os.replace

        def flaky_replace(src, dst):
            nonlocal attempts
            attempts += 1
            if attempts < 2:
                raise PermissionError("simulated NTFS lock")
            real_replace(src, dst)

        with mock.patch.object(batch_mod.sys, "platform", "win32"), mock.patch.object(
            batch_mod.os, "replace", side_effect=flaky_replace
        ):
            count = write_jsonl(target, [{"ok": True}])
        self.assertEqual(count, 1)
        self.assertEqual(attempts, 2)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"ok": True})

