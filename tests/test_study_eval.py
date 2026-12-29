# SPDX-License-Identifier: MIT
"""Unit tests for StudyLedger reproducible evaluation and WAL benchmark harness."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from layered_memory.study_eval import (
    build_synthetic_smoke_corpus,
    format_eval_markdown,
    load_corpus_file,
    main as eval_main,
    run_controlled_eval,
    run_scale_benchmark,
    validate_eval_corpus,
)


class StudyEvalTest(unittest.TestCase):
    def test_controlled_eval_synthetic_smoke_metrics_and_honesty_notice(self) -> None:
        report = run_controlled_eval(None)
        self.assertEqual(report["corpus_origin"], "synthetic_smoke")
        self.assertIn("SYNTHETIC SMOKE", report["honesty_notice"])
        m = report["metrics"]
        # Dual-column OCR correction should eliminate typo recurrence
        self.assertLessEqual(
            m["ocr_error_recurrence_rate"]["studyledger"],
            m["ocr_error_recurrence_rate"]["baseline_flat_rag"],
        )
        self.assertEqual(m["ocr_error_recurrence_rate"]["studyledger"], 0.0)
        # Attested newer errata should win deterministically
        self.assertEqual(m["errata_latest_hit_rate"]["studyledger"], 1.0)
        self.assertGreater(
            m["errata_latest_hit_rate"]["studyledger"],
            m["errata_latest_hit_rate"]["baseline_flat_rag"],
        )
        # Course scope isolation should hit 1.0 Precision@5
        self.assertEqual(m["cross_course_precision_at_5"]["studyledger"], 1.0)
        self.assertGreater(
            m["cross_course_precision_at_5"]["studyledger"],
            m["cross_course_precision_at_5"]["baseline_flat_rag"],
        )
        # 90-day decay should reduce StudyLedger prompt tokens while leaving flat RAG flat
        self.assertLess(
            m["prompt_tokens_after_90d_decay"]["studyledger"],
            m["prompt_tokens_before_decay"]["studyledger"],
        )
        self.assertEqual(
            m["prompt_tokens_after_90d_decay"]["baseline_flat_rag"],
            m["prompt_tokens_before_decay"]["baseline_flat_rag"],
        )

    def test_validate_eval_corpus_rejects_malformed_input(self) -> None:
        with self.assertRaises(ValueError):
            validate_eval_corpus(["not-a-dict"])
        bad = build_synthetic_smoke_corpus()
        bad["errata_cases"] = []
        with self.assertRaises(ValueError):
            validate_eval_corpus(bad)

    def test_load_corpus_file_marks_external_corpus(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lm-eval-corpus-") as tmp:
            p = Path(tmp) / "custom_corpus.json"
            data = build_synthetic_smoke_corpus()
            data["corpus_origin"] = "synthetic_smoke"
            p.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            loaded = load_corpus_file(p)
            self.assertEqual(loaded["corpus_origin"], "external_corpus")

    def test_scale_benchmark_compares_delete_and_wal_modes(self) -> None:
        bench = run_scale_benchmark(
            (15,),
            compare_wal=True,
            device_meta={"model": "TestPhone", "os": "Android 15"},
        )
        self.assertEqual(bench["device_meta"], {"model": "TestPhone", "os": "Android 15"})
        self.assertIn("warm OS page cache", bench["cold_start_note"])
        modes = {r["journal_mode"] for r in bench["results"]}
        self.assertEqual(modes, {"delete", "wal"})
        for row in bench["results"]:
            self.assertEqual(row["count"], 15)
            self.assertGreaterEqual(row["cold_start_ms"], 0.0)
            self.assertGreater(row["primary_db_bytes"], 0)
            self.assertGreater(row["sidecar_db_bytes"], 0)
            self.assertGreaterEqual(row["search_p95_ms"], row["search_p50_ms"])

    def test_scale_benchmark_rejects_invalid_counts(self) -> None:
        with self.assertRaises(ValueError):
            run_scale_benchmark((0,))
        with self.assertRaises(ValueError):
            run_scale_benchmark((100000,))

    def test_format_eval_markdown_includes_origin_and_tables(self) -> None:
        ev = run_controlled_eval(None)
        bench = run_scale_benchmark((10,), compare_wal=False, device_meta={"model": "RefDevice"})
        md = format_eval_markdown(ev, bench)
        self.assertIn("synthetic_smoke", md)
        self.assertIn("Naive Flat RAG", md)
        self.assertIn("delete", md)
        self.assertIn("应用层重开初始化 ms", md)
        self.assertIn("热页缓存", md)
        self.assertIn("RefDevice", md)

    def test_eval_cli_json_output_without_bench(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = eval_main(["--format", "json", "--no-bench"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["eval"]["corpus_origin"], "synthetic_smoke")
        self.assertIsNone(parsed["benchmark"])

    def test_write_stdout_utf8_fallback_on_ascii_stream(self) -> None:
        from unittest import mock
        from layered_memory.study_eval import _write_stdout_utf8

        raw_buf = io.BytesIO()

        class _AsciiTextStream:
            def __init__(self) -> None:
                self.buffer = raw_buf

            def write(self, s: str) -> int:
                return len(s.encode("ascii"))

        with mock.patch("sys.stdout", _AsciiTextStream()):
            _write_stdout_utf8("中文输出 OK")
        self.assertEqual(raw_buf.getvalue().decode("utf-8").strip(), "中文输出 OK")

    def _full_quota_corpus(self) -> dict[str, object]:
        return {
            "target_course": "CS-OS-REAL",
            "glossary": [{"canonical_key": "tlb", "term": "TLB", "aliases": ["快表"]}],
            "ocr_cases": [
                {
                    "canonical_key": f"ocr-{i}",
                    "question": f"问题 {i}",
                    "typo_token": f"错字{i}",
                    "raw_transcript": f"原文 错字{i}",
                    "typo_summary": f"错字{i} 摘要 {i}",
                    "corrected_summary": f"修正 摘要 {i}",
                    "query": f"摘要 {i}",
                }
                for i in range(20)
            ],
            "errata_cases": [
                {
                    "canonical_key": f"err-{i}",
                    "question": f"勘误 {i}",
                    "old_summary": f"旧版 oldm{i}",
                    "old_marker": f"oldm{i}",
                    "new_summary": f"新版 newm{i}",
                    "new_marker": f"newm{i}",
                    "query": f"勘误 {i}",
                }
                for i in range(15)
            ],
            "target_course_notes": [
                {"canonical_key": f"tc-{i}", "summary": f"目标课笔记 {i}"} for i in range(5)
            ],
            "distractor_notes": [
                {"course_id": "CS-NET" if i % 2 == 0 else "CS-DB", "summary": f"干扰笔记 {i}"}
                for i in range(100)
            ],
            "cross_course_queries": [f"查询 {i}" for i in range(5)],
            "decay_notes": [
                {"canonical_key": f"d-{i}", "summary": f"临时笔记 {i}", "permanent": i == 0}
                for i in range(6)
            ],
            "decay_query": "笔记",
        }

    def test_template_passes_schema_but_fails_plan_b_quotas(self) -> None:
        from layered_memory.study_eval import check_plan_b_quotas, format_quota_markdown

        tpl_path = Path(__file__).resolve().parents[1] / "examples" / "study_corpus_template.json"
        loaded = load_corpus_file(tpl_path)
        report = check_plan_b_quotas(loaded)
        self.assertFalse(report["ready"])
        self.assertTrue(report["unmet_quotas"])
        self.assertTrue(report["placeholder_hits"])
        md = format_quota_markdown(report)
        self.assertIn("NOT READY", md)

    def test_check_plan_b_quotas_ready_and_flags_privacy_leak(self) -> None:
        from layered_memory.study_eval import check_plan_b_quotas

        clean = self._full_quota_corpus()
        ok_report = check_plan_b_quotas(clean)
        self.assertTrue(ok_report["ready"], ok_report)

        dirty = self._full_quota_corpus()
        dirty_notes = dirty["target_course_notes"]
        assert isinstance(dirty_notes, list)
        dirty_notes[0]["summary"] = "联系 13800138000 或 a@b.com"
        bad_report = check_plan_b_quotas(dirty)
        self.assertFalse(bad_report["ready"])
        rules = {item["rule"] for item in bad_report["privacy_findings"]}
        self.assertIn("phone", rules)
        self.assertIn("email", rules)
        self.assertNotIn("13800138000", json.dumps(bad_report, ensure_ascii=False))

    def test_cli_check_quotas_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lm-quota-cli-") as tmp:
            tpl_path = Path(__file__).resolve().parents[1] / "examples" / "study_corpus_template.json"
            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = eval_main(["--corpus", str(tpl_path), "--check-quotas", "--format", "json"])
            self.assertEqual(rc_fail, 1)
            self.assertFalse(json.loads(buf_fail.getvalue())["ready"])

            full_path = Path(tmp) / "full.json"
            full_path.write_text(json.dumps(self._full_quota_corpus(), ensure_ascii=False), encoding="utf-8")
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = eval_main(["--corpus", str(full_path), "--check-quotas", "--format", "json"])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(buf_ok.getvalue())["ready"])

    def test_format_benchmark_markdown_sanitizes_backticks_and_newlines(self) -> None:
        from layered_memory.study_eval import format_benchmark_markdown

        md = format_benchmark_markdown({
            "device_meta": {
                "model": "OPPO `Find`\nX8\r\nPro",
                "os`key": "ColorOS\n15",
            },
            "results": [],
        })
        meta_lines = [line for line in md.splitlines() if line.startswith("- 测试设备信息：")]
        self.assertEqual(len(meta_lines), 1)
        line = meta_lines[0]
        self.assertEqual(line.count("`"), 2)
        self.assertIn("OPPO 'Find' X8  Pro", line)
        self.assertIn("os'key=ColorOS 15", line)


if __name__ == "__main__":
    unittest.main()
