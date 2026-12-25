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


if __name__ == "__main__":
    unittest.main()
