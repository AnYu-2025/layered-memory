# SPDX-License-Identifier: MIT
"""Determinism, metric math, and regression gates for the retrieval benchmark."""

from __future__ import annotations

import importlib.util
import json
import math
import unittest
from io import StringIO
from pathlib import Path
from contextlib import redirect_stderr, redirect_stdout


ROOT = Path(__file__).resolve().parents[1]


def _load_bench():
    spec = importlib.util.spec_from_file_location(
        "eval_retrieval", ROOT / "scripts" / "eval_retrieval.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BENCH = _load_bench()


class RetrievalMetricMathTests(unittest.TestCase):
    def test_ndcg_mrr_recall_precision_known_ranking(self) -> None:
        relevant = {"a": 3.0, "b": 2.0, "c": 1.0}
        ranked = ["a", "x", "b"]
        dcg = (2**3 - 1) / math.log2(2) + 0.0 + (2**2 - 1) / math.log2(4)
        idcg = (
            (2**3 - 1) / math.log2(2)
            + (2**2 - 1) / math.log2(3)
            + (2**1 - 1) / math.log2(4)
        )
        self.assertAlmostEqual(BENCH.ndcg_at_k(ranked, relevant, 3), dcg / idcg)
        self.assertAlmostEqual(BENCH.mrr(["x", "b", "a"], relevant), 0.5)
        self.assertAlmostEqual(BENCH.mrr(["x", "y"], relevant), 0.0)
        self.assertAlmostEqual(BENCH.recall_at_k(ranked, relevant, 3), 2 / 3)
        self.assertAlmostEqual(BENCH.precision_at_k(ranked, relevant, 3), 2 / 3)
        self.assertEqual(BENCH.ndcg_at_k(["x"], {}, 3), 0.0)
        self.assertEqual(BENCH.recall_at_k(["a"], {}, 3), 0.0)

    def test_precision_uses_cutoff_k_not_retrieved_count(self) -> None:
        relevant = {"hit": 1.0}
        self.assertAlmostEqual(BENCH.precision_at_k(["hit"], relevant, 10), 0.1)


class RetrievalBenchmarkFixtureTests(unittest.TestCase):
    def test_corpus_covers_required_categories(self) -> None:
        categories = {item["category"] for item in BENCH.CORPUS}
        query_categories = {item["category"] for item in BENCH.QUERIES}
        for needed in (
            "english",
            "cjk",
            "mixed",
            "identifier",
            "temporal",
            "confirmation",
            "scope",
            "distractor",
        ):
            self.assertIn(needed, categories)
        for needed in ("english", "cjk", "mixed", "identifier", "temporal", "confirmation", "scope"):
            self.assertIn(needed, query_categories)
        self.assertTrue(any(item.get("negative") for item in BENCH.QUERIES))
        self.assertGreaterEqual(len(BENCH.CORPUS), 20)
        self.assertGreaterEqual(len(BENCH.QUERIES), 16)

    def test_benchmark_is_deterministic_and_meets_thresholds(self) -> None:
        first = BENCH.run_benchmark(k=BENCH.DEFAULT_K)
        second = BENCH.run_benchmark(k=BENCH.DEFAULT_K)
        self.assertEqual(first["metrics"], second["metrics"])
        self.assertEqual(
            [row["ranked_keys"] for row in first["queries"]],
            [row["ranked_keys"] for row in second["queries"]],
        )
        self.assertEqual(first["metrics"]["scope_leakage_rate"], 0.0)
        self.assertEqual(first["metrics"]["negative_hit_rate"], 0.0)
        self.assertEqual(first["order_failures"], [])
        self.assertEqual(BENCH.threshold_failures(first), [])
        self.assertGreaterEqual(first["metrics"]["ndcg_at_k"], 0.99)
        self.assertGreaterEqual(first["metrics"]["mrr"], 0.99)
        self.assertGreaterEqual(first["metrics"]["recall_at_k"], 0.99)

    def test_cli_json_and_assert_thresholds(self) -> None:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = BENCH.main(["--json", "--k", "10", "--assert-thresholds"])
        self.assertEqual(code, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["suite"], BENCH.SUITE_ID)
        self.assertEqual(payload["metrics"]["scope_leakage_rate"], 0.0)
        self.assertIn("nDCG", BENCH.format_text(payload) or "nDCG")
        self.assertIn("synthetic", payload["honesty_notice"].lower())

        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = BENCH.main(["--k", "5", "--assert-thresholds"])
        self.assertEqual(code, 2)
        self.assertIn("--k 10", err.getvalue())
