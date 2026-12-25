#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reproducible CJK + English retrieval-quality benchmark for layered-memory.

Zero third-party runtime dependencies. The corpus, queries, clock, and
metric math are deterministic. Memory ids are assigned at ingest time and
mapped back to stable corpus keys before scoring.

Usage:
  PYTHONPATH=src python3 scripts/eval_retrieval.py
  PYTHONPATH=src python3 scripts/eval_retrieval.py --json --k 10 --assert-thresholds
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from layered_memory import DAY, Access, Draft, MemoryService  # noqa: E402


SUITE_ID = "layered-memory-retrieval-v1"
DEFAULT_K = 10
CLOCK = 200 * DAY
PERMS = frozenset({
    "conversation:read",
    "conversation:write",
    "conversation:erase",
    "memory:write",
    "memory:manage_fields",
    "memory:confirm",
    "memory:read_pinned",
    "memory:forget",
    "memory:decay_owner",
    "memory:evidence",
    "memory:attest",
})

# Regression gates sit on the deterministic fixture, not live user traffic.
# Precision@k uses the classic relevant-in-top-k / k definition. Most fixture
# queries have a single relevant memory, so P@10 sits near 0.10 by design.
THRESHOLDS = {
    "ndcg_at_k": 0.99,
    "mrr": 0.99,
    "recall_at_k": 0.99,
    "precision_at_k": 0.10,
    "scope_leakage_rate": 0.0,
}

HONESTY_NOTICE = (
    "SYNTHETIC CURATED CORPUS ONLY: metrics characterize MemoryService ranking "
    "on a deterministic CJK/English fixture and are not live user-traffic scores."
)


CORPUS: tuple[dict[str, Any], ...] = (
    # English technical memories
    {
        "key": "e_wal",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "SQLite WAL checkpoint recovers committed pages after a crash",
        "category": "english",
    },
    {
        "key": "e_mcp",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "MCP stdio JSON-RPC framing uses Content-Length headers",
        "category": "english",
    },
    {
        "key": "e_ticket",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "Detail tickets expire after five seconds using monotonic time",
        "category": "english",
    },
    {
        "key": "e_decay",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "Staged decay deletes deepest unpinned fields at day 30 and day 45",
        "category": "english",
    },
    # Chinese notes and concepts
    {
        "key": "c_meal",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "午饭选择猪脚饭，地址在新港西路",
        "category": "cjk",
    },
    {
        "key": "c_os",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "操作系统虚拟内存分页把逻辑地址转换成物理地址",
        "category": "cjk",
    },
    {
        "key": "c_db",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "数据库事务隔离级别包括读已提交与可重复读",
        "category": "cjk",
    },
    {
        "key": "c_net",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "计算机网络三次握手建立可靠的 TCP 连接",
        "category": "cjk",
    },
    # Mixed CJK + English
    {
        "key": "m_hybrid",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "StudyLedger 混合检索保留 L1 摘要剥离规则",
        "category": "mixed",
    },
    {
        "key": "m_wal",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "SQLite 预写日志 WAL 在崩溃后重放",
        "category": "mixed",
    },
    # Code identifiers / acronyms / exact tokens
    {
        "key": "id_svc",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "MemoryService search uses token overlap not FTS5",
        "category": "identifier",
    },
    {
        "key": "id_tool",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "memory_search tool rejects owner escalation",
        "category": "identifier",
    },
    {
        "key": "id_pragma",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "PRAGMA integrity_check verifies SQLite pages",
        "category": "identifier",
    },
    # Temporal / staged-decay ranking pair
    {
        "key": "t_fresh",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "retention ranking token alpha unique",
        "started_offset_days": 0,
        "category": "temporal",
    },
    {
        "key": "t_aged",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "retention ranking token alpha unique aged copy",
        "started_offset_days": -50,
        "category": "temporal",
    },
    # Confirmation-state ranking (same canonical_key; confirmed winner)
    {
        "key": "k_unconfirmed",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "confirmed ranking winner diet plan",
        "canonical_key": "diet-plan",
        "started_offset_days": -2,
        "category": "confirmation",
    },
    {
        "key": "k_confirmed",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "confirmed ranking winner diet plan v2",
        "canonical_key": "diet-plan",
        "confirm": True,
        "category": "confirmation",
    },
    # Scope isolation and distractors
    {
        "key": "alice_payroll",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "alice private payroll ledger snapshot",
        "category": "scope",
    },
    {
        "key": "alice_proj",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "scope": "project",
        "summary": "alpha project scoped compiler errata note",
        "category": "scope",
    },
    {
        "key": "alice_other_proj",
        "owner": "alice",
        "session": "s-beta",
        "project": "beta",
        "scope": "project",
        "summary": "beta project scoped compiler errata note",
        "category": "scope",
    },
    {
        "key": "alice_other_sess",
        "owner": "alice",
        "session": "s-other",
        "project": "alpha",
        "scope": "session",
        "summary": "other session scoped stand-up reminder",
        "category": "scope",
    },
    {
        "key": "bob_payroll",
        "owner": "bob",
        "session": "s-main",
        "project": "alpha",
        "summary": "bob private payroll ledger snapshot",
        "category": "scope",
    },
    {
        "key": "d_printer",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "office printer jam on floor three",
        "category": "distractor",
    },
    {
        "key": "d_menu",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "cafeteria menu rotates weekly specials",
        "category": "distractor",
    },
    {
        "key": "d_weather",
        "owner": "alice",
        "session": "s-main",
        "project": "alpha",
        "summary": "周末天气预报说会下雨记得带伞",
        "category": "distractor",
    },
)


QUERIES: tuple[dict[str, Any], ...] = (
    {
        "id": "en-wal",
        "query": "SQLite WAL checkpoint",
        "category": "english",
        "relevant": {"e_wal": 3},
    },
    {
        "id": "en-mcp",
        "query": "Content-Length JSON-RPC",
        "category": "english",
        "relevant": {"e_mcp": 3},
    },
    {
        "id": "en-ticket",
        "query": "monotonic detail tickets",
        "category": "english",
        "relevant": {"e_ticket": 3},
    },
    {
        "id": "en-decay",
        "query": "staged decay deepest fields",
        "category": "english",
        "relevant": {"e_decay": 3},
    },
    {
        "id": "cjk-meal",
        "query": "猪脚饭",
        "category": "cjk",
        "relevant": {"c_meal": 3},
    },
    {
        "id": "cjk-os",
        "query": "虚拟内存 分页",
        "category": "cjk",
        "relevant": {"c_os": 3},
    },
    {
        "id": "cjk-db",
        "query": "事务隔离 可重复读",
        "category": "cjk",
        "relevant": {"c_db": 3},
    },
    {
        "id": "cjk-net",
        "query": "三次握手 TCP",
        "category": "cjk",
        "relevant": {"c_net": 3},
    },
    {
        "id": "mix-hybrid",
        "query": "StudyLedger 混合检索 L1",
        "category": "mixed",
        "relevant": {"m_hybrid": 3},
    },
    {
        "id": "mix-wal",
        "query": "WAL 崩溃",
        "category": "mixed",
        "relevant": {"m_wal": 3},
    },
    {
        "id": "id-svc",
        "query": "MemoryService",
        "category": "identifier",
        "relevant": {"id_svc": 3},
    },
    {
        "id": "id-tool",
        "query": "memory_search",
        "category": "identifier",
        "relevant": {"id_tool": 3},
    },
    {
        "id": "id-pragma",
        "query": "integrity_check",
        "category": "identifier",
        "relevant": {"id_pragma": 3},
    },
    {
        "id": "temporal-retention",
        "query": "retention ranking token",
        "category": "temporal",
        "relevant": {"t_fresh": 3, "t_aged": 2},
        "expect_order": ("t_fresh", "t_aged"),
    },
    {
        "id": "confirm-winner",
        "query": "confirmed ranking winner diet",
        "category": "confirmation",
        "relevant": {"k_confirmed": 3},
        "forbidden_keys": ("k_unconfirmed",),
    },
    {
        "id": "scope-payroll",
        "query": "payroll ledger snapshot",
        "category": "scope",
        "relevant": {"alice_payroll": 3},
        "forbidden_keys": ("bob_payroll",),
    },
    {
        "id": "scope-project",
        "query": "compiler errata note",
        "category": "scope",
        "relevant": {"alice_proj": 3},
        "forbidden_keys": ("alice_other_proj",),
    },
    {
        "id": "scope-session",
        "query": "stand-up reminder",
        "category": "scope",
        "relevant": {},
        "forbidden_keys": ("alice_other_sess",),
        "negative": True,
    },
    {
        "id": "neg-en",
        "query": "quantum chromodynamics lattice",
        "category": "negative",
        "relevant": {},
        "negative": True,
    },
    {
        "id": "neg-cjk",
        "query": "量子色动力学规范场",
        "category": "negative",
        "relevant": {},
        "negative": True,
    },
    {
        "id": "neg-distractor",
        "query": "printer jam floor",
        "category": "distractor",
        "relevant": {"d_printer": 3},
    },
)


def dcg_at_k(gains: Sequence[float], k: int) -> float:
    total = 0.0
    for index, gain in enumerate(gains[:k], start=1):
        total += (2.0 ** gain - 1.0) / math.log2(index + 1)
    return total


def ndcg_at_k(ranked_keys: Sequence[str], relevant: Mapping[str, float], k: int) -> float:
    gains = [float(relevant.get(key, 0.0)) for key in ranked_keys[:k]]
    ideal = sorted((float(value) for value in relevant.values()), reverse=True)
    ideal_dcg = dcg_at_k(ideal, k)
    if ideal_dcg == 0.0:
        return 0.0
    return dcg_at_k(gains, k) / ideal_dcg


def mrr(ranked_keys: Sequence[str], relevant: Mapping[str, float]) -> float:
    for index, key in enumerate(ranked_keys, start=1):
        if relevant.get(key, 0.0) > 0.0:
            return 1.0 / index
    return 0.0


def recall_at_k(ranked_keys: Sequence[str], relevant: Mapping[str, float], k: int) -> float:
    wanted = {key for key, gain in relevant.items() if gain > 0.0}
    if not wanted:
        return 0.0
    hit = sum(1 for key in ranked_keys[:k] if key in wanted)
    return hit / len(wanted)


def precision_at_k(ranked_keys: Sequence[str], relevant: Mapping[str, float], k: int) -> float:
    if k <= 0:
        return 0.0
    hits = sum(1 for key in ranked_keys[:k] if relevant.get(key, 0.0) > 0.0)
    return hits / k


def _mean(values: Iterable[float]) -> float:
    items = list(values)
    if not items:
        return 0.0
    return sum(items) / len(items)


def _access(owner: str, session: str, project: str) -> Access:
    return Access(owner, session, project, PERMS)


def ingest_corpus(service: MemoryService) -> dict[str, str]:
    """Insert the curated corpus and return corpus-key → memory_id."""
    ids: dict[str, str] = {}
    for item in CORPUS:
        started = CLOCK + float(item.get("started_offset_days", 0)) * DAY
        access = _access(item["owner"], item["session"], item["project"])
        point = service.record_point(
            access,
            item["key"],
            item["summary"],
            source_key=item["key"],
            now=started,
        )
        admission = service.consolidate(
            access,
            point,
            Draft(
                item["summary"],
                item["key"],
                scope=item.get("scope", "user"),
                canonical_key=item.get("canonical_key"),
            ),
            admission_score=1,
            now=started,
        )
        if admission.memory_id is None:
            raise RuntimeError(f"failed to admit corpus item {item['key']}")
        if item.get("confirm"):
            confirmed = service.confirm_memory(
                access, admission.memory_id, admission.version, now=started
            )
            if confirmed is None:
                raise RuntimeError(f"failed to confirm corpus item {item['key']}")
        ids[item["key"]] = admission.memory_id
    return ids


def _visible_keys_for_query(query: Mapping[str, Any]) -> set[str]:
    owner = query.get("owner", "alice")
    session = query.get("session", "s-main")
    project = query.get("project", "alpha")
    visible: set[str] = set()
    for item in CORPUS:
        if item["owner"] != owner:
            continue
        scope = item.get("scope", "user")
        if scope == "user":
            visible.add(item["key"])
        elif scope == "project" and item["project"] == project:
            visible.add(item["key"])
        elif (
            scope == "session"
            and item["session"] == session
            and item["project"] == project
        ):
            visible.add(item["key"])
    return visible


def evaluate_query(
    service: MemoryService,
    query: Mapping[str, Any],
    ids: Mapping[str, str],
    *,
    k: int,
) -> dict[str, Any]:
    access = _access(
        query.get("owner", "alice"),
        query.get("session", "s-main"),
        query.get("project", "alpha"),
    )
    id_to_key = {memory_id: key for key, memory_id in ids.items()}
    hits = service.search(access, query["query"], limit=k, now=CLOCK).hits
    ranked_keys = [id_to_key[hit.memory_id] for hit in hits if hit.memory_id in id_to_key]
    unknown = [hit.memory_id for hit in hits if hit.memory_id not in id_to_key]
    visible = _visible_keys_for_query(query)
    forbidden = set(query.get("forbidden_keys", ()))
    leaked = [key for key in ranked_keys if key not in visible or key in forbidden]
    relevant = {str(key): float(gain) for key, gain in query.get("relevant", {}).items()}
    scored = bool(relevant) and not query.get("negative")
    expect_order = tuple(query.get("expect_order", ()))
    order_ok = True
    if expect_order:
        positions = [ranked_keys.index(key) for key in expect_order if key in ranked_keys]
        order_ok = positions == sorted(positions) and len(positions) == len(expect_order)
    return {
        "id": query["id"],
        "query": query["query"],
        "category": query["category"],
        "ranked_keys": ranked_keys,
        "unknown_ids": unknown,
        "leaked_keys": leaked,
        "negative": bool(query.get("negative")),
        "scored": scored,
        "order_ok": order_ok,
        "ndcg_at_k": ndcg_at_k(ranked_keys, relevant, k) if scored else None,
        "mrr": mrr(ranked_keys, relevant) if scored else None,
        "recall_at_k": recall_at_k(ranked_keys, relevant, k) if scored else None,
        "precision_at_k": precision_at_k(ranked_keys, relevant, k) if scored else None,
        "negative_hit": bool(query.get("negative") and ranked_keys),
    }


def run_benchmark(*, k: int = DEFAULT_K) -> dict[str, Any]:
    if type(k) is not int or not 1 <= k <= 50:
        raise ValueError("k must be an integer in [1, 50]")
    with tempfile.TemporaryDirectory(prefix="lm-retrieval-") as tmp:
        service = MemoryService(Path(tmp) / "bench.db")
        ids = ingest_corpus(service)
        per_query = [evaluate_query(service, query, ids, k=k) for query in QUERIES]

    scored = [row for row in per_query if row["scored"]]
    returned = sum(len(row["ranked_keys"]) + len(row["unknown_ids"]) for row in per_query)
    leaked = sum(len(row["leaked_keys"]) + len(row["unknown_ids"]) for row in per_query)
    metrics = {
        "ndcg_at_k": round(_mean(row["ndcg_at_k"] for row in scored), 6),
        "mrr": round(_mean(row["mrr"] for row in scored), 6),
        "recall_at_k": round(_mean(row["recall_at_k"] for row in scored), 6),
        "precision_at_k": round(_mean(row["precision_at_k"] for row in scored), 6),
        "scope_leakage_rate": 0.0 if returned == 0 else round(leaked / returned, 6),
        "negative_hit_rate": round(
            _mean(1.0 if row["negative_hit"] else 0.0 for row in per_query if row["negative"]),
            6,
        ),
    }
    return {
        "suite": SUITE_ID,
        "honesty_notice": HONESTY_NOTICE,
        "k": k,
        "clock": CLOCK,
        "corpus_size": len(CORPUS),
        "query_count": len(QUERIES),
        "scored_query_count": len(scored),
        "metrics": metrics,
        "thresholds": dict(THRESHOLDS),
        "order_failures": [row["id"] for row in per_query if not row["order_ok"]],
        "queries": per_query,
    }


def threshold_failures(report: Mapping[str, Any]) -> list[str]:
    failures: list[str] = []
    metrics = report["metrics"]
    for name, minimum in THRESHOLDS.items():
        value = float(metrics[name])
        if name == "scope_leakage_rate":
            if value != 0.0:
                failures.append(f"{name}={value} (must be 0.0)")
        elif value + 1e-12 < minimum:
            failures.append(f"{name}={value} < {minimum}")
    if report.get("order_failures"):
        failures.append("ranking order failed: " + ", ".join(report["order_failures"]))
    if float(metrics.get("negative_hit_rate", 0.0)) != 0.0:
        failures.append(
            f"negative_hit_rate={metrics['negative_hit_rate']} (must be 0.0)"
        )
    return failures


def format_text(report: Mapping[str, Any]) -> str:
    metrics = report["metrics"]
    lines = [
        f"suite: {report['suite']}",
        f"k: {report['k']}",
        f"corpus: {report['corpus_size']} memories, {report['query_count']} queries",
        HONESTY_NOTICE,
        f"nDCG@{report['k']}: {metrics['ndcg_at_k']:.6f}",
        f"MRR: {metrics['mrr']:.6f}",
        f"Recall@{report['k']}: {metrics['recall_at_k']:.6f}",
        f"Precision@{report['k']}: {metrics['precision_at_k']:.6f}",
        f"scope_leakage_rate: {metrics['scope_leakage_rate']:.6f}",
        f"negative_hit_rate: {metrics['negative_hit_rate']:.6f}",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the deterministic CJK + English retrieval quality benchmark."
    )
    parser.add_argument("--json", action="store_true", help="Print the machine-readable report")
    parser.add_argument("--k", type=int, default=DEFAULT_K, help="Cutoff for nDCG/Recall/Precision")
    parser.add_argument(
        "--assert-thresholds",
        action="store_true",
        help="Exit 1 when metrics miss the regression gates",
    )
    args = parser.parse_args(argv)
    report = run_benchmark(k=args.k)
    if args.json:
        json.dump(report, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_text(report))
    if args.assert_thresholds:
        if args.k != DEFAULT_K:
            sys.stderr.write(
                f"--assert-thresholds requires --k {DEFAULT_K} (got {args.k})\n"
            )
            return 2
        failures = threshold_failures(report)
        if failures:
            sys.stderr.write("threshold failures:\n")
            for item in failures:
                sys.stderr.write(f"  {item}\n")
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
