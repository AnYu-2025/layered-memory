#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reproducible core MemoryService latency benchmark.

Stdlib-only. Every run uses an isolated TemporaryDirectory and never opens a
user database. Reported p50/p95 values are live measurements from this
process; the script does not ship canned or estimated numbers.

Usage:
  PYTHONPATH=src python3 scripts/bench_core_ops.py
  PYTHONPATH=src python3 scripts/bench_core_ops.py --counts 100,500 --json
  PYTHONPATH=src python3 scripts/bench_core_ops.py --counts 100,500 --markdown
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable, Sequence


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from layered_memory import DAY, Access, Draft, MemoryService  # noqa: E402
from layered_memory.grounding import ground_claim  # noqa: E402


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
CLOCK = 120 * DAY
DEFAULT_COUNTS = (100, 500)
OPS = ("record_point", "consolidate", "search", "ground_claim", "preview_decay")
HONESTY_NOTICE = (
    "LIVE MEASUREMENTS ONLY: latencies are timed in this process against an "
    "isolated TemporaryDirectory database. Numbers are not fabricated, cached, "
    "or copied from a previous run."
)


def parse_counts(raw: str) -> tuple[int, ...]:
    parts = [item.strip() for item in str(raw).split(",") if item.strip()]
    if not parts:
        raise ValueError("counts must contain at least one positive integer")
    counts: list[int] = []
    for item in parts:
        if not item.isdigit():
            raise ValueError(f"counts must be positive integers, got {item!r}")
        value = int(item)
        if value < 1 or value > 5000:
            raise ValueError(f"count must be within [1, 5000]; got {value}")
        counts.append(value)
    return tuple(counts)


def percentile(samples: Sequence[float], pct: float) -> float:
    if not samples:
        raise ValueError("percentile requires at least one live sample")
    if not 0.0 <= pct <= 100.0:
        raise ValueError("percentile must be within [0, 100]")
    ordered = sorted(float(item) for item in samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(math.floor(rank))
    high = min(low + 1, len(ordered) - 1)
    frac = rank - low
    return ordered[low] * (1.0 - frac) + ordered[high] * frac


def _ms(seconds: float) -> float:
    return round(seconds * 1000.0, 4)


def _summarize(samples_ms: Sequence[float]) -> dict[str, float | int]:
    return {
        "n": len(samples_ms),
        "p50_ms": round(percentile(samples_ms, 50.0), 4),
        "p95_ms": round(percentile(samples_ms, 95.0), 4),
        "min_ms": round(min(samples_ms), 4),
        "max_ms": round(max(samples_ms), 4),
    }


def _time_call(fn) -> float:
    start = time.perf_counter()
    fn()
    return _ms(time.perf_counter() - start)


def measure_count(count: int) -> dict[str, Any]:
    """Seed ``count`` memories in a temp DB and time the core operations."""
    if count < 1:
        raise ValueError("count must be >= 1")
    access = Access("bench", "s-bench", "p-bench", PERMS)
    samples: dict[str, list[float]] = {name: [] for name in OPS}
    with tempfile.TemporaryDirectory(prefix="lm-bench-core-") as tmp:
        db_path = Path(tmp) / "bench.db"
        service = MemoryService(str(db_path))
        memory_ids: list[str] = []
        for index in range(count):
            holder: dict[str, Any] = {}

            def _record(i: int = index, box: dict[str, Any] = holder) -> None:
                box["point_id"] = service.record_point(
                    access,
                    f"bench-q-{i}",
                    f"bench-answer-{i} pork rice token",
                    source_key=f"bench-{i}",
                    now=CLOCK,
                )

            samples["record_point"].append(_time_call(_record))
            point_id = holder["point_id"]

            def _consolidate(i: int = index, pid: Any = point_id, box: dict[str, Any] = holder) -> None:
                admission = service.consolidate(
                    access,
                    pid,
                    Draft(f"bench memory {i} pork rice token", f"bench-{i}"),
                    admission_score=1,
                    now=CLOCK,
                )
                box["memory_id"] = admission.memory_id
                box["version"] = admission.version

            samples["consolidate"].append(_time_call(_consolidate))
            memory_id = holder.get("memory_id")
            version = holder.get("version")
            if memory_id:
                memory_ids.append(str(memory_id))
                service.confirm_memory(
                    access,
                    memory_id,
                    int(version or 1),
                    include_summary=True,
                    now=CLOCK,
                )

        probe_n = max(1, min(count, 40))
        for index in range(probe_n):
            samples["search"].append(
                _time_call(
                    lambda i=index: service.search(
                        access, f"pork rice token {i % max(count, 1)}", limit=10, now=CLOCK
                    )
                )
            )
            samples["ground_claim"].append(
                _time_call(
                    lambda i=index: ground_claim(
                        service,
                        f"bench memory {i % max(count, 1)} pork rice token",
                        access,
                        now=CLOCK,
                    )
                )
            )
            samples["preview_decay"].append(
                _time_call(lambda: service.preview_decay(access, now=CLOCK + 40 * DAY))
            )

        db_bytes = db_path.stat().st_size if db_path.is_file() else 0

    return {
        "count": count,
        "memory_ids": len(memory_ids),
        "db_bytes": db_bytes,
        "ops": {name: _summarize(samples[name]) for name in OPS},
    }


def run_benchmark(counts: Iterable[int] = DEFAULT_COUNTS) -> dict[str, Any]:
    rows = [measure_count(int(count)) for count in counts]
    return {
        "suite": "layered-memory-core-ops-v1",
        "honesty": HONESTY_NOTICE,
        "clock": CLOCK,
        "counts": [row["count"] for row in rows],
        "results": rows,
    }


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Core MemoryService operation latencies",
        "",
        str(report["honesty"]),
        "",
        "| count | op | n | p50_ms | p95_ms | min_ms | max_ms |",
        "| ---: | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in report["results"]:
        for op in OPS:
            stats = row["ops"][op]
            lines.append(
                f"| {row['count']} | `{op}` | {stats['n']} | {stats['p50_ms']} | "
                f"{stats['p95_ms']} | {stats['min_ms']} | {stats['max_ms']} |"
            )
    lines.append("")
    return "\n".join(lines)


def format_text(report: dict[str, Any]) -> str:
    lines = [HONESTY_NOTICE, ""]
    for row in report["results"]:
        lines.append(f"count={row['count']} memories={row['memory_ids']} db_bytes={row['db_bytes']}")
        for op in OPS:
            stats = row["ops"][op]
            lines.append(
                f"  {op}: n={stats['n']} p50_ms={stats['p50_ms']} p95_ms={stats['p95_ms']}"
            )
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure live MemoryService core-operation latencies in a temp DB."
    )
    parser.add_argument(
        "--counts",
        default="100,500",
        help="Comma-separated memory counts (default: 100,500)",
    )
    parser.add_argument("--json", action="store_true", help="Print the machine-readable report")
    parser.add_argument("--markdown", action="store_true", help="Print a Markdown table")
    args = parser.parse_args(argv)
    try:
        counts = parse_counts(args.counts)
    except ValueError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    report = run_benchmark(counts)
    if args.json:
        json.dump(report, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    elif args.markdown:
        sys.stdout.write(format_markdown(report))
    else:
        sys.stdout.write(format_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
