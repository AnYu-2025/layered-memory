#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stdlib-only parallel unittest runner for faster local and CI verification.

Runs each ``test_*.py`` module in an isolated worker process (Windows ``spawn``
safe), scheduling heavier modules first (LPT) so worker utilization stays high.
Outputs standard unittest failure blocks and summary lines on ``stderr`` so
``scripts/verify_all.py`` annotations continue to work unchanged.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import io
import os
import sys
import time
import unittest
from pathlib import Path


# Longest-running modules first so tail latency does not stall the pool.
_HEAVY_MODULES = (
    "test_study_web",
    "test_web_console",
    "test_study_eval",
    "test_restore_plan",
    "test_snapshots",
    "test_mcp_study",
    "test_mcp_stdio",
    "test_staging",
    "test_web_workbench",
    "test_study_ledger",
    "test_invariants_fuzz",
    "test_encrypted_backup",
    "test_backup_recover",
    "test_backup_auto",
    "test_backup_monitor",
    "test_backup_health",
    "test_backup_drill",
    "test_backup_rekey",
    "test_backup_points",
    "test_backup_publish",
    "test_backup_delivery",
    "test_backup_incident",
    "test_backup_retention",
    "test_backup_retire",
    "test_backup_metrics",
    "test_backup_alerts",
    "test_watch",
    "test_more_edges",
    "test_sync_bundle",
    "test_packer",
    "test_timeline",
    "test_policy",
    "test_retrieval_bench",
    "test_study_relay",
    "test_security_fuzz",
    "test_study_paired",
    "test_stress_concurrency",
    "test_concurrency_and_scale",
    "test_consolidate",
    "test_study_import_atomic",
    "test_study_revision",
)
_HEAVY_RANK = {name: idx for idx, name in enumerate(_HEAVY_MODULES)}

# Timing- and SQLite-lock-sensitive stress suites run sequentially after the
# parallel pool exits so they never contend on CPU/NTFS locks with other workers.
_SERIAL_ISOLATED_MODULES = frozenset({
    "test_concurrency_and_scale",
    "test_concurrent_decay",
    "test_invariants",
    "test_invariants_fuzz",
    "test_stress_concurrency",
    "test_stress_seeded",
})

_WORKER_TESTS_DIR = ""


def resolve_jobs(explicit: int = 0) -> int:
    """Resolve worker count from CLI arg or ``LM_TEST_JOBS`` (auto <= 4)."""
    if explicit < 0:
        raise ValueError(f"jobs must be >= 0 (got {explicit})")
    if explicit > 0:
        return explicit
    raw_env = os.environ.get("LM_TEST_JOBS", "").strip()
    if raw_env:
        try:
            parsed = int(raw_env)
        except ValueError as exc:
            raise ValueError(f"LM_TEST_JOBS must be a positive integer (got {raw_env!r})") from exc
        if parsed < 1:
            raise ValueError(f"LM_TEST_JOBS must be >= 1 (got {parsed})")
        return parsed
    return max(1, min(os.cpu_count() or 1, 4))


def _configure_sys_path(root: Path, tests_dir: Path) -> None:
    for entry in (str(tests_dir), str(root / "src"), str(root)):
        if entry in sys.path:
            sys.path.remove(entry)
        sys.path.insert(0, entry)


def _init_worker(root_str: str, tests_dir_str: str) -> None:
    global _WORKER_TESTS_DIR
    _WORKER_TESTS_DIR = tests_dir_str
    os.environ["PYTHONUTF8"] = "1"
    _configure_sys_path(Path(root_str), Path(tests_dir_str))


def _format_errors(
    result: unittest.TestResult,
) -> str:
    parts: list[str] = []
    for label, entries in (
        ("ERROR", result.errors),
        ("FAIL", result.failures),
    ):
        for test, tb in entries:
            parts.append(
                f"{'=' * 70}\n"
                f"{label}: {test}\n"
                f"{'-' * 70}\n"
                f"{tb.rstrip()}\n"
            )
    for test in result.unexpectedSuccesses:
        parts.append(
            f"{'=' * 70}\n"
            f"UNEXPECTED SUCCESS: {test}\n"
        )
    return "\n".join(parts)


def _run_module(module_name: str, verbose: bool = False) -> tuple[str, int, int, int, int, int, str, float]:
    t0 = time.perf_counter()
    loader = unittest.defaultTestLoader
    suite = loader.loadTestsFromName(module_name)
    buf = io.StringIO()
    runner = unittest.TextTestRunner(stream=buf, verbosity=2 if verbose else 0)
    result = runner.run(suite)
    elapsed = time.perf_counter() - t0
    err_text = _format_errors(result)
    return (
        module_name,
        result.testsRun,
        len(result.skipped),
        len(result.failures),
        len(result.errors),
        len(result.unexpectedSuccesses),
        err_text,
        elapsed,
    )


def discover_module_names(tests_dir: Path, pattern: str = "test_*.py") -> list[str]:
    names = [p.stem for p in tests_dir.glob(pattern) if p.is_file()]
    # Schedule known heavy modules first, then remaining modules deterministically.
    names.sort(key=lambda name: (_HEAVY_RANK.get(name, len(_HEAVY_RANK)), name))
    return names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run unittest modules in parallel using stdlib.")
    parser.add_argument("--jobs", type=int, default=0, help="Worker count (0 = auto <= 4, or LM_TEST_JOBS).")
    parser.add_argument(
        "--tests-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "tests",
        help="Directory containing test_*.py modules.",
    )
    parser.add_argument("--pattern", default="test_*.py", help="Glob pattern for test modules.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print per-module timing.")
    args = parser.parse_args(argv)

    tests_dir = args.tests_dir.resolve()
    root = tests_dir.parent
    jobs = resolve_jobs(args.jobs)
    modules = discover_module_names(tests_dir, args.pattern)
    if not modules:
        sys.stderr.write(f"No test modules matching {args.pattern!r} in {tests_dir}\n")
        return 1

    os.environ["PYTHONUTF8"] = "1"
    start = time.perf_counter()
    results: list[tuple[str, int, int, int, int, int, str, float]] = []

    if jobs == 1 or len(modules) == 1:
        _configure_sys_path(root, tests_dir)
        for mod in modules:
            results.append(_run_module(mod, verbose=args.verbose))
    else:
        parallel_modules = [m for m in modules if m not in _SERIAL_ISOLATED_MODULES]
        serial_modules = sorted(m for m in modules if m in _SERIAL_ISOLATED_MODULES)
        if parallel_modules:
            max_workers = min(jobs, len(parallel_modules))
            with concurrent.futures.ProcessPoolExecutor(
                max_workers=max_workers,
                initializer=_init_worker,
                initargs=(str(root), str(tests_dir)),
            ) as pool:
                futures = [pool.submit(_run_module, mod, args.verbose) for mod in parallel_modules]
                for fut in concurrent.futures.as_completed(futures):
                    results.append(fut.result())
        if serial_modules:
            _configure_sys_path(root, tests_dir)
            for mod in serial_modules:
                results.append(_run_module(mod, verbose=args.verbose))

    elapsed_total = time.perf_counter() - start
    total_run = sum(r[1] for r in results)
    total_skipped = sum(r[2] for r in results)
    total_failures = sum(r[3] for r in results)
    total_errors = sum(r[4] for r in results)
    total_unexpected = sum(r[5] for r in results)

    if args.verbose:
        for mod, cnt, skip, fail, err, unexp, _, mod_s in sorted(results, key=lambda r: -r[7]):
            status = "FAIL" if (fail or err or unexp) else "OK"
            sys.stderr.write(f"  {mod_s:6.2f}s  {status:4s}  {mod} (tests={cnt}, skip={skip})\n")

    error_blocks = [r[6] for r in sorted(results, key=lambda r: r[0]) if r[6]]
    if error_blocks:
        sys.stderr.write("\n".join(error_blocks))
        if not error_blocks[-1].endswith("\n"):
            sys.stderr.write("\n")

    sys.stderr.write("-" * 70 + "\n")
    noun = "test" if total_run == 1 else "tests"
    sys.stderr.write(f"Ran {total_run} {noun} in {elapsed_total:.3f}s\n\n")

    failed = total_failures > 0 or total_errors > 0 or total_unexpected > 0 or total_run == 0
    details: list[str] = []
    if total_failures:
        details.append(f"failures={total_failures}")
    if total_errors:
        details.append(f"errors={total_errors}")
    if total_unexpected:
        details.append(f"unexpected successes={total_unexpected}")
    if total_skipped:
        details.append(f"skipped={total_skipped}")

    if failed:
        suffix = f" ({', '.join(details)})" if details else ""
        sys.stderr.write(f"FAILED{suffix}\n")
        return 1

    suffix = f" ({', '.join(details)})" if details else ""
    sys.stderr.write(f"OK{suffix}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
