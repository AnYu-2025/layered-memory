# SPDX-License-Identifier: MIT
"""Threaded SQLite DELETE/WAL stress plus a live core-ops benchmark smoke."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from layered_memory import APP_ID, DAY, SCHEMA_VERSION, Access, Draft, MemoryService
from layered_memory.doctor import run_doctor
from layered_memory.grounding import ground_claim


ROOT = Path(__file__).resolve().parents[1]
NOW = 120 * DAY
ALL = frozenset({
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
BUSY_MARKERS = ("database is locked", "database is busy", "sqlite_busy", "sqlite_locked")


def _load_bench():
    spec = importlib.util.spec_from_file_location(
        "bench_core_ops", ROOT / "scripts" / "bench_core_ops.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _is_busy(exc: BaseException) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    return any(marker in text for marker in BUSY_MARKERS)


def _retry(fn: Callable[[], Any], *, attempts: int = 50) -> Any:
    last: BaseException | None = None
    for _ in range(attempts):
        try:
            return fn()
        except sqlite3.OperationalError as exc:
            if not _is_busy(exc):
                raise
            last = exc
            time.sleep(0.01)
    assert last is not None
    raise last


def _set_journal_mode(db_path: Path, mode: str) -> str:
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    try:
        row = conn.execute(f"PRAGMA journal_mode={mode}").fetchone()
        conn.execute("PRAGMA busy_timeout=10000")
        return str(row[0]).lower() if row is not None else ""
    finally:
        conn.close()


def _pragma_snapshot(db_path: Path) -> dict[str, Any]:
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()
        app_id = conn.execute("PRAGMA application_id").fetchone()
        user_version = conn.execute("PRAGMA user_version").fetchone()
        journal = conn.execute("PRAGMA journal_mode").fetchone()
        return {
            "integrity": str(integrity[0]) if integrity is not None else "",
            "application_id": int(app_id[0]) if app_id is not None else -1,
            "user_version": int(user_version[0]) if user_version is not None else -1,
            "journal_mode": str(journal[0]).lower() if journal is not None else "",
        }
    finally:
        conn.close()


class ConcurrencyAndScaleTests(unittest.TestCase):
    def _seed(self, db_path: Path, owner: str) -> None:
        service = MemoryService(str(db_path))
        access = Access(owner, "s", "p", ALL)
        for index in range(4):
            point = service.record_point(
                access,
                f"seed-q-{index}",
                f"seed answer pork rice {index}",
                source_key=f"seed-{index}",
                now=NOW,
            )
            admission = service.consolidate(
                access,
                point,
                Draft(f"seed memory pork rice {index}", f"seed-{index}"),
                admission_score=1,
                now=NOW,
            )
            if admission.memory_id:
                service.confirm_memory(
                    access, admission.memory_id, admission.version, include_summary=True, now=NOW
                )

    def _run_mixed_stress(self, journal_mode: str) -> None:
        started = time.perf_counter()
        tmp = tempfile.TemporaryDirectory(prefix=f"lm-conc-{journal_mode}-")
        self.addCleanup(tmp.cleanup)
        db_path = Path(tmp.name) / "stress.db"
        owner = f"owner-{journal_mode}"
        MemoryService(str(db_path))
        actual_mode = _set_journal_mode(db_path, journal_mode)
        self.assertEqual(actual_mode, journal_mode.lower())
        self._seed(db_path, owner)

        errors: list[str] = []
        lock = threading.Lock()

        def record_error(label: str, exc: BaseException) -> None:
            with lock:
                errors.append(f"{label}: {exc!r}")

        def writer(worker_id: int) -> None:
            try:
                service = MemoryService(str(db_path))
                access = Access(owner, "s", "p", ALL)
                for index in range(6):
                    def _write(i: int = index) -> None:
                        point = service.record_point(
                            access,
                            f"w{worker_id}-q-{i}",
                            f"writer {worker_id} pork rice {i}",
                            source_key=f"w{worker_id}-{i}",
                            now=NOW,
                        )
                        service.consolidate(
                            access,
                            point,
                            Draft(f"writer {worker_id} memory pork rice {i}", f"w{worker_id}-{i}"),
                            admission_score=1,
                            now=NOW,
                        )

                    _retry(_write)
            except Exception as exc:  # pragma: no cover - surfaced via errors list
                record_error(f"writer-{worker_id}", exc)

        def reader(kind: str) -> None:
            try:
                service = MemoryService(str(db_path))
                access = Access(owner, "s", "p", ALL)
                for _ in range(8):
                    def _read() -> None:
                        if kind == "search":
                            service.search(access, "pork rice", limit=10, now=NOW)
                        elif kind == "ground":
                            ground_claim(
                                service,
                                "seed memory pork rice 0",
                                access,
                                now=NOW,
                                include_unconfirmed=True,
                            )
                        elif kind == "preview":
                            service.preview_decay(access, now=NOW + 40 * DAY)
                        else:
                            report = run_doctor(
                                db_path, now=NOW, owner=owner, session="s", project="p"
                            )
                            if report.status == "error":
                                messages = " ".join(check.message for check in report.checks)
                                if any(marker in messages.lower() for marker in BUSY_MARKERS):
                                    raise sqlite3.OperationalError(messages)

                    _retry(_read)
            except Exception as exc:  # pragma: no cover
                record_error(kind, exc)

        threads = [
            threading.Thread(target=writer, args=(1,)),
            threading.Thread(target=writer, args=(2,)),
            threading.Thread(target=reader, args=("search",)),
            threading.Thread(target=reader, args=("ground",)),
            threading.Thread(target=reader, args=("preview",)),
            threading.Thread(target=reader, args=("doctor",)),
        ]
        for thread in threads:
            thread.start()
        join_timeout = 30.0 if sys.platform == "win32" else 15.0
        for thread in threads:
            thread.join(timeout=join_timeout)
        hung = [thread.name or repr(thread) for thread in threads if thread.is_alive()]
        self.assertEqual(hung, [], msg=f"{journal_mode} worker hung: {hung}")

        locked = [item for item in errors if _is_busy(Exception(item)) or "locked" in item.lower()]
        self.assertEqual(locked, [], msg=f"unhandled lock errors: {locked}")
        self.assertEqual(errors, [], msg=f"worker errors: {errors}")

        snap = _pragma_snapshot(db_path)
        self.assertEqual(snap["integrity"], "ok")
        self.assertEqual(snap["application_id"], APP_ID)
        self.assertEqual(snap["application_id"], 0x4D454D33)
        self.assertEqual(snap["user_version"], SCHEMA_VERSION)
        self.assertEqual(snap["user_version"], 4)
        self.assertEqual(snap["journal_mode"], journal_mode.lower())
        elapsed = time.perf_counter() - started
        max_elapsed = 20.0 if sys.platform == "win32" else 8.0
        self.assertLess(elapsed, max_elapsed, msg=f"{journal_mode} stress took {elapsed:.3f}s")

    def test_concurrent_mixed_ops_delete_journal(self) -> None:
        self._run_mixed_stress("DELETE")

    def test_concurrent_mixed_ops_wal_journal(self) -> None:
        self._run_mixed_stress("WAL")

    def test_bench_core_ops_smoke_json_and_markdown(self) -> None:
        bench = _load_bench()
        report = bench.run_benchmark((8,))
        self.assertEqual(report["counts"], [8])
        self.assertIn("LIVE MEASUREMENTS ONLY", report["honesty"])
        row = report["results"][0]
        self.assertEqual(row["count"], 8)
        self.assertGreaterEqual(row["memory_ids"], 1)
        self.assertGreater(row["db_bytes"], 0)
        for op in bench.OPS:
            stats = row["ops"][op]
            self.assertGreaterEqual(stats["n"], 1)
            for key in ("p50_ms", "p95_ms", "min_ms", "max_ms"):
                value = stats[key]
                self.assertIsInstance(value, float)
                self.assertGreaterEqual(value, 0.0)
            self.assertGreaterEqual(stats["p95_ms"], stats["p50_ms"])

        markdown = bench.format_markdown(report)
        self.assertIn("| count | op | n | p50_ms | p95_ms |", markdown)
        self.assertIn("`record_point`", markdown)
        self.assertIn("`ground_claim`", markdown)
        encoded = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("TODO_REPLACE", encoded)
        self.assertEqual(bench.parse_counts("100,500"), (100, 500))
        with self.assertRaises(ValueError):
            bench.parse_counts("0,100")


if __name__ == "__main__":
    unittest.main()
