# SPDX-License-Identifier: MIT
"""Multi-process SQLite contention, WAL recovery, and JSONL replay stress."""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from io import StringIO
from pathlib import Path

from layered_memory import DAY, Access, Draft, MemoryService
from layered_memory.batch import import_jsonl, import_report
from layered_memory.doctor import run_doctor
from layered_memory.study_guardrail import StudyLedgerService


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
NOW = 120 * DAY
BUSY_MARKERS = ("database is locked", "database is busy", "SQLITE_BUSY", "SQLITE_LOCKED")


def stress_scale() -> int:
    raw = os.environ.get("LAYERED_MEMORY_STRESS_SCALE", "1").strip() or "1"
    try:
        value = int(raw)
    except ValueError:
        value = 1
    return max(1, min(value, 32))


def _is_busy(exc: BaseException) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    return any(marker.lower() in text for marker in BUSY_MARKERS)


def writer_worker(db_path: str, owner: str, start: int, count: int, now: float, queue) -> None:
    errors: list[str] = []
    created: list[str] = []
    try:
        service = MemoryService(db_path)
        access = Access(owner, "s", "p", ALL)
        for index in range(start, start + count):
            try:
                point = service.record_point(
                    access,
                    f"q{index}",
                    f"a{index}",
                    source_key=f"{owner}-{index}",
                    now=now,
                )
                admission = service.consolidate(
                    access,
                    point,
                    Draft(f"stress-token-{owner}-{index}", f"{owner}-{index}"),
                    admission_score=1,
                    now=now,
                )
                if admission.memory_id:
                    created.append(admission.memory_id)
            except Exception as exc:  # pragma: no cover - reported to parent
                errors.append(f"write:{'busy:' if _is_busy(exc) else ''}{exc!r}")
    except Exception as exc:  # pragma: no cover
        errors.append(f"writer-setup:{exc!r}")
    queue.put({"role": "writer", "created": created, "errors": errors})


def study_writer_worker(db_path: str, owner: str, start: int, count: int, now: float, queue) -> None:
    errors: list[str] = []
    created: list[str] = []
    try:
        service = MemoryService(db_path)
        ledger = StudyLedgerService(service)
        access = Access(owner, "s", "CS-STRESS", ALL)
        for index in range(start, start + count):
            try:
                result = ledger.capture_note(
                    access,
                    question=f"study-q-{index}",
                    raw_transcript=f"study-body-{index}",
                    source_key=f"study-{owner}-{index}",
                    summary=f"study-token-{owner}-{index}",
                    canonical_key=f"study-{owner}-{index}",
                    now=now,
                )
                memory_id = result.get("memory_id") or result.get("card", {}).get("memory_id")
                if memory_id:
                    created.append(str(memory_id))
            except Exception as exc:  # pragma: no cover
                errors.append(f"study:{'busy:' if _is_busy(exc) else ''}{exc!r}")
    except Exception as exc:  # pragma: no cover
        errors.append(f"study-setup:{exc!r}")
    queue.put({"role": "study", "created": created, "errors": errors})


def reader_worker(db_path: str, owner: str, loops: int, now: float, queue) -> None:
    errors: list[str] = []
    reads = 0
    try:
        service = MemoryService(db_path)
        access = Access(owner, "s", "p", ALL)
        for index in range(loops):
            try:
                hits = service.search(access, f"stress-token-{owner}", limit=10, now=now).hits
                if hits:
                    service.get_memory(access, hits[0].memory_id, now=now)
                reads += 1
            except Exception as exc:  # pragma: no cover
                errors.append(f"read:{'busy:' if _is_busy(exc) else ''}{exc!r}")
    except Exception as exc:  # pragma: no cover
        errors.append(f"reader-setup:{exc!r}")
    queue.put({"role": "reader", "reads": reads, "errors": errors})


def preview_worker(db_path: str, owner: str, loops: int, now: float, queue) -> None:
    errors: list[str] = []
    previews = 0
    try:
        service = MemoryService(db_path)
        access = Access(owner, "s", "p", ALL)
        for _ in range(loops):
            try:
                service.preview_decay(access, now=now)
                previews += 1
            except Exception as exc:  # pragma: no cover
                errors.append(f"preview:{'busy:' if _is_busy(exc) else ''}{exc!r}")
    except Exception as exc:  # pragma: no cover
        errors.append(f"preview-setup:{exc!r}")
    queue.put({"role": "preview", "previews": previews, "errors": errors})


def doctor_worker(db_path: str, owner: str, loops: int, now: float, queue) -> None:
    errors: list[str] = []
    probes = 0
    try:
        for _ in range(loops):
            try:
                report = run_doctor(db_path, now=now, owner=owner, session="s", project="p")
                if report.status == "error":
                    # Transient lock/open races are reported rather than raised.
                    messages = " ".join(check.message for check in report.checks)
                    if any(marker.lower() in messages.lower() for marker in BUSY_MARKERS):
                        errors.append(f"doctor-busy:{messages}")
                probes += 1
            except Exception as exc:  # pragma: no cover
                errors.append(f"doctor:{'busy:' if _is_busy(exc) else ''}{exc!r}")
    except Exception as exc:  # pragma: no cover
        errors.append(f"doctor-setup:{exc!r}")
    queue.put({"role": "doctor", "probes": probes, "errors": errors})


def reopen_worker(db_path: str, owner: str, loops: int, now: float, queue) -> None:
    errors: list[str] = []
    opens = 0
    try:
        access = Access(owner, "s", "p", ALL)
        for _ in range(loops):
            try:
                service = MemoryService(db_path)
                service.search(access, "stress-token", limit=5, now=now)
                opens += 1
            except Exception as exc:  # pragma: no cover
                errors.append(f"reopen:{'busy:' if _is_busy(exc) else ''}{exc!r}")
    except Exception as exc:  # pragma: no cover
        errors.append(f"reopen-setup:{exc!r}")
    queue.put({"role": "reopen", "opens": opens, "errors": errors})


def wal_crash_writer(db_path: str, now: float) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.close()
    service = MemoryService(db_path)
    access = Access("crash", "s", "p", ALL)
    point = service.record_point(
        access, "crash-q", "crash-body", source_key="crash-1", now=now
    )
    service.consolidate(
        access,
        point,
        Draft("crash recovered wal summary", "crash-1"),
        admission_score=1,
        now=now,
    )
    os._exit(0)


def _spawn_context():
    return mp.get_context("spawn")


def _collect(queue, expected: int, timeout: float) -> list[dict]:
    rows = []
    deadline = time.time() + timeout
    while len(rows) < expected:
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        try:
            rows.append(queue.get(timeout=remaining))
        except Exception:
            break
    return rows


class MultiProcessStressTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-stress-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "stress.db"
        MemoryService(self.db)
        self.scale = stress_scale()

    def _assert_healthy(self) -> None:
        conn = sqlite3.connect(self.db)
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()
            self.assertEqual(integrity, ("ok",))
        finally:
            conn.close()
        report = run_doctor(self.db, deep=True, now=NOW, owner="w0", session="s", project="p")
        self.assertEqual(report.status, "ok", report.to_dict())

    def test_mixed_multiprocess_store_recall_preview_doctor(self) -> None:
        ctx = _spawn_context()
        queue = ctx.Queue()
        writers = 3
        per_writer = 6 * self.scale
        loops = 12 * self.scale
        processes = []
        for index in range(writers):
            processes.append(
                ctx.Process(
                    target=writer_worker,
                    args=(str(self.db), f"w{index}", index * per_writer, per_writer, NOW, queue),
                )
            )
        processes.append(
            ctx.Process(
                target=study_writer_worker,
                args=(str(self.db), "study", 0, 4 * self.scale, NOW, queue),
            )
        )
        processes.append(
            ctx.Process(target=reader_worker, args=(str(self.db), "w0", loops, NOW, queue))
        )
        processes.append(
            ctx.Process(target=preview_worker, args=(str(self.db), "w0", loops, NOW, queue))
        )
        processes.append(
            ctx.Process(target=doctor_worker, args=(str(self.db), "w0", max(4, loops // 2), NOW, queue))
        )
        processes.append(
            ctx.Process(target=reopen_worker, args=(str(self.db), "w0", max(4, loops // 2), NOW, queue))
        )
        for proc in processes:
            proc.start()
        for proc in processes:
            proc.join(30 * self.scale)
            self.assertFalse(proc.is_alive(), "stress worker hung")
            self.assertEqual(proc.exitcode, 0)

        rows = _collect(queue, len(processes), timeout=5)
        self.assertEqual(len(rows), len(processes), rows)
        errors = [err for row in rows for err in row.get("errors", [])]
        self.assertEqual(errors, [])

        created = [mid for row in rows if row["role"] == "writer" for mid in row["created"]]
        self.assertEqual(len(created), writers * per_writer)
        self.assertEqual(len(set(created)), len(created))

        conn = sqlite3.connect(self.db)
        try:
            stored = conn.execute(
                "SELECT COUNT(*) FROM memories WHERE owner LIKE 'w%'"
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(stored, writers * per_writer)

        access = Access("w0", "s", "p", ALL)
        service = MemoryService(self.db)
        hits = service.search(access, "stress-token-w0-0", now=NOW).hits
        self.assertTrue(hits)
        self.assertIsNotNone(service.get_memory(access, hits[0].memory_id, now=NOW))
        self._assert_healthy()

    def test_stale_wal_snapshot_recovers_committed_writes(self) -> None:
        wal_db = Path(self.temp.name) / "wal.db"
        MemoryService(wal_db)
        keeper = sqlite3.connect(wal_db, isolation_level=None)
        keeper.execute("PRAGMA journal_mode=WAL")
        keeper.execute("PRAGMA wal_autocheckpoint=0")
        # Hold a read snapshot so SQLite cannot checkpoint away the WAL file.
        keeper.execute("BEGIN")
        keeper.execute("SELECT COUNT(*) FROM memories").fetchone()
        try:
            service = MemoryService(wal_db)
            access = Access("u", "s", "p", ALL)
            point = service.record_point(
                access, "wal-q", "wal-body", source_key="wal-1", now=NOW
            )
            admission = service.consolidate(
                access,
                point,
                Draft("stale wal checkpoint summary", "wal-1"),
                admission_score=1,
                now=NOW,
            )
            wal_path = Path(str(wal_db) + "-wal")
            self.assertTrue(wal_path.exists())
            self.assertGreater(wal_path.stat().st_size, 0)
            snap = Path(self.temp.name) / "snap.db"
            shutil.copy2(wal_db, snap)
            shutil.copy2(wal_path, Path(str(snap) + "-wal"))
            shm = Path(str(wal_db) + "-shm")
            if shm.exists():
                shutil.copy2(shm, Path(str(snap) + "-shm"))
        finally:
            keeper.close()

        recovered = MemoryService(snap)
        access = Access("u", "s", "p", ALL)
        hit = recovered.get_memory(access, admission.memory_id, now=NOW)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.summary, "stale wal checkpoint summary")
        conn = sqlite3.connect(snap)
        try:
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone(), ("ok",))
        finally:
            conn.close()
        self.assertEqual(run_doctor(snap, now=NOW, owner="u").status, "ok")

    def test_abrupt_wal_writer_exit_recovers(self) -> None:
        wal_db = Path(self.temp.name) / "crash.db"
        MemoryService(wal_db)
        ctx = _spawn_context()
        proc = ctx.Process(target=wal_crash_writer, args=(str(wal_db), NOW))
        proc.start()
        proc.join(15)
        self.assertFalse(proc.is_alive())
        self.assertEqual(proc.exitcode, 0)
        service = MemoryService(wal_db)
        access = Access("crash", "s", "p", ALL)
        hits = service.search(access, "crash recovered wal summary", now=NOW).hits
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].summary, "crash recovered wal summary")
        conn = sqlite3.connect(wal_db)
        try:
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone(), ("ok",))
        finally:
            conn.close()
        self.assertEqual(run_doctor(wal_db, now=NOW, owner="crash").status, "ok")

    def test_truncated_jsonl_atomic_rolls_back_and_incremental_keeps_complete_rows(self) -> None:
        access = Access("u", "s", "p", ALL)
        complete = {
            "op": "record",
            "source_key": "jsonl-1",
            "question": "q",
            "answer": "a",
            "summary": "complete jsonl summary",
        }
        truncated = '{"op":"record","source_key":"jsonl-2","question":"q"'

        atomic_db = Path(self.temp.name) / "atomic.db"
        atomic_svc = MemoryService(atomic_db)
        atomic_results = import_jsonl(
            atomic_svc,
            access,
            StringIO(json.dumps(complete) + "\n" + truncated),
            now=NOW,
            atomic=True,
        )
        atomic_summary = import_report(atomic_results, atomic=True, dry_run=False)
        self.assertTrue(atomic_summary["rolled_back"])
        self.assertEqual(atomic_summary["applied"], 0)
        self.assertEqual(atomic_svc.search(access, "complete jsonl summary", now=NOW).hits, ())
        self.assertEqual(run_doctor(atomic_db, now=NOW, owner="u").status, "ok")

        incr_db = Path(self.temp.name) / "incr.db"
        incr_svc = MemoryService(incr_db)
        incr_results = import_jsonl(
            incr_svc,
            access,
            StringIO(json.dumps(complete) + "\n" + truncated),
            now=NOW,
            atomic=False,
            stop_on_error=True,
        )
        self.assertTrue(any("error" in row for row in incr_results))
        hits = incr_svc.search(access, "complete jsonl summary", now=NOW).hits
        self.assertEqual(len(hits), 1)
        self.assertEqual(run_doctor(incr_db, now=NOW, owner="u").status, "ok")
        conn = sqlite3.connect(incr_db)
        try:
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone(), ("ok",))
        finally:
            conn.close()
