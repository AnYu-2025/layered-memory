"""Atomic StudyLedger writes and detection of torn two-file snapshots."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4

from layered_memory.service import MemoryService


PAIR_TABLE = "memory_pair_state"


class PairMismatch(ValueError):
    """The files cannot be shown to represent the same paired commit."""


def generation(db: sqlite3.Connection, schema: str = "main") -> str | None:
    """Read a paired commit ID. Both databases can predate the marker."""
    if schema not in ("main", "study"):
        raise ValueError("Unexpected database name")
    table = db.execute(
        f"SELECT type FROM {schema}.sqlite_master WHERE name = ? COLLATE NOCASE", (PAIR_TABLE,)
    ).fetchone()
    if table is None:
        return None
    if table[0] != "table":
        raise PairMismatch("Invalid StudyLedger transaction marker")
    rows = db.execute(f"SELECT slot, generation FROM {schema}.{PAIR_TABLE} LIMIT 2").fetchall()
    if len(rows) != 1 or rows[0][0] != 1:
        raise PairMismatch("Invalid StudyLedger transaction marker")
    value = rows[0][1]
    if not isinstance(value, str) or len(value) != 32 or any(c not in "0123456789abcdef" for c in value):
        raise PairMismatch("Invalid StudyLedger transaction marker")
    return value


def check_pair(primary: str | None, sidecar: str | None) -> None:
    if primary != sidecar:
        raise PairMismatch(
            "StudyLedger and primary database commits do not match. "
            "Check the sidecar path or restore both files from the same backup."
        )


def _mark_pair(db: sqlite3.Connection) -> None:
    # A fresh ID (rather than a counter) distinguishes divergent copies with
    # the same number of writes, including branches restored from one archive.
    token = uuid4().hex
    for schema in ("main", "study"):
        db.execute(
            f"CREATE TABLE IF NOT EXISTS {schema}.{PAIR_TABLE} ("
            "slot INTEGER PRIMARY KEY CHECK (slot = 1), generation TEXT NOT NULL)"
        )
        db.execute(
            f"INSERT INTO {schema}.{PAIR_TABLE} (slot, generation) VALUES (1, ?) "
            "ON CONFLICT(slot) DO UPDATE SET generation = excluded.generation",
            (token,),
        )
        if generation(db, schema) != token:
            raise PairMismatch("Could not persist StudyLedger transaction marker")


def _attach(db: sqlite3.Connection, path: Path) -> None:
    # An outer service.atomic() can contain several operations. An
    # attachment lives until that connection closes, across savepoints.
    attached = {row[1]: row[2] for row in db.execute("PRAGMA database_list")}
    if "study" not in attached:
        db.execute("ATTACH DATABASE ? AS study", (str(path),))
    elif not path.samefile(attached["study"]):
        raise PairMismatch("Cannot switch StudyLedger files within a transaction")


@contextmanager
def paired_transaction(
    svc: MemoryService, sidecar_path: str | Path,
) -> Iterator[tuple[MemoryService, sqlite3.Connection]]:
    """Join the sidecar to the service transaction, always locking primary first.

    SQLite commits attached rollback-journal files via a super-journal. In
    WAL mode crash atomicity is per file. Update both generation markers in
    the same transaction to detect a torn commit before a backup or next write.
    """
    path = Path(sidecar_path).resolve(strict=True)
    if not path.is_file() or path.samefile(svc.path):
        raise ValueError("StudyLedger needs a separate sidecar database")
    with svc.atomic() as tx:
        db = tx._bound_db
        if db is None:
            raise RuntimeError("Missing service transaction")
        _attach(db, path)
        # ATTACH follows BEGIN IMMEDIATE, so explicitly acquire the sidecar
        # write reservation before the first read. All supported sidecars
        # include the glossary, even when there are no cards.
        db.execute("UPDATE study.study_terms SET id = id WHERE 0")
        primary = generation(db)
        check_pair(primary, generation(db, "study"))
        if primary is None and db.execute(
            "SELECT 1 FROM study.sqlite_master WHERE type='table' AND name='study_cards'"
        ).fetchone():
            orphan = db.execute(
                """SELECT 1 FROM study.study_cards AS c
                   LEFT JOIN main.memories AS m ON m.id = c.memory_id AND m.owner = c.owner
                   WHERE m.id IS NULL LIMIT 1"""
            ).fetchone()
            if orphan:
                raise PairMismatch("StudyLedger cards do not match the primary database")
        before = db.total_changes
        yield tx, db
        if not db.in_transaction:
            raise RuntimeError("StudyLedger transaction was aborted")
        if db.total_changes != before:
            _mark_pair(db)


@contextmanager
def paired_reader(svc: MemoryService, sidecar_path: str | Path) -> Iterator[sqlite3.Connection]:
    """Pin both read snapshots at matching generations, including in WAL mode."""
    if svc._bound_db is not None:
        # Reuse a pending write transaction, so reads see pending changes.
        with svc._transaction() as db:
            _attach(db, Path(sidecar_path).resolve(strict=True))
            check_pair(generation(db), generation(db, "study"))
            yield db
        return
    if svc._closed:
        raise RuntimeError("transaction handle has expired")
    uri = Path(svc.path).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=10)) as reader:
        reader.row_factory = sqlite3.Row
        reader.execute("PRAGMA trusted_schema = OFF")
        reader.execute("PRAGMA query_only = ON")
        sidecar = Path(sidecar_path).resolve(strict=True)
        reader.execute("ATTACH DATABASE ? AS study", (sidecar.as_uri() + "?mode=ro",))
        for attempt in range(3):
            reader.execute("BEGIN")
            try:
                check_pair(generation(reader), generation(reader, "study"))
                break
            except PairMismatch:
                reader.rollback()
                if attempt == 2:
                    raise
                time.sleep(0.02)
        yield reader
