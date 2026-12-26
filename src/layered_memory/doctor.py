"""Read-only SQLite health and diagnostics for layered-memory.

Reports structural metadata, sizes, and privacy-safe aggregates only.
Memory text, field values, StudyLedger reflection, locked fields, and
credentials never appear in a doctor report.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from layered_memory import (
    APP_ID,
    DAY,
    SCHEMA,
    SCHEMA_VERSION,
    Access,
    MemoryService,
    __version__,
    stamp,
)
from layered_memory.audit import AUDIT_INDEXES, AUDIT_TABLE, verify_chain
from layered_memory.graph import GRAPH_INDEXES, GRAPH_TABLE, inspect_graph_counts
from layered_memory.staging import PROPOSALS_INDEXES, PROPOSALS_TABLE, inspect_proposal_counts
from layered_memory.watch import WATCHES_INDEXES, WATCHES_TABLE, inspect_watch_counts
from layered_memory.study_glossary import _GLOSSARY_SCHEMA, default_sidecar_path
from layered_memory.study_guardrail import _STUDY_SCHEMA
from layered_memory.study_transaction import PAIR_TABLE, PairMismatch, check_pair, generation


DEFAULT_WAL_WARN_BYTES = 32 * 1024 * 1024
_STATUS_RANK = {"ok": 0, "warn": 1, "error": 2}
_CREATE_TABLE_RE = re.compile(
    r"CREATE TABLE(?:\s+IF NOT EXISTS)?\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_CREATE_INDEX_RE = re.compile(
    r"CREATE(?:\s+UNIQUE)?\s+INDEX(?:\s+IF NOT EXISTS)?\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RETENTION_BANDS = (
    ("lt_30d", 0, 30),
    ("d30_45", 30, 45),
    ("d45_60", 45, 60),
    ("d60_75", 60, 75),
    ("d75_90", 75, 90),
    ("ge_90d", 90, None),
)


def _schema_objects(sql: str) -> tuple[frozenset[str], frozenset[str]]:
    tables = frozenset(_CREATE_TABLE_RE.findall(sql))
    indexes = frozenset(_CREATE_INDEX_RE.findall(sql))
    return tables, indexes


EXPECTED_TABLES, EXPECTED_INDEXES = _schema_objects(SCHEMA)
EXPECTED_STUDY_TABLES, EXPECTED_STUDY_INDEXES = _schema_objects(
    _STUDY_SCHEMA + "\n" + _GLOSSARY_SCHEMA
)


@dataclass
class CheckResult:
    name: str
    status: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class DoctorReport:
    status: str
    deep: bool
    package_version: str
    schema_version: int
    generated_at: float
    summary: dict[str, int]
    checks: list[CheckResult]
    sqlite: dict[str, Any]
    schema: dict[str, Any]
    files: dict[str, Any]
    backlog: dict[str, Any]
    db_name: str

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        return payload


def _worst(statuses: Iterable[str]) -> str:
    worst = "ok"
    for status in statuses:
        if _STATUS_RANK.get(status, 2) > _STATUS_RANK[worst]:
            worst = status if status in _STATUS_RANK else "error"
    return worst


def _check(
    name: str,
    status: str,
    message: str,
    **details: Any,
) -> CheckResult:
    return CheckResult(name=name, status=status, message=message, details=details)


def _file_size(path: Path) -> int | None:
    try:
        if path.is_file():
            return path.stat().st_size
    except OSError:
        return None
    return None


def _sidecar_paths(db_path: Path) -> dict[str, Path]:
    return {
        "wal": Path(str(db_path) + "-wal"),
        "shm": Path(str(db_path) + "-shm"),
        "journal": Path(str(db_path) + "-journal"),
    }


def _connect_readonly(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA trusted_schema = OFF")
    db.execute("PRAGMA query_only = ON")
    return db


def _pragma_scalar(db: sqlite3.Connection, name: str) -> Any:
    row = db.execute(f"PRAGMA {name}").fetchone()
    if row is None:
        return None
    return row[0]


def _safe_ident(name: str) -> str:
    if not _SAFE_IDENT_RE.fullmatch(name):
        raise ValueError(f"unsafe identifier: {name!r}")
    return name


def _table_names(db: sqlite3.Connection) -> set[str]:
    rows = db.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {str(row[0]) for row in rows}


def _index_names(db: sqlite3.Connection) -> set[str]:
    rows = db.execute(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {str(row[0]) for row in rows}


def _column_names(db: sqlite3.Connection, table: str) -> set[str]:
    ident = _safe_ident(table)
    return {str(row[1]) for row in db.execute(f"PRAGMA table_info({ident})")}


def _count(db: sqlite3.Connection, sql: str, params: tuple[Any, ...] = ()) -> int:
    row = db.execute(sql, params).fetchone()
    return int(row[0]) if row is not None else 0


def _integrity_rows(db: sqlite3.Connection, *, deep: bool) -> list[str]:
    pragma = "integrity_check" if deep else "quick_check"
    rows = db.execute(f"PRAGMA {pragma}").fetchall()
    return [str(row[0]) for row in rows]


def _owner_clause(owner: str | None) -> tuple[str, tuple[Any, ...]]:
    if owner is None:
        return "", ()
    return " WHERE owner = ?", (owner,)


def _ticket_counts(service: MemoryService | None) -> dict[str, Any]:
    if service is None:
        return {"available": False, "open": 0, "expired": 0, "total": 0}
    tickets = getattr(service, "_tickets", None)
    lock = getattr(service, "_ticket_lock", None)
    if not isinstance(tickets, dict):
        return {"available": False, "open": 0, "expired": 0, "total": 0}
    now = time.monotonic()

    def _snapshot() -> dict[str, Any]:
        open_count = 0
        expired_count = 0
        for ticket in tickets.values():
            deadline = getattr(ticket, "deadline", None)
            if isinstance(deadline, (int, float)) and deadline > now:
                open_count += 1
            else:
                expired_count += 1
        return {
            "available": True,
            "open": open_count,
            "expired": expired_count,
            "total": open_count + expired_count,
        }

    if lock is not None:
        with lock:
            return _snapshot()
    return _snapshot()


def _preview_counts(
    db_path: Path,
    *,
    owner: str,
    session: str | None,
    project: str | None,
    now: float,
) -> dict[str, Any]:
    reader = MemoryService(str(db_path), read_only=True)
    access = Access(
        owner,
        session or "_doctor",
        project,
        frozenset({"memory:decay_owner"}),
    )
    preview = reader.preview_decay(access, now=now)
    return {
        "available": True,
        "action_count": int(preview["action_count"]),
        "memory_count": int(preview["memory_count"]),
        "point_count": int(preview["point_count"]),
        "stage_count": int(preview["stage_count"]),
    }


def _empty_report(
    *,
    deep: bool,
    now: float,
    db_name: str,
    checks: list[CheckResult],
    files: dict[str, Any] | None = None,
) -> DoctorReport:
    status = _worst(check.status for check in checks) if checks else "error"
    summary = {
        "ok": sum(1 for check in checks if check.status == "ok"),
        "warn": sum(1 for check in checks if check.status == "warn"),
        "error": sum(1 for check in checks if check.status == "error"),
        "checks": len(checks),
    }
    return DoctorReport(
        status=status,
        deep=deep,
        package_version=__version__,
        schema_version=SCHEMA_VERSION,
        generated_at=now,
        summary=summary,
        checks=checks,
        sqlite={},
        schema={},
        files=files or {},
        backlog={},
        db_name=db_name,
    )


def _inspect_study_sidecar(
    db_path: Path,
    primary: sqlite3.Connection,
    checks: list[CheckResult],
    files: dict[str, Any],
) -> dict[str, Any]:
    sidecar = default_sidecar_path(db_path)
    info: dict[str, Any] = {
        "present": sidecar.is_file(),
        "name": sidecar.name,
        "bytes": _file_size(sidecar),
    }
    sidecars = _sidecar_paths(sidecar)
    info["wal_bytes"] = _file_size(sidecars["wal"])
    info["shm_bytes"] = _file_size(sidecars["shm"])
    files["study_sidecar"] = info

    orphan_wal = sidecars["wal"].is_file() and not sidecar.is_file()
    orphan_shm = sidecars["shm"].is_file() and not sidecar.is_file()
    if orphan_wal or orphan_shm:
        checks.append(_check(
            "study.sidecar_orphans",
            "warn",
            "StudyLedger sidecar WAL/SHM exists without the sidecar database",
            wal=orphan_wal,
            shm=orphan_shm,
        ))
    elif not sidecar.is_file():
        paired = PAIR_TABLE in _table_names(primary)
        checks.append(_check(
            "study.sidecar",
            "warn" if paired else "ok",
            "Paired StudyLedger file absent at default path. Check the configured sidecar."
            if paired else "StudyLedger sidecar is absent",
            present=False,
        ))
        return info

    if sidecars["shm"].is_file() and not sidecars["wal"].is_file():
        checks.append(_check(
            "study.sidecar_shm",
            "warn",
            "StudyLedger sidecar SHM exists without a WAL file",
        ))

    try:
        study_db = _connect_readonly(sidecar)
    except (OSError, sqlite3.Error) as exc:
        checks.append(_check(
            "study.sidecar_open",
            "error",
            f"StudyLedger sidecar is unreadable: {type(exc).__name__}",
        ))
        return info

    try:
        tables = _table_names(study_db)
        indexes = _index_names(study_db)
        missing_tables = sorted(EXPECTED_STUDY_TABLES - tables)
        missing_indexes = sorted(EXPECTED_STUDY_INDEXES - indexes)
        extra_tables = sorted(tables - EXPECTED_STUDY_TABLES - {PAIR_TABLE})
        # The handles are read-only and in autocommit mode. A concurrent
        # writer may commit between reads, so retry before reporting a split.
        for attempt in range(3):
            try:
                marker = generation(primary)
                check_pair(marker, generation(study_db))
            except (PairMismatch, sqlite3.Error):
                if attempt < 2:
                    time.sleep(0.02)
                    continue
                checks.append(_check(
                    "study.pair", "error",
                    "Unexpected StudyLedger commit markers. Check the pair or restore a verified backup.",
                ))
            else:
                checks.append(_check(
                    "study.pair", "ok",
                    "StudyLedger commit markers match" if marker else "No paired commit recorded yet",
                    tracked=marker is not None,
                ))
            break
        info["tables"] = sorted(tables)
        info["missing_tables"] = missing_tables
        info["missing_indexes"] = missing_indexes
        info["card_count"] = (
            _count(study_db, "SELECT COUNT(*) FROM study_cards")
            if "study_cards" in tables
            else None
        )
        info["term_count"] = (
            _count(study_db, "SELECT COUNT(*) FROM study_terms")
            if "study_terms" in tables
            else None
        )
        if missing_tables:
            checks.append(_check(
                "study.sidecar_schema",
                "warn",
                "StudyLedger sidecar is missing expected tables",
                missing_tables=missing_tables,
            ))
        elif missing_indexes:
            checks.append(_check(
                "study.sidecar_indexes",
                "warn",
                "StudyLedger sidecar is missing expected indexes",
                missing_indexes=missing_indexes,
            ))
        else:
            checks.append(_check(
                "study.sidecar_schema",
                "ok",
                "StudyLedger sidecar schema looks complete",
                extra_tables=extra_tables,
                card_count=info["card_count"],
                term_count=info["term_count"],
            ))
        integrity = _integrity_rows(study_db, deep=False)
        if integrity == ["ok"]:
            checks.append(_check(
                "study.sidecar_integrity",
                "ok",
                "StudyLedger sidecar quick_check ok",
            ))
        else:
            checks.append(_check(
                "study.sidecar_integrity",
                "error",
                "StudyLedger sidecar failed quick_check",
                result_count=len(integrity),
            ))
    except sqlite3.Error as exc:
        checks.append(_check(
            "study.sidecar_inspect",
            "error",
            f"StudyLedger sidecar inspection failed: {type(exc).__name__}",
        ))
    finally:
        study_db.close()
    return info


def run_doctor(
    db_path: str | Path,
    *,
    deep: bool = False,
    now: float | None = None,
    owner: str | None = None,
    session: str | None = None,
    project: str | None = None,
    wal_warn_bytes: int = DEFAULT_WAL_WARN_BYTES,
    service: MemoryService | None = None,
) -> DoctorReport:
    """Return a privacy-safe, read-only health report for ``db_path``."""
    at = stamp(now)
    path = Path(db_path)
    db_name = path.name
    checks: list[CheckResult] = []
    files: dict[str, Any] = {
        "db_bytes": _file_size(path),
        "wal_bytes": _file_size(Path(str(path) + "-wal")),
        "shm_bytes": _file_size(Path(str(path) + "-shm")),
        "journal_bytes": _file_size(Path(str(path) + "-journal")),
        "wal_warn_bytes": int(wal_warn_bytes),
    }

    if not path.exists():
        checks.append(_check(
            "database.present",
            "error",
            "database file not found",
        ))
        return _empty_report(deep=deep, now=at, db_name=db_name, checks=checks, files=files)
    if not path.is_file():
        checks.append(_check(
            "database.present",
            "error",
            "database path is not a regular file",
        ))
        return _empty_report(deep=deep, now=at, db_name=db_name, checks=checks, files=files)

    checks.append(_check("database.present", "ok", "database file is present"))

    try:
        db = _connect_readonly(path)
    except (OSError, sqlite3.Error) as exc:
        checks.append(_check(
            "database.open",
            "error",
            f"cannot open database read-only: {type(exc).__name__}",
        ))
        return _empty_report(deep=deep, now=at, db_name=db_name, checks=checks, files=files)

    sqlite_info: dict[str, Any] = {}
    schema_info: dict[str, Any] = {}
    backlog: dict[str, Any] = {}
    try:
        try:
            db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        except sqlite3.Error as exc:
            checks.append(_check(
                "database.open",
                "error",
                f"database is not a readable SQLite file: {type(exc).__name__}",
            ))
            return _empty_report(
                deep=deep, now=at, db_name=db_name, checks=checks, files=files
            )

        checks.append(_check("database.open", "ok", "opened database read-only"))

        try:
            integrity = _integrity_rows(db, deep=deep)
        except sqlite3.Error as exc:
            checks.append(_check(
                "sqlite.integrity",
                "error",
                f"integrity probe failed: {type(exc).__name__}",
            ))
            integrity = []
        else:
            pragma_name = "integrity_check" if deep else "quick_check"
            if integrity == ["ok"]:
                checks.append(_check(
                    "sqlite.integrity",
                    "ok",
                    f"PRAGMA {pragma_name} ok",
                    pragma=pragma_name,
                ))
            else:
                checks.append(_check(
                    "sqlite.integrity",
                    "error",
                    f"PRAGMA {pragma_name} reported problems",
                    pragma=pragma_name,
                    result_count=len(integrity),
                ))

        try:
            fk_rows = db.execute("PRAGMA foreign_key_check").fetchall()
            fk_count = len(fk_rows)
            sqlite_info["foreign_key_violations"] = fk_count
            if fk_count:
                checks.append(_check(
                    "sqlite.foreign_keys",
                    "error",
                    "PRAGMA foreign_key_check found violations",
                    violation_count=fk_count,
                ))
            else:
                checks.append(_check(
                    "sqlite.foreign_keys",
                    "ok",
                    "PRAGMA foreign_key_check ok",
                    violation_count=0,
                ))
        except sqlite3.Error as exc:
            checks.append(_check(
                "sqlite.foreign_keys",
                "error",
                f"foreign_key_check failed: {type(exc).__name__}",
            ))

        try:
            journal_mode = str(_pragma_scalar(db, "journal_mode") or "")
            page_size = int(_pragma_scalar(db, "page_size") or 0)
            freelist = int(_pragma_scalar(db, "freelist_count") or 0)
            page_count = int(_pragma_scalar(db, "page_count") or 0)
            application_id = int(_pragma_scalar(db, "application_id") or 0)
            user_version = int(_pragma_scalar(db, "user_version") or 0)
            sqlite_info.update({
                "journal_mode": journal_mode,
                "page_size": page_size,
                "freelist_count": freelist,
                "page_count": page_count,
                "application_id": application_id,
                "user_version": user_version,
            })
            checks.append(_check(
                "sqlite.pragmas",
                "ok",
                "collected journal mode, page size, and freelist",
                journal_mode=journal_mode,
                page_size=page_size,
                freelist_count=freelist,
                page_count=page_count,
            ))
        except (sqlite3.Error, TypeError, ValueError) as exc:
            journal_mode = ""
            application_id = 0
            user_version = 0
            checks.append(_check(
                "sqlite.pragmas",
                "error",
                f"failed to read SQLite pragmas: {type(exc).__name__}",
            ))

        wal_bytes = files["wal_bytes"] or 0
        db_bytes = files["db_bytes"] or 0
        shm_present = files["shm_bytes"] is not None
        wal_present = files["wal_bytes"] is not None
        journal_present = files["journal_bytes"] is not None

        if wal_present and wal_bytes > wal_warn_bytes:
            checks.append(_check(
                "files.wal_size",
                "warn",
                "WAL file exceeds the configured size threshold",
                wal_bytes=wal_bytes,
                threshold=wal_warn_bytes,
            ))
        elif wal_present and db_bytes > 0 and wal_bytes > db_bytes:
            checks.append(_check(
                "files.wal_size",
                "warn",
                "WAL file is larger than the main database",
                wal_bytes=wal_bytes,
                db_bytes=db_bytes,
            ))
        else:
            checks.append(_check(
                "files.wal_size",
                "ok",
                "WAL size is within limits",
                wal_bytes=files["wal_bytes"],
                db_bytes=files["db_bytes"],
            ))

        if shm_present and not wal_present:
            checks.append(_check(
                "files.sidecars",
                "warn",
                "SHM sidecar exists without a WAL file",
                shm=True,
                wal=False,
            ))
        elif wal_present and journal_mode and journal_mode.lower() not in {"wal", "memory"}:
            checks.append(_check(
                "files.sidecars",
                "warn",
                "WAL sidecar exists while journal_mode is not WAL",
                journal_mode=journal_mode,
            ))
        elif journal_present and journal_mode.lower() == "wal":
            checks.append(_check(
                "files.sidecars",
                "warn",
                "rollback journal exists while journal_mode is WAL",
            ))
        else:
            checks.append(_check(
                "files.sidecars",
                "ok",
                "SQLite sidecar files look consistent",
                wal=wal_present,
                shm=shm_present,
                journal=journal_present,
            ))

        try:
            tables = _table_names(db)
            indexes = _index_names(db)
        except sqlite3.Error as exc:
            checks.append(_check(
                "schema.inspect",
                "error",
                f"cannot inspect schema: {type(exc).__name__}",
            ))
            tables, indexes = set(), set()
        else:
            missing_tables = sorted(EXPECTED_TABLES - tables)
            missing_indexes = sorted(EXPECTED_INDEXES - indexes)
            extra_tables = sorted(
                tables - EXPECTED_TABLES - {GRAPH_TABLE, AUDIT_TABLE, PROPOSALS_TABLE, WATCHES_TABLE, PAIR_TABLE}
            )
            extra_indexes = sorted(
                name for name in (
                    indexes
                    - EXPECTED_INDEXES
                    - set(GRAPH_INDEXES)
                    - set(AUDIT_INDEXES)
                    - set(PROPOSALS_INDEXES)
                    - set(WATCHES_INDEXES)
                )
                if not name.startswith("sqlite_autoindex_")
            )
            schema_info = {
                "tables": sorted(tables),
                "indexes": sorted(indexes),
                "missing_tables": missing_tables,
                "missing_indexes": missing_indexes,
                "extra_tables": extra_tables,
                "extra_indexes": extra_indexes,
                "application_id": application_id,
                "user_version": user_version,
                "expected_application_id": APP_ID,
                "expected_user_version": SCHEMA_VERSION,
            }
            if application_id != APP_ID or user_version != SCHEMA_VERSION:
                checks.append(_check(
                    "schema.identity",
                    "error",
                    "application_id or user_version does not match schema v4",
                    application_id=application_id,
                    user_version=user_version,
                ))
            else:
                checks.append(_check(
                    "schema.identity",
                    "ok",
                    "application_id and user_version match schema v4",
                ))
            if missing_tables:
                checks.append(_check(
                    "schema.tables",
                    "error",
                    "expected MemoryService tables are missing",
                    missing_tables=missing_tables,
                ))
            else:
                checks.append(_check(
                    "schema.tables",
                    "ok",
                    "expected MemoryService tables are present",
                    extra_tables=extra_tables,
                ))
            if extra_tables:
                checks.append(_check(
                    "schema.extra_tables",
                    "warn",
                    "database contains unexpected tables",
                    extra_tables=extra_tables,
                ))
            if missing_indexes:
                checks.append(_check(
                    "schema.indexes",
                    "warn",
                    "expected MemoryService indexes are missing",
                    missing_indexes=missing_indexes,
                ))
            else:
                checks.append(_check(
                    "schema.indexes",
                    "ok",
                    "expected MemoryService indexes are present",
                ))

            expected_columns = {
                "points": {"id", "owner", "session", "project", "source_hash", "hidden", "created"},
                "memories": {
                    "id", "owner", "scope", "scope_ref", "session_project", "started",
                    "forgotten", "permanent", "expires", "version",
                },
                "fields": {"memory_id", "key", "depth", "expires", "permanent", "deleted"},
            }
            missing_columns: dict[str, list[str]] = {}
            for table, needed in expected_columns.items():
                if table not in tables:
                    continue
                present = _column_names(db, table)
                absent = sorted(needed - present)
                if absent:
                    missing_columns[table] = absent
            schema_info["missing_columns"] = missing_columns
            if missing_columns:
                checks.append(_check(
                    "schema.columns",
                    "error",
                    "expected structural columns are missing",
                    missing_columns=missing_columns,
                ))
            elif not missing_tables:
                checks.append(_check(
                    "schema.columns",
                    "ok",
                    "expected structural columns are present",
                ))

        if EXPECTED_TABLES <= tables:
            owner_sql, owner_params = _owner_clause(owner)
            forgotten_sql = (
                "SELECT COUNT(*) FROM memories" + owner_sql
            )
            live_sql = (
                "SELECT COUNT(*) FROM memories WHERE forgotten = 0"
                + (" AND owner = ?" if owner is not None else "")
            )
            live_params = (owner,) if owner is not None else ()
            forgotten_only_sql = (
                "SELECT COUNT(*) FROM memories WHERE forgotten = 1"
                + (" AND owner = ?" if owner is not None else "")
            )
            permanent_sql = (
                "SELECT COUNT(*) FROM memories WHERE forgotten = 0 AND permanent = 1"
                + (" AND owner = ?" if owner is not None else "")
            )
            memories_total = _count(db, forgotten_sql, owner_params)
            memories_live = _count(db, live_sql, live_params)
            memories_forgotten = _count(db, forgotten_only_sql, live_params)
            memories_permanent = _count(db, permanent_sql, live_params)

            scope_counts: dict[str, int] = {}
            scope_sql = "SELECT scope, COUNT(*) FROM memories"
            if owner is not None:
                scope_sql += " WHERE owner = ?"
            scope_sql += " GROUP BY scope"
            for row in db.execute(scope_sql, owner_params):
                scope_counts[str(row[0])] = int(row[1])

            band_counts = {name: 0 for name, _lo, _hi in _RETENTION_BANDS}
            started_sql = "SELECT started, forgotten, permanent FROM memories"
            started_params: tuple[Any, ...] = ()
            if owner is not None:
                started_sql += " WHERE owner = ?"
                started_params = (owner,)
            for started, forgotten, permanent in db.execute(started_sql, started_params):
                if forgotten:
                    continue
                age_days = (at - float(started)) / DAY
                for name, low, high in _RETENTION_BANDS:
                    if age_days >= low and (high is None or age_days < high):
                        band_counts[name] += 1
                        break

            expired_memories_sql = (
                "SELECT COUNT(*) FROM memories WHERE forgotten = 0 "
                "AND expires IS NOT NULL AND expires <= ?"
                + (" AND owner = ?" if owner is not None else "")
            )
            expired_mem_params: tuple[Any, ...] = (at,) + live_params
            expired_fields_sql = (
                "SELECT COUNT(*) FROM fields WHERE deleted IS NULL "
                "AND expires IS NOT NULL AND expires <= ?"
            )
            expired_fields_params: tuple[Any, ...] = (at,)
            if owner is not None:
                expired_fields_sql = (
                    "SELECT COUNT(*) FROM fields WHERE deleted IS NULL "
                    "AND expires IS NOT NULL AND expires <= ? "
                    "AND memory_id IN (SELECT id FROM memories WHERE owner = ?)"
                )
                expired_fields_params = (at, owner)

            points_sql = "SELECT COUNT(*) FROM points" + owner_sql
            hidden_sql = (
                "SELECT COUNT(*) FROM points WHERE hidden = 1"
                + (" AND owner = ?" if owner is not None else "")
            )
            field_live_sql = "SELECT COUNT(*) FROM fields WHERE deleted IS NULL"
            field_deleted_sql = "SELECT COUNT(*) FROM fields WHERE deleted IS NOT NULL"
            if owner is not None:
                field_live_sql += " AND memory_id IN (SELECT id FROM memories WHERE owner = ?)"
                field_deleted_sql += " AND memory_id IN (SELECT id FROM memories WHERE owner = ?)"

            backlog = {
                "owner_scoped": owner is not None,
                "memories": {
                    "total": memories_total,
                    "live": memories_live,
                    "forgotten": memories_forgotten,
                    "permanent_live": memories_permanent,
                    "by_scope": scope_counts,
                    "by_retention_band": band_counts,
                },
                "points": {
                    "total": _count(db, points_sql, owner_params),
                    "hidden": _count(db, hidden_sql, live_params),
                },
                "fields": {
                    "live": _count(db, field_live_sql, live_params),
                    "deleted": _count(db, field_deleted_sql, live_params),
                },
                "expired_not_decayed": {
                    "memories": _count(db, expired_memories_sql, expired_mem_params),
                    "fields": _count(db, expired_fields_sql, expired_fields_params),
                },
                "tombstones": _count(db, "SELECT COUNT(*) FROM tombstones"),
                "retention_jobs": _count(db, "SELECT COUNT(*) FROM retention_jobs"),
                "tickets": _ticket_counts(service),
            }

            expired_total = (
                backlog["expired_not_decayed"]["memories"]
                + backlog["expired_not_decayed"]["fields"]
            )
            if expired_total:
                checks.append(_check(
                    "backlog.expired",
                    "warn",
                    "expired memories or fields have not been decayed yet",
                    memories=backlog["expired_not_decayed"]["memories"],
                    fields=backlog["expired_not_decayed"]["fields"],
                ))
            else:
                checks.append(_check(
                    "backlog.expired",
                    "ok",
                    "no expired-not-yet-decayed memories or fields",
                ))

            if owner is not None:
                try:
                    preview = _preview_counts(
                        path, owner=owner, session=session, project=project, now=at
                    )
                except (OSError, sqlite3.Error, ValueError, PermissionError) as exc:
                    backlog["decay_preview"] = {
                        "available": False,
                        "reason": type(exc).__name__,
                    }
                    checks.append(_check(
                        "backlog.decay_preview",
                        "warn",
                        f"decay preview unavailable: {type(exc).__name__}",
                    ))
                else:
                    backlog["decay_preview"] = preview
                    checks.append(_check(
                        "backlog.decay_preview",
                        "ok",
                        "collected read-only decay preview counts",
                        action_count=preview["action_count"],
                        memory_count=preview["memory_count"],
                        stage_count=preview["stage_count"],
                    ))
            else:
                backlog["decay_preview"] = {
                    "available": False,
                    "reason": "owner_required",
                }
                checks.append(_check(
                    "backlog.decay_preview",
                    "ok",
                    "decay preview skipped because owner was not provided",
                ))

            tickets = backlog["tickets"]
            checks.append(_check(
                "backlog.tickets",
                "ok",
                (
                    "counted in-process tickets"
                    if tickets["available"]
                    else "in-process tickets are not visible to this probe"
                ),
                open=tickets["open"],
                expired=tickets["expired"],
                available=tickets["available"],
            ))
            checks.append(_check(
                "backlog.counts",
                "ok",
                "collected privacy-safe operational counts",
                memories_live=memories_live,
                memories_forgotten=memories_forgotten,
            ))
        else:
            backlog = {"available": False, "reason": "schema_incomplete"}
            checks.append(_check(
                "backlog.counts",
                "warn",
                "skipped operational counts because schema is incomplete",
            ))

        if PROPOSALS_TABLE in tables:
            try:
                counts = inspect_proposal_counts(path, owner=owner)
                checks.append(_check(
                    "staging.pending",
                    "ok",
                    "pending staging proposal counts collected",
                    pending_count=counts["pending_count"],
                    approved_count=counts["approved_count"],
                    rejected_count=counts["rejected_count"],
                    total_count=counts["total_count"],
                ))
            except sqlite3.Error as exc:
                checks.append(_check(
                    "staging.pending",
                    "error",
                    f"staging proposal inspection failed: {type(exc).__name__}",
                ))
        else:
            checks.append(_check(
                "staging.pending",
                "ok",
                "skipped staging proposal counts because the table is absent",
                pending_count=0,
                available=False,
            ))

        if WATCHES_TABLE in tables:
            try:
                counts = inspect_watch_counts(path, owner=owner)
                checks.append(_check(
                    "watches.counts",
                    "ok",
                    "memory watch counts collected",
                    enabled_count=counts["enabled_count"],
                    total_count=counts["total_count"],
                    available=True,
                ))
            except sqlite3.Error as exc:
                checks.append(_check(
                    "watches.counts",
                    "error",
                    f"memory watch inspection failed: {type(exc).__name__}",
                ))
        else:
            checks.append(_check(
                "watches.counts",
                "ok",
                "skipped memory watch counts because the table is absent",
                enabled_count=0,
                total_count=0,
                available=False,
            ))

        if GRAPH_TABLE in tables:
            try:
                counts = inspect_graph_counts(path, owner=owner)
                edge_count = counts["edge_count"]
                orphan_count = counts["orphan_count"]
                if orphan_count:
                    checks.append(_check(
                        "graph.edges",
                        "warn",
                        "memory graph contains orphan edges",
                        edge_count=edge_count,
                        orphan_count=orphan_count,
                    ))
                else:
                    checks.append(_check(
                        "graph.edges",
                        "ok",
                        "memory graph edge counts collected",
                        edge_count=edge_count,
                        orphan_count=orphan_count,
                    ))
            except sqlite3.Error as exc:
                checks.append(_check(
                    "graph.edges",
                    "error",
                    f"memory graph inspection failed: {type(exc).__name__}",
                ))

        if AUDIT_TABLE in tables:
            try:
                report = verify_chain(db_path_or_conn=db)
                if report.ok:
                    checks.append(_check(
                        "audit.chain",
                        "ok",
                        "audit hash chain is intact",
                        checked=report.checked,
                        first_broken_seq=report.first_broken_seq,
                    ))
                else:
                    checks.append(_check(
                        "audit.chain",
                        "error",
                        "audit hash chain is broken",
                        checked=report.checked,
                        first_broken_seq=report.first_broken_seq,
                    ))
            except (sqlite3.Error, ValueError, TypeError) as exc:
                checks.append(_check(
                    "audit.chain",
                    "error",
                    f"audit chain verification failed: {type(exc).__name__}",
                ))

        _inspect_study_sidecar(path, db, checks, files)
    except sqlite3.Error as exc:
        checks.append(_check(
            "doctor.runtime",
            "error",
            f"diagnostics failed: {type(exc).__name__}",
        ))
    finally:
        db.close()

    status = _worst(check.status for check in checks)
    summary = {
        "ok": sum(1 for check in checks if check.status == "ok"),
        "warn": sum(1 for check in checks if check.status == "warn"),
        "error": sum(1 for check in checks if check.status == "error"),
        "checks": len(checks),
    }
    return DoctorReport(
        status=status,
        deep=deep,
        package_version=__version__,
        schema_version=SCHEMA_VERSION,
        generated_at=at,
        summary=summary,
        checks=checks,
        sqlite=sqlite_info,
        schema=schema_info,
        files=files,
        backlog=backlog,
        db_name=db_name,
    )


def format_doctor_text(report: DoctorReport | Mapping[str, Any]) -> str:
    payload = report.to_dict() if isinstance(report, DoctorReport) else dict(report)
    lines = [
        f"status: {payload['status']}",
        (
            "checks: "
            f"{payload['summary']['ok']} ok, "
            f"{payload['summary']['warn']} warn, "
            f"{payload['summary']['error']} error"
        ),
        f"database: {payload.get('db_name', '')}",
        f"deep: {str(bool(payload.get('deep'))).lower()}",
    ]
    sqlite_info = payload.get("sqlite") or {}
    if sqlite_info:
        lines.append(
            "sqlite: "
            f"journal={sqlite_info.get('journal_mode')} "
            f"page_size={sqlite_info.get('page_size')} "
            f"freelist={sqlite_info.get('freelist_count')} "
            f"pages={sqlite_info.get('page_count')}"
        )
    files = payload.get("files") or {}
    if files:
        lines.append(
            "files: "
            f"db={files.get('db_bytes')} "
            f"wal={files.get('wal_bytes')} "
            f"shm={files.get('shm_bytes')}"
        )
    backlog = payload.get("backlog") or {}
    memories = backlog.get("memories") if isinstance(backlog, dict) else None
    if isinstance(memories, dict):
        lines.append(
            "backlog: "
            f"live={memories.get('live')} "
            f"forgotten={memories.get('forgotten')} "
            f"expired_memories={((backlog.get('expired_not_decayed') or {}).get('memories'))} "
            f"tickets_open={((backlog.get('tickets') or {}).get('open'))}"
        )
    for check in payload.get("checks") or []:
        lines.append(f"[{check['status']}] {check['name']}: {check['message']}")
    return "\n".join(lines) + "\n"


def doctor_exit_code(report: DoctorReport | Mapping[str, Any], *, strict: bool = False) -> int:
    status = report.status if isinstance(report, DoctorReport) else str(report.get("status"))
    if status == "error":
        return 2
    if status == "warn" and strict:
        return 1
    return 0


def report_json(report: DoctorReport) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2, allow_nan=False)
