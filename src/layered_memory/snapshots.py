"""Portable verified SQLite snapshot bundles with atomic restore and diff.

Bundles are ``.tar.gz`` archives that contain only ``manifest.json`` and
``memory.sqlite``. Creation uses the SQLite Online Backup API so WAL writers
produce a consistent point-in-time copy. Manifests and diffs store hashes,
sizes, and privacy-safe counts only — never memory text, summaries, notes,
or secrets.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import gzip
import hashlib
import io
import json
import math
import os
import sqlite3
import stat
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from layered_memory import SCHEMA_VERSION, __version__, stamp
from layered_memory.audit import AUDIT_TABLE, AuditLog, verify_chain
from layered_memory.doctor import run_doctor
from layered_memory.graph import GRAPH_TABLE, inspect_graph_counts


FORMAT = "layered-memory.snapshot.v1"
FORMAT_VERSION = 1
MANIFEST_NAME = "manifest.json"
DB_MEMBER_NAME = "memory.sqlite"
ALLOWED_MEMBERS = frozenset({MANIFEST_NAME, DB_MEMBER_NAME})
KNOWN_COMPANION_TABLES = (GRAPH_TABLE, AUDIT_TABLE)
DEFAULT_MAX_DB_BYTES = 512 * 1024 * 1024
MAX_MANIFEST_BYTES = 1 * 1024 * 1024
MAX_LABEL_BYTES = 128
_CHUNK = 1024 * 1024
_SHA256_HEX = frozenset("0123456789abcdef")
_REQUIRED_MANIFEST_FIELDS = (
    "format",
    "format_version",
    "created_at",
    "package_version",
    "schema_version",
    "label",
    "db_sha256",
    "db_bytes",
    "companion_tables",
    "audit_head_hash",
    "audit_count",
    "audit_ok",
    "doctor_ok",
    "doctor_status",
    "doctor_summary",
    "memory_counts",
    "graph_edge_count",
)


class SnapshotError(ValueError):
    """Snapshot create, verify, restore, or diff failed."""


@dataclass(frozen=True)
class SnapshotManifest:
    format: str
    format_version: int
    created_at: float
    package_version: str
    schema_version: int
    label: str
    db_sha256: str
    db_bytes: int
    companion_tables: tuple[str, ...]
    audit_head_hash: str | None
    audit_count: int
    audit_ok: bool | None
    doctor_ok: bool | None
    doctor_status: str | None
    doctor_summary: dict[str, int]
    memory_counts: dict[str, Any]
    graph_edge_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "format_version": self.format_version,
            "created_at": self.created_at,
            "package_version": self.package_version,
            "schema_version": self.schema_version,
            "label": self.label,
            "db_sha256": self.db_sha256,
            "db_bytes": self.db_bytes,
            "companion_tables": list(self.companion_tables),
            "audit_head_hash": self.audit_head_hash,
            "audit_count": self.audit_count,
            "audit_ok": self.audit_ok,
            "doctor_ok": self.doctor_ok,
            "doctor_status": self.doctor_status,
            "doctor_summary": dict(self.doctor_summary),
            "memory_counts": dict(self.memory_counts),
            "graph_edge_count": self.graph_edge_count,
        }


@dataclass(frozen=True)
class SnapshotVerification:
    ok: bool
    manifest: SnapshotManifest
    db_sha256: str
    integrity: str
    audit_ok: bool | None
    audit_head_hash: str | None
    audit_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "manifest": self.manifest.to_dict(),
            "db_sha256": self.db_sha256,
            "integrity": self.integrity,
            "audit_ok": self.audit_ok,
            "audit_head_hash": self.audit_head_hash,
            "audit_count": self.audit_count,
        }


@dataclass(frozen=True)
class RestoreResult:
    ok: bool
    target_db_path: str
    overwritten: bool
    backup_path: str | None
    manifest: SnapshotManifest

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "target_db_path": self.target_db_path,
            "overwritten": self.overwritten,
            "backup_path": self.backup_path,
            "manifest": self.manifest.to_dict(),
        }


@dataclass(frozen=True)
class SnapshotDiff:
    ok: bool
    a: dict[str, Any]
    b: dict[str, Any]
    delta: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "a": dict(self.a),
            "b": dict(self.b),
            "delta": dict(self.delta),
        }


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(_CHUNK):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _is_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in _SHA256_HEX for char in value)
    )


def _bounded_label(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SnapshotError("label must be a string")
    text = value.strip()
    if len(text.encode("utf-8")) > MAX_LABEL_BYTES:
        raise SnapshotError(f"label exceeds {MAX_LABEL_BYTES} UTF-8 bytes")
    if any(ord(char) < 32 for char in text):
        raise SnapshotError("label contains control characters")
    return text


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise SnapshotError("Duplicate manifest keys")
    return result


def _reject_nonfinite(value: str) -> Any:
    raise SnapshotError(f"non-finite JSON constant {value}")


def _connect_readonly(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA trusted_schema = OFF")
    db.execute("PRAGMA query_only = ON")
    db.execute("PRAGMA busy_timeout = 30000")
    return db


def _table_names(db: sqlite3.Connection) -> set[str]:
    rows = db.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {str(row[0]) for row in rows}


def _pragma_int(db: sqlite3.Connection, name: str) -> int:
    row = db.execute(f"PRAGMA {name}").fetchone()
    if row is None:
        return 0
    return int(row[0] or 0)


def _count(db: sqlite3.Connection, sql: str) -> int:
    row = db.execute(sql).fetchone()
    return int(row[0]) if row is not None else 0


def _sidecar_paths(db_path: Path) -> tuple[Path, Path, Path]:
    return (
        Path(str(db_path) + "-wal"),
        Path(str(db_path) + "-shm"),
        Path(str(db_path) + "-journal"),
    )


def _unlink_sidecars(db_path: Path) -> None:
    for sidecar in _sidecar_paths(db_path):
        try:
            if os.path.lexists(sidecar):
                sidecar.unlink()
        except FileNotFoundError:
            continue


def _online_backup(source: Path, dest: Path) -> None:
    """Copy a consistent SQLite image with the Online Backup API."""
    if dest.exists():
        dest.unlink()
    src = sqlite3.connect(str(source), timeout=30.0)
    try:
        src.execute("PRAGMA busy_timeout = 30000")
        dst = sqlite3.connect(str(dest), timeout=30.0)
        try:
            src.backup(dst)
            try:
                dst.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
        finally:
            dst.close()
    finally:
        src.close()
    _unlink_sidecars(dest)
    if not dest.is_file():
        raise SnapshotError("SQLite online backup did not produce a database file")


def _memory_counts(db: sqlite3.Connection, tables: set[str]) -> dict[str, Any]:
    empty = {
        "total": 0,
        "live": 0,
        "forgotten": 0,
        "permanent_live": 0,
        "by_scope": {},
        "by_layer": {},
    }
    if "memories" not in tables:
        return empty
    total = _count(db, "SELECT COUNT(*) FROM memories")
    live = _count(db, "SELECT COUNT(*) FROM memories WHERE forgotten = 0")
    forgotten = _count(db, "SELECT COUNT(*) FROM memories WHERE forgotten = 1")
    permanent_live = _count(
        db, "SELECT COUNT(*) FROM memories WHERE forgotten = 0 AND permanent = 1"
    )
    by_scope: dict[str, int] = {}
    for row in db.execute("SELECT scope, COUNT(*) FROM memories GROUP BY scope"):
        by_scope[str(row[0])] = int(row[1])
    return {
        "total": total,
        "live": live,
        "forgotten": forgotten,
        "permanent_live": permanent_live,
        "by_scope": by_scope,
        "by_layer": dict(by_scope),
    }


def _inspect_copy(db_path: Path, *, include_doctor: bool, now: float) -> dict[str, Any]:
    db = _connect_readonly(db_path)
    try:
        tables = _table_names(db)
        schema_version = _pragma_int(db, "user_version")
        companion = tuple(name for name in KNOWN_COMPANION_TABLES if name in tables)
        memory_counts = _memory_counts(db, tables)
        graph_edge_count = 0
        if GRAPH_TABLE in tables:
            graph_edge_count = int(inspect_graph_counts(db_path)["edge_count"])
        audit_head_hash: str | None = None
        audit_count = 0
        audit_ok: bool | None = None
        if AUDIT_TABLE in tables:
            report = verify_chain(db_path_or_conn=db)
            audit_head_hash = report.head_hash
            audit_count = report.checked
            audit_ok = report.ok
        else:
            audit_head_hash = None
            audit_count = 0
            audit_ok = None
    finally:
        db.close()

    doctor_ok: bool | None = None
    doctor_status: str | None = None
    doctor_summary: dict[str, int] = {}
    if include_doctor:
        doctor_report = run_doctor(db_path, now=now)
        doctor_status = doctor_report.status
        doctor_ok = doctor_report.status != "error"
        doctor_summary = {
            "ok": int(doctor_report.summary.get("ok", 0)),
            "warn": int(doctor_report.summary.get("warn", 0)),
            "error": int(doctor_report.summary.get("error", 0)),
            "checks": int(doctor_report.summary.get("checks", 0)),
        }
    return {
        "schema_version": schema_version,
        "companion_tables": companion,
        "memory_counts": memory_counts,
        "graph_edge_count": graph_edge_count,
        "audit_head_hash": audit_head_hash,
        "audit_count": audit_count,
        "audit_ok": audit_ok,
        "doctor_ok": doctor_ok,
        "doctor_status": doctor_status,
        "doctor_summary": doctor_summary,
    }


def _manifest_from_mapping(data: Mapping[str, Any]) -> SnapshotManifest:
    missing = [name for name in _REQUIRED_MANIFEST_FIELDS if name not in data]
    if missing:
        raise SnapshotError("manifest missing fields: " + ", ".join(missing))
    extra = sorted(set(data) - set(_REQUIRED_MANIFEST_FIELDS))
    if extra:
        raise SnapshotError("manifest has unexpected fields: " + ", ".join(extra))
    if data.get("format") != FORMAT:
        raise SnapshotError("unknown snapshot format")
    if type(data.get("format_version")) is not int or data["format_version"] != FORMAT_VERSION:
        raise SnapshotError("unknown snapshot format version")
    created_at = data.get("created_at")
    if isinstance(created_at, bool) or not isinstance(created_at, (int, float)):
        raise SnapshotError("created_at must be a finite number")
    created = float(created_at)
    if not math.isfinite(created):
        raise SnapshotError("created_at must be a finite number")
    if not isinstance(data.get("package_version"), str) or not data["package_version"]:
        raise SnapshotError("package_version must be a non-empty string")
    if type(data.get("schema_version")) is not int:
        raise SnapshotError("schema_version must be an integer")
    label = _bounded_label(data.get("label"))
    if not _is_sha256(data.get("db_sha256")):
        raise SnapshotError("db_sha256 must be a SHA-256 hex digest")
    if type(data.get("db_bytes")) is not int or data["db_bytes"] < 0:
        raise SnapshotError("db_bytes must be a non-negative integer")
    companions = data.get("companion_tables")
    if not isinstance(companions, list) or any(not isinstance(item, str) for item in companions):
        raise SnapshotError("companion_tables must be a list of strings")
    audit_head = data.get("audit_head_hash")
    if audit_head is not None and not _is_sha256(audit_head):
        raise SnapshotError("audit_head_hash must be a SHA-256 hex digest or null")
    if type(data.get("audit_count")) is not int or data["audit_count"] < 0:
        raise SnapshotError("audit_count must be a non-negative integer")
    audit_ok = data.get("audit_ok")
    if audit_ok is not None and type(audit_ok) is not bool:
        raise SnapshotError("audit_ok must be a boolean or null")
    doctor_ok = data.get("doctor_ok")
    if doctor_ok is not None and type(doctor_ok) is not bool:
        raise SnapshotError("doctor_ok must be a boolean or null")
    doctor_status = data.get("doctor_status")
    if doctor_status is not None and not isinstance(doctor_status, str):
        raise SnapshotError("doctor_status must be a string or null")
    doctor_summary = data.get("doctor_summary")
    if not isinstance(doctor_summary, dict):
        raise SnapshotError("doctor_summary must be an object")
    for key, value in doctor_summary.items():
        if not isinstance(key, str) or type(value) is not int:
            raise SnapshotError("doctor_summary must map strings to integers")
    memory_counts = data.get("memory_counts")
    if not isinstance(memory_counts, dict):
        raise SnapshotError("memory_counts must be an object")
    if type(data.get("graph_edge_count")) is not int or data["graph_edge_count"] < 0:
        raise SnapshotError("graph_edge_count must be a non-negative integer")
    return SnapshotManifest(
        format=FORMAT,
        format_version=FORMAT_VERSION,
        created_at=created,
        package_version=str(data["package_version"]),
        schema_version=int(data["schema_version"]),
        label=label,
        db_sha256=str(data["db_sha256"]),
        db_bytes=int(data["db_bytes"]),
        companion_tables=tuple(str(item) for item in companions),
        audit_head_hash=None if audit_head is None else str(audit_head),
        audit_count=int(data["audit_count"]),
        audit_ok=audit_ok,
        doctor_ok=doctor_ok,
        doctor_status=None if doctor_status is None else str(doctor_status),
        doctor_summary={str(key): int(value) for key, value in doctor_summary.items()},
        memory_counts=dict(memory_counts),
        graph_edge_count=int(data["graph_edge_count"]),
    )


def _parse_manifest_bytes(raw: bytes) -> SnapshotManifest:
    if len(raw) > MAX_MANIFEST_BYTES:
        raise SnapshotError("snapshot manifest exceeds size limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SnapshotError("manifest.json is not valid UTF-8") from exc
    try:
        data = json.loads(
            text,
            object_pairs_hook=_unique_keys,
            parse_constant=_reject_nonfinite,
        )
    except SnapshotError:
        raise
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise SnapshotError(f"manifest.json is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SnapshotError("manifest.json must be an object")
    return _manifest_from_mapping(data)


def _member_is_unsafe_name(name: str) -> bool:
    if not name or name in {".", ".."}:
        return True
    if name.startswith("/") or name.startswith("\\"):
        return True
    if "\\" in name or "/" in name:
        return True
    if ".." in Path(name).parts or ".." in name:
        return True
    if os.path.isabs(name):
        return True
    if len(name) >= 2 and name[1] == ":":
        return True
    return False


def _assert_regular_member(member: tarfile.TarInfo) -> None:
    if member.issym() or member.islnk() or member.isfifo() or member.ischr() or member.isblk():
        raise SnapshotError(f"archive member {member.name!r} is not a regular file")
    if member.isdir() or member.isdev():
        raise SnapshotError(f"archive member {member.name!r} is not a regular file")
    if not member.isreg():
        raise SnapshotError(f"archive member {member.name!r} is not a regular file")
    mode = stat.S_IFMT(member.mode) if member.mode else stat.S_IFREG
    if mode not in (0, stat.S_IFREG):
        raise SnapshotError(f"archive member {member.name!r} is not a regular file")


def _inspect_archive_members(
    tar: tarfile.TarFile,
    *,
    max_db_bytes: int,
) -> dict[str, tarfile.TarInfo]:
    members = tar.getmembers()
    found: dict[str, tarfile.TarInfo] = {}
    for member in members:
        name = member.name
        if _member_is_unsafe_name(name) or _member_is_unsafe_name(member.name.rstrip("/")):
            raise SnapshotError(f"unsafe archive member path: {name!r}")
        if name not in ALLOWED_MEMBERS:
            raise SnapshotError(f"unexpected archive member: {name!r}")
        if name in found:
            raise SnapshotError(f"duplicate archive member: {name!r}")
        _assert_regular_member(member)
        limit = MAX_MANIFEST_BYTES if name == MANIFEST_NAME else max_db_bytes
        if member.size < 0 or member.size > limit:
            raise SnapshotError(f"archive member {name!r} exceeds size limit")
        found[name] = member
    if set(found) != ALLOWED_MEMBERS:
        raise SnapshotError("archive must contain only manifest.json and memory.sqlite")
    return found


def _read_member(tar: tarfile.TarFile, member: tarfile.TarInfo, *, limit: int) -> bytes:
    extracted = tar.extractfile(member)
    if extracted is None:
        raise SnapshotError(f"cannot read archive member {member.name!r}")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = extracted.read(_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise SnapshotError(f"archive member {member.name!r} exceeds size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _copy_member_to_path(
    tar: tarfile.TarFile,
    member: tarfile.TarInfo,
    dest: Path,
    *,
    limit: int,
) -> None:
    extracted = tar.extractfile(member)
    if extracted is None:
        raise SnapshotError(f"cannot read archive member {member.name!r}")
    total = 0
    with dest.open("xb") as writer:
        os.chmod(dest, 0o600)
        while True:
            chunk = extracted.read(_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise SnapshotError(f"archive member {member.name!r} exceeds size limit")
            writer.write(chunk)
        writer.flush()
        os.fsync(writer.fileno())


def _integrity_ok(db_path: Path) -> str:
    db = _connect_readonly(db_path)
    try:
        quick = [str(row[0]) for row in db.execute("PRAGMA quick_check").fetchall()]
        if quick != ["ok"]:
            raise SnapshotError("PRAGMA quick_check failed")
        deep = [str(row[0]) for row in db.execute("PRAGMA integrity_check").fetchall()]
        if deep != ["ok"]:
            raise SnapshotError("PRAGMA integrity_check failed")
        return "ok"
    finally:
        db.close()


def _add_tar_bytes(tar: tarfile.TarFile, name: str, payload: bytes, *, mtime: int) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(payload)
    info.mtime = mtime
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.type = tarfile.REGTYPE
    tar.addfile(info, io.BytesIO(payload))


def _replace_atomic(src: Path, dst: Path) -> None:
    if sys.platform != "win32":
        os.replace(src, dst)
        return
    for attempt in range(5):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.02 * (attempt + 1))


def _write_bundle_atomic(out_path: Path, manifest_bytes: bytes, db_bytes: bytes, *, mtime: int) -> None:
    parent = out_path.parent
    if not parent.is_dir():
        raise SnapshotError(f"output parent directory does not exist: {parent}")
    if out_path.exists() and out_path.is_symlink():
        raise SnapshotError(f"refusing to write snapshot through a symlink: {out_path}")
    fd, tmp_name = tempfile.mkstemp(prefix=".lm-snap-", suffix=".tar.gz", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w") as tar:
                    _add_tar_bytes(tar, MANIFEST_NAME, manifest_bytes, mtime=mtime)
                    _add_tar_bytes(tar, DB_MEMBER_NAME, db_bytes, mtime=mtime)
            raw.flush()
            os.fsync(raw.fileno())
        _replace_atomic(tmp_path, out_path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def create_snapshot(
    db_path: str | Path,
    out_path: str | Path,
    *,
    label: str = "",
    include_doctor: bool = True,
    now: float | None = None,
) -> SnapshotManifest:
    """Create a verified portable snapshot bundle from ``db_path``."""
    at = stamp(now)
    source = Path(db_path)
    target = Path(out_path)
    label_text = _bounded_label(label)
    if not isinstance(include_doctor, bool):
        raise SnapshotError("include_doctor must be a boolean")
    if not source.is_file():
        raise SnapshotError(f"database file not found: {source}")
    if source.is_symlink():
        raise SnapshotError("refusing to snapshot a database symlink")

    with tempfile.TemporaryDirectory(prefix="lm-snap-create-") as tmp:
        folder = Path(tmp)
        copy_path = folder / DB_MEMBER_NAME
        try:
            _online_backup(source, copy_path)
        except sqlite3.Error as exc:
            raise SnapshotError(f"SQLite online backup failed: {exc}") from exc
        digest, size = _sha256_file(copy_path)
        inspected = _inspect_copy(copy_path, include_doctor=include_doctor, now=at)
        manifest = SnapshotManifest(
            format=FORMAT,
            format_version=FORMAT_VERSION,
            created_at=at,
            package_version=__version__,
            schema_version=int(inspected["schema_version"]),
            label=label_text,
            db_sha256=digest,
            db_bytes=size,
            companion_tables=tuple(inspected["companion_tables"]),
            audit_head_hash=inspected["audit_head_hash"],
            audit_count=int(inspected["audit_count"]),
            audit_ok=inspected["audit_ok"],
            doctor_ok=inspected["doctor_ok"],
            doctor_status=inspected["doctor_status"],
            doctor_summary=dict(inspected["doctor_summary"]),
            memory_counts=dict(inspected["memory_counts"]),
            graph_edge_count=int(inspected["graph_edge_count"]),
        )
        manifest_bytes = json.dumps(
            manifest.to_dict(),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8") + b"\n"
        if len(manifest_bytes) > MAX_MANIFEST_BYTES:
            raise SnapshotError("snapshot manifest exceeds size limit")
        db_payload = copy_path.read_bytes()
        _write_bundle_atomic(target, manifest_bytes, db_payload, mtime=int(at))
    return manifest


def verify_snapshot(
    bundle_path: str | Path,
    *,
    max_db_bytes: int = DEFAULT_MAX_DB_BYTES,
) -> SnapshotVerification:
    """Validate archive safety, hashes, SQLite integrity, and the audit chain."""
    if type(max_db_bytes) is not int or max_db_bytes < 1:
        raise SnapshotError("max_db_bytes must be a positive integer")
    path = Path(bundle_path)
    if not path.is_file() or path.is_symlink():
        raise SnapshotError(f"snapshot bundle not found: {path}")
    try:
        tar = tarfile.open(path, mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise SnapshotError(f"cannot open snapshot bundle: {exc}") from exc
    try:
        members = _inspect_archive_members(tar, max_db_bytes=max_db_bytes)
        manifest_raw = _read_member(tar, members[MANIFEST_NAME], limit=MAX_MANIFEST_BYTES)
        manifest = _parse_manifest_bytes(manifest_raw)
        if manifest.db_bytes > max_db_bytes:
            raise SnapshotError("manifest db_bytes exceeds size limit")
        with tempfile.TemporaryDirectory(prefix="lm-snap-verify-") as tmp:
            extracted = Path(tmp) / DB_MEMBER_NAME
            _copy_member_to_path(
                tar,
                members[DB_MEMBER_NAME],
                extracted,
                limit=max_db_bytes,
            )
            digest, size = _sha256_file(extracted)
            if size != manifest.db_bytes:
                raise SnapshotError("extracted database size does not match manifest")
            if digest != manifest.db_sha256:
                raise SnapshotError("extracted database SHA-256 does not match manifest")
            integrity = _integrity_ok(extracted)
            audit_ok: bool | None = None
            audit_head: str | None = None
            audit_count = 0
            db = _connect_readonly(extracted)
            try:
                tables = _table_names(db)
            finally:
                db.close()
            if AUDIT_TABLE in tables:
                report = AuditLog(extracted).verify_chain()
                audit_ok = report.ok
                audit_head = report.head_hash
                audit_count = report.checked
                if not report.ok:
                    raise SnapshotError("snapshot audit hash chain is broken")
                if (
                    manifest.audit_head_hash is not None
                    and report.head_hash != manifest.audit_head_hash
                ):
                    raise SnapshotError("snapshot audit head hash does not match manifest")
                if report.checked != manifest.audit_count:
                    raise SnapshotError("snapshot audit count does not match manifest")
            elif manifest.audit_head_hash is not None or manifest.audit_count:
                raise SnapshotError("manifest records an audit chain that is not present")
            return SnapshotVerification(
                ok=True,
                manifest=manifest,
                db_sha256=digest,
                integrity=integrity,
                audit_ok=audit_ok,
                audit_head_hash=audit_head,
                audit_count=audit_count,
            )
    finally:
        tar.close()


def _extract_verified_db(bundle_path: Path, dest: Path) -> SnapshotManifest:
    verification = verify_snapshot(bundle_path)
    try:
        tar = tarfile.open(bundle_path, mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise SnapshotError(f"cannot open snapshot bundle: {exc}") from exc
    try:
        members = _inspect_archive_members(tar, max_db_bytes=DEFAULT_MAX_DB_BYTES)
        if dest.exists():
            dest.unlink()
        _copy_member_to_path(
            tar,
            members[DB_MEMBER_NAME],
            dest,
            limit=DEFAULT_MAX_DB_BYTES,
        )
    finally:
        tar.close()
    digest, size = _sha256_file(dest)
    if digest != verification.manifest.db_sha256 or size != verification.manifest.db_bytes:
        raise SnapshotError("restored database failed post-extract verification")
    return verification.manifest


def restore_snapshot(
    bundle_path: str | Path,
    target_db_path: str | Path,
    *,
    overwrite: bool = False,
    backup_existing: bool = True,
    now: float | None = None,
) -> RestoreResult:
    """Verify ``bundle_path`` and atomically install it onto ``target_db_path``."""
    at = stamp(now)
    if not isinstance(overwrite, bool) or not isinstance(backup_existing, bool):
        raise SnapshotError("overwrite and backup_existing must be booleans")
    bundle = Path(bundle_path)
    target = Path(target_db_path)
    verification = verify_snapshot(bundle)
    parent = target.parent
    if not parent.is_dir():
        raise SnapshotError(f"target parent directory does not exist: {parent}")
    exists = os.path.lexists(target)
    if exists and target.is_symlink():
        raise SnapshotError("refusing to restore onto a database symlink")
    if exists and not overwrite:
        raise SnapshotError(f"refusing to overwrite existing target: {target}")

    backup_path: str | None = None
    if exists and overwrite and backup_existing:
        if not target.is_file():
            raise SnapshotError("existing restore target is not a regular file")
        backup = Path(str(target) + f".pre-restore.{int(at)}.sqlite")
        if os.path.lexists(backup):
            raise SnapshotError(f"pre-restore backup already exists: {backup}")
        try:
            _online_backup(target, backup)
        except sqlite3.Error as exc:
            raise SnapshotError(f"pre-restore online backup failed: {exc}") from exc
        backup_path = str(backup)

    with tempfile.TemporaryDirectory(prefix=".lm-snap-restore-", dir=str(parent)) as stage_dir:
        staged = Path(stage_dir) / DB_MEMBER_NAME
        _extract_verified_db(bundle, staged)
        _unlink_sidecars(target)
        _replace_atomic(staged, target)
        _unlink_sidecars(target)
    return RestoreResult(
        ok=True,
        target_db_path=str(target),
        overwritten=bool(exists),
        backup_path=backup_path,
        manifest=verification.manifest,
    )


def _privacy_safe_side(manifest: SnapshotManifest) -> dict[str, Any]:
    counts = manifest.memory_counts
    return {
        "label": manifest.label,
        "created_at": manifest.created_at,
        "schema_version": manifest.schema_version,
        "db_sha256": manifest.db_sha256,
        "db_bytes": manifest.db_bytes,
        "companion_tables": list(manifest.companion_tables),
        "audit_head_hash": manifest.audit_head_hash,
        "audit_count": manifest.audit_count,
        "graph_edge_count": manifest.graph_edge_count,
        "memory_counts": {
            "total": int(counts.get("total", 0) or 0),
            "live": int(counts.get("live", 0) or 0),
            "forgotten": int(counts.get("forgotten", 0) or 0),
            "permanent_live": int(counts.get("permanent_live", 0) or 0),
            "by_scope": dict(counts.get("by_scope") or {}),
            "by_layer": dict(counts.get("by_layer") or counts.get("by_scope") or {}),
        },
        "doctor_ok": manifest.doctor_ok,
        "doctor_status": manifest.doctor_status,
        "doctor_summary": dict(manifest.doctor_summary),
    }


def _delta_map(left: Mapping[str, Any], right: Mapping[str, Any]) -> dict[str, int]:
    keys = set(left) | set(right)
    delta: dict[str, int] = {}
    for key in sorted(str(item) for item in keys):
        delta[key] = int(right.get(key, 0) or 0) - int(left.get(key, 0) or 0)
    return delta


def diff_snapshots(bundle_a: str | Path, bundle_b: str | Path) -> SnapshotDiff:
    """Return a privacy-safe structural diff of two verified snapshot bundles."""
    verified_a = verify_snapshot(bundle_a)
    verified_b = verify_snapshot(bundle_b)
    side_a = _privacy_safe_side(verified_a.manifest)
    side_b = _privacy_safe_side(verified_b.manifest)
    tables_a = set(verified_a.manifest.companion_tables)
    tables_b = set(verified_b.manifest.companion_tables)
    counts_a = side_a["memory_counts"]
    counts_b = side_b["memory_counts"]
    delta = {
        "memories_total": counts_b["total"] - counts_a["total"],
        "memories_live": counts_b["live"] - counts_a["live"],
        "memories_forgotten": counts_b["forgotten"] - counts_a["forgotten"],
        "memories_permanent_live": counts_b["permanent_live"] - counts_a["permanent_live"],
        "by_scope": _delta_map(counts_a["by_scope"], counts_b["by_scope"]),
        "by_layer": _delta_map(counts_a["by_layer"], counts_b["by_layer"]),
        "graph_edges": side_b["graph_edge_count"] - side_a["graph_edge_count"],
        "audit_events": side_b["audit_count"] - side_a["audit_count"],
        "companion_tables_added": sorted(tables_b - tables_a),
        "companion_tables_removed": sorted(tables_a - tables_b),
        "audit_head_changed": side_a["audit_head_hash"] != side_b["audit_head_hash"],
        "db_sha256_changed": side_a["db_sha256"] != side_b["db_sha256"],
    }
    return SnapshotDiff(ok=True, a=side_a, b=side_b, delta=delta)


def snapshot_readiness(db_path: str | Path) -> dict[str, Any]:
    """Privacy-safe readiness summary for taking a snapshot of ``db_path``."""
    path = Path(db_path)
    payload: dict[str, Any] = {
        "ready": False,
        "reason": "database_missing",
        "db_bytes": None,
        "wal_bytes": None,
        "shm_bytes": None,
        "wal_present": False,
        "journal_mode": None,
        "companion_tables": [],
        "audit_head_hash": None,
        "audit_count": 0,
        "audit_ok": None,
        "schema_version": None,
    }
    if not path.exists():
        return payload
    if not path.is_file() or path.is_symlink():
        payload["reason"] = "database_not_regular_file"
        return payload
    payload["db_bytes"] = path.stat().st_size
    wal = Path(str(path) + "-wal")
    shm = Path(str(path) + "-shm")
    payload["wal_present"] = wal.is_file()
    payload["wal_bytes"] = wal.stat().st_size if wal.is_file() else None
    payload["shm_bytes"] = shm.stat().st_size if shm.is_file() else None
    try:
        db = _connect_readonly(path)
    except (OSError, sqlite3.Error):
        payload["reason"] = "database_unreadable"
        return payload
    try:
        journal = db.execute("PRAGMA journal_mode").fetchone()
        payload["journal_mode"] = None if journal is None else str(journal[0])
        payload["schema_version"] = _pragma_int(db, "user_version")
        tables = _table_names(db)
        payload["companion_tables"] = [
            name for name in KNOWN_COMPANION_TABLES if name in tables
        ]
        quick = [str(row[0]) for row in db.execute("PRAGMA quick_check").fetchall()]
        if AUDIT_TABLE in tables:
            report = verify_chain(db_path_or_conn=db)
            payload["audit_head_hash"] = report.head_hash
            payload["audit_count"] = report.checked
            payload["audit_ok"] = report.ok
        if quick != ["ok"]:
            payload["reason"] = "integrity_check_failed"
            return payload
        if payload["schema_version"] != SCHEMA_VERSION:
            payload["reason"] = "schema_version_mismatch"
            return payload
        if payload["audit_ok"] is False:
            payload["reason"] = "audit_chain_broken"
            return payload
        payload["ready"] = True
        payload["reason"] = "ok"
        return payload
    except sqlite3.Error:
        payload["reason"] = "database_unreadable"
        return payload
    finally:
        db.close()


def default_snapshots_dir(db_path: str | Path) -> Path:
    return Path(db_path).resolve().parent / "snapshots"


def safe_bundle_name(name: Any) -> str:
    """Return a confined bundle filename or raise SnapshotError."""
    if not isinstance(name, str) or not name:
        raise SnapshotError("bundle name is required")
    if any(sep in name for sep in ("/", "\\", "..")):
        raise SnapshotError("bundle name must not contain path separators or '..'")
    if name.startswith(".") or name != Path(name).name:
        raise SnapshotError("bundle name must be a plain filename")
    if not name.endswith(".tar.gz"):
        raise SnapshotError("bundle name must end with .tar.gz")
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
    if any(char not in allowed for char in name):
        raise SnapshotError("bundle name contains unsupported characters")
    return name


def resolve_bundle_in_dir(snapshots_dir: str | Path, name: Any) -> Path:
    """Resolve ``name`` strictly inside ``snapshots_dir`` without following links."""
    folder = Path(snapshots_dir)
    filename = safe_bundle_name(name)
    candidate = folder / filename
    if candidate.is_symlink() or folder.is_symlink():
        raise SnapshotError("snapshot paths must not be symlinks")
    try:
        resolved_dir = folder.resolve()
        resolved = candidate.resolve()
    except OSError as exc:
        raise SnapshotError(f"cannot resolve snapshot path: {exc}") from exc
    if resolved.parent != resolved_dir:
        raise SnapshotError("bundle path escapes the snapshots directory")
    return candidate


def list_snapshot_bundles(snapshots_dir: str | Path) -> list[dict[str, Any]]:
    """List regular ``.tar.gz`` bundles in ``snapshots_dir`` with size and mtime."""
    folder = Path(snapshots_dir)
    if not folder.exists():
        return []
    if folder.is_symlink() or not folder.is_dir():
        raise SnapshotError("snapshots directory is not a regular directory")
    items: list[dict[str, Any]] = []
    for entry in sorted(folder.iterdir(), key=lambda item: item.name):
        if entry.is_symlink() or not entry.is_file():
            continue
        try:
            safe_bundle_name(entry.name)
        except SnapshotError:
            continue
        stat_result = entry.stat()
        items.append({
            "name": entry.name,
            "bytes": int(stat_result.st_size),
            "mtime": float(stat_result.st_mtime),
        })
    return items
