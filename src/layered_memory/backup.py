"""Local, whole-database backups for a trusted operator.

The archive contains raw SQLite data for every owner. Pass a password to
authenticate and encrypt it. Only restore backups from a trusted source.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import sqlite3
import stat
import sys
import tempfile
import time
import warnings
import zipfile
from collections.abc import Iterator
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any

from layered_memory import APP_ID, SCHEMA, SCHEMA_VERSION, __version__
from layered_memory.backup_crypto import MAX_PASSWORD_BYTES, archive_reader, archive_writer
from layered_memory.study_transaction import PAIR_TABLE, PairMismatch, check_pair, generation
from layered_memory.study_glossary import _GLOSSARY_SCHEMA, default_sidecar_path
from layered_memory.study_guardrail import _STUDY_SCHEMA

FORMAT = "layered-memory.backup.v1"
PRIMARY = "memory.db"
STUDY = "memory.study.db"
MANIFEST = "manifest.json"
_CHUNK = 1024 * 1024


class BackupError(ValueError):
    """Backup creation or validation failed. The target was not published."""


@contextmanager
def _backup_errors() -> Iterator[None]:
    try:
        yield
    except BackupError:
        raise
    except (OSError, sqlite3.Error, zipfile.BadZipFile, ValueError, EOFError,
            RecursionError, NotImplementedError) as exc:
        raise BackupError(str(exc)) from exc


def _read_only(path: Path, *, snapshot: bool = False) -> sqlite3.Connection:
    if not path.is_file():
        raise BackupError(f"Database file not found: {path}")
    # immutable is safe only on our private, complete, checkpointed copies.
    flags = "mode=ro&immutable=1" if snapshot else "mode=ro"
    db = sqlite3.connect(f"{path.resolve().as_uri()}?{flags}", uri=True, isolation_level=None)
    db.execute("PRAGMA trusted_schema = OFF")
    return db


def _copy_snapshots(sources: dict[str, Path], folder: Path) -> None:
    """Pin both read transactions before invoking the SQLite online backup API.

    A separate observer detects a primary commit between opening the first
    and second read snapshots. Retry that short window before copying pages.
    A read transaction on the primary alone cannot detect concurrent WAL commits.
    """
    with ExitStack() as stack:
        readers = {key: stack.enter_context(closing(_read_only(path))) for key, path in sources.items()}
        # In rollback-journal mode the first shared lock already prevents
        # commits. Opening another reader after a writer begins committing
        # can block that reader on our own shared lock. Only WAL needs it.
        observer = None
        if STUDY in sources and readers[PRIMARY].execute("PRAGMA journal_mode").fetchone()[0] == "wal":
            observer = stack.enter_context(closing(_read_only(sources[PRIMARY])))
        for attempt in range(3):
            before = observer.execute("PRAGMA data_version").fetchone() if observer else None
            for reader in readers.values():
                reader.execute("BEGIN")
                reader.execute("SELECT count(*) FROM sqlite_master").fetchone()
            if not observer or before == observer.execute("PRAGMA data_version").fetchone():
                try:
                    if STUDY in readers:
                        check_pair(generation(readers[PRIMARY]), generation(readers[STUDY]))
                except PairMismatch:
                    if attempt == 2:
                        raise
                else:
                    break
            for reader in readers.values():
                reader.rollback()
            # Allow a concurrent commit to finish before pinning both again.
            time.sleep(0.02)
        else:
            raise BackupError("Concurrent writes prevented a stable snapshot. Retry when idle.")

        last_progress = time.monotonic()

        def check_progress(status: int, remaining: int, total: int) -> None:
            nonlocal last_progress
            if status in (5, 6):  # SQLITE_BUSY, SQLITE_LOCKED (also on Python 3.10)
                if time.monotonic() - last_progress > 10:
                    raise BackupError("Database stayed busy during backup")
            else:
                last_progress = time.monotonic()

        for name, reader in readers.items():
            with closing(sqlite3.connect(folder / name)) as dest:
                reader.backup(dest, pages=256, progress=check_progress)


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute("SELECT * FROM pragma_table_info(?)", (table,))}


def _check_sqlite(db: sqlite3.Connection, name: str) -> None:
    if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
        raise BackupError(f"SQLite integrity check failed for {name}")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise BackupError(f"Foreign key check failed for {name}")


def _check_schema(db: sqlite3.Connection, schema: str, name: str) -> None:
    # Compare with the actual schema, allowing older StudyLedger databases
    # that will acquire these two columns on the next normal open.
    migratable = {"study_cards": {"concepts_auto"}, "review_attempts": {"memory_version"}}
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(schema)
        for (table,) in reference.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            required = _columns(reference, table) - migratable.get(table, set())
            if not required <= _columns(db, table):
                raise BackupError(f"Missing table or columns in {name}: {table}")


def _validate_snapshots(folder: Path, with_study: bool) -> None:
    with closing(_read_only(folder / PRIMARY, snapshot=True)) as primary:
        identity = (primary.execute("PRAGMA application_id").fetchone()[0],
                    primary.execute("PRAGMA user_version").fetchone()[0])
        if identity != (APP_ID, SCHEMA_VERSION):
            raise BackupError(f"Expected a Layered Memory schema v{SCHEMA_VERSION} database")
        _check_schema(primary, SCHEMA, PRIMARY)
        _check_sqlite(primary, PRIMARY)
        if not with_study:
            if generation(primary) is not None:
                raise BackupError("Missing paired StudyLedger database")
            return
        with closing(_read_only(folder / STUDY, snapshot=True)) as study:
            _check_sqlite(study, STUDY)
            check_pair(generation(primary), generation(study))
            tables = {row[0] for row in study.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "study_terms" in tables:
                _check_schema(study, _GLOSSARY_SCHEMA, STUDY)
            if tables & {"study_cards", "review_attempts", "review_schedule", "correction_logs", "study_preferences"}:
                _check_schema(study, _STUDY_SCHEMA, STUDY)
                # Check the relationship without logging owner IDs or card text.
                uri = (folder / PRIMARY).resolve().as_uri() + "?mode=ro&immutable=1"
                study.execute("ATTACH DATABASE ? AS primary_db", (uri,))
                orphan = study.execute(
                    """SELECT 1 FROM study_cards AS c
                       LEFT JOIN primary_db.memories AS m ON m.id = c.memory_id AND m.owner = c.owner
                       WHERE m.id IS NULL LIMIT 1"""
                ).fetchone()
                if orphan:
                    raise BackupError("StudyLedger cards do not match the primary database")
                missing = study.execute(
                    """SELECT 1 FROM study_cards c LEFT JOIN review_schedule s
                       USING(memory_id, owner, course_id) WHERE s.memory_id IS NULL
                       UNION ALL
                       SELECT 1 FROM review_schedule s LEFT JOIN study_cards c
                       USING(memory_id, owner, course_id) WHERE c.memory_id IS NULL LIMIT 1"""
                ).fetchone()
                if missing:
                    raise BackupError("StudyLedger cards and review schedules do not match")
            elif "study_terms" not in tables:
                raise BackupError("Not a StudyLedger sidecar database")


def _digest(source: IO[bytes], dest: IO[bytes] | None = None) -> dict[str, Any]:
    checksum = hashlib.sha256()
    size = 0
    while chunk := source.read(_CHUNK):
        checksum.update(chunk)
        size += len(chunk)
        if dest is not None:
            dest.write(chunk)
    return {"size": size, "sha256": checksum.hexdigest()}


def _require_new_target(target: Path) -> None:
    if os.path.lexists(target):
        raise BackupError(f"Refusing to overwrite existing target: {target}")
    if not target.parent.is_dir():
        raise BackupError(f"Target parent directory does not exist: {target.parent}")


def create_backup(
    db_path: str | Path,
    archive_path: str | Path,
    *,
    sidecar_path: str | Path | None = None,
    include_study: bool = True,
    password: str | bytes | None = None,
) -> dict[str, Any]:
    """Publish a new snapshot. A supplied password always requires encryption."""
    db, target = Path(db_path).resolve(), Path(archive_path)
    _require_new_target(target)
    sources = {PRIMARY: db}
    if not include_study and sidecar_path is not None:
        raise BackupError("Cannot specify a sidecar in primary-only mode")
    if include_study:
        sidecar = Path(sidecar_path) if sidecar_path is not None else default_sidecar_path(db)
        if sidecar_path is not None or os.path.lexists(sidecar):
            if not sidecar.is_file() or (db.is_file() and sidecar.samefile(db)):
                raise BackupError("Expected a separate StudyLedger sidecar file")
            sources[STUDY] = sidecar

    # SQLite can create these files on a later connection even when absent now.
    destination = target.parent.resolve() / target.name
    for path in (default_sidecar_path(db), *sources.values()):
        resolved = path.resolve()
        if any(destination == Path(str(resolved) + suffix) for suffix in ("", "-wal", "-shm", "-journal")):
            raise BackupError(f"Reserved SQLite path: {target}")

    # Plain SQLite snapshots stay in private system scratch space, even when
    # exporting an encrypted archive to removable or shared storage.
    with (_backup_errors(), tempfile.TemporaryDirectory(prefix="lm-snapshot-") as tmp,
          tempfile.TemporaryDirectory(dir=target.parent, prefix=".lm-create-") as out):
        folder = Path(tmp)
        _copy_snapshots(sources, folder)
        if STUDY not in sources:
            with closing(_read_only(folder / PRIMARY, snapshot=True)) as snapshot:
                paired = generation(snapshot) is not None
            if paired and include_study:
                raise BackupError("Paired StudyLedger database missing. Supply --sidecar or --primary-only")
            if paired:
                # Explicit single-file restores must be able to start a new
                # ledger. Detach the marker on the disposable copy only.
                with closing(sqlite3.connect(folder / PRIMARY)) as standalone:
                    standalone.execute(f"DROP TABLE main.{PAIR_TABLE}")
                    standalone.commit()
        _validate_snapshots(folder, STUDY in sources)
        files = {}
        for name in sources:
            with (folder / name).open("rb") as stream:
                files[name] = _digest(stream)
        manifest = {
            "format": FORMAT,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "package_version": __version__,
            "schema_version": SCHEMA_VERSION,
            "files": files,
        }
        staged = Path(out) / "snapshot.lmb"
        with staged.open("xb") as output:
            os.chmod(staged, 0o600)
            with (archive_writer(output, password) as stream_out,
                  zipfile.ZipFile(stream_out, "w", compression=zipfile.ZIP_STORED) as archive):
                archive.writestr(MANIFEST, json.dumps(manifest, sort_keys=True))
                for name in sources:
                    archive.write(folder / name, arcname=name)
            output.flush()
            os.fsync(output.fileno())
        # Link rather than replace so even a concurrent creator wins safely.
        os.link(staged, target)
        return manifest


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise BackupError("Duplicate manifest keys")
    return result


def _manifest(archive: zipfile.ZipFile) -> dict[str, Any]:
    members = archive.infolist()
    names = {entry.filename for entry in members}
    if len(members) != len(names) or names not in ({MANIFEST, PRIMARY}, {MANIFEST, PRIMARY, STUDY}):
        raise BackupError("Unexpected, missing or duplicate archive members")
    for entry in members:
        mode = stat.S_IFMT(entry.external_attr >> 16)
        if (entry.orig_filename != entry.filename or mode not in (0, stat.S_IFREG)
                or entry.compress_type != zipfile.ZIP_STORED or entry.compress_size != entry.file_size
                or entry.flag_bits & 1):
            raise BackupError("Expected plain, uncompressed regular files")
    if archive.getinfo(MANIFEST).file_size > 65536:
        raise BackupError("Backup manifest too large")
    data = json.loads(archive.read(MANIFEST).decode("utf-8"), object_pairs_hook=_unique_keys)
    if (not isinstance(data, dict) or data.get("format") != FORMAT
            or type(data.get("schema_version")) is not int or data["schema_version"] != SCHEMA_VERSION):
        raise BackupError("Unknown backup format or schema version")
    if (set(data) != {"files", "format", "schema_version", "created_at", "package_version"}
            or not isinstance(data["package_version"], str) or not isinstance(data["created_at"], str)):
        raise BackupError("Invalid backup manifest metadata")
    datetime.fromisoformat(data["created_at"])
    files = data["files"]
    if not isinstance(files, dict) or set(files) != names - {MANIFEST}:
        raise BackupError("Manifest does not match the archived files")
    for name, info in files.items():
        if (not isinstance(info, dict) or type(info.get("size")) is not int
                or info["size"] != archive.getinfo(name).file_size):
            raise BackupError(f"Invalid size for {name}")
    return data


def _unpack_checked(archive_path: Path, folder: Path, password: str | bytes | None) -> dict[str, Any]:
    # Use a single open archive and the same bytes for validation and restore.
    # Only write fixed names. Never extract paths from ZIP metadata.
    if not archive_path.is_file():
        raise BackupError(f"Archive file not found: {archive_path}")
    with (archive_path.open("rb") as source, archive_reader(source, password) as stream,
          zipfile.ZipFile(stream) as archive):
        manifest = _manifest(archive)
        for name, expected in manifest["files"].items():
            target = folder / name
            with archive.open(name) as reader, target.open("xb") as writer:
                os.chmod(target, 0o600)
                if _digest(reader, writer) != expected:
                    raise BackupError(f"Checksum mismatch for {name}")
                writer.flush()
                os.fsync(writer.fileno())
    _validate_snapshots(folder, STUDY in manifest["files"])
    return manifest


def verify_backup(archive_path: str | Path, *, password: str | bytes | None = None) -> dict[str, Any]:
    """Check archive structure, file digests, SQLite integrity and database pairing."""
    with _backup_errors(), tempfile.TemporaryDirectory(prefix="lm-verify-") as tmp:
        return _unpack_checked(Path(archive_path), Path(tmp), password)


def restore_backup(
    archive_path: str | Path, target_dir: str | Path, *, password: str | bytes | None = None,
) -> dict[str, Any]:
    """Validate in a private sibling directory, then publish the complete pair."""
    target = Path(target_dir)
    _require_new_target(target)
    with _backup_errors(), tempfile.TemporaryDirectory(dir=target.parent, prefix=".lm-restore-") as tmp:
        stage = Path(tmp) / "restored"
        stage.mkdir(mode=0o700)
        manifest = _unpack_checked(Path(archive_path), stage, password)
        _require_new_target(target)
        stage.rename(target)
        return manifest


def _password(ns: argparse.Namespace) -> str | bytes | None:
    if ns.password_file is not None:
        if str(ns.password_file) == "-":
            data = sys.stdin.buffer.read(MAX_PASSWORD_BYTES + 3)
        else:
            with ns.password_file.open("rb") as source:
                data = source.read(MAX_PASSWORD_BYTES + 3)
        data = data.removesuffix(b"\n").removesuffix(b"\r")
        if b"\n" in data or b"\r" in data or len(data) > MAX_PASSWORD_BYTES or not data.strip():
            raise BackupError("Password file must contain one nonblank line of at most 4096 bytes")
        return data
    if not ns.encrypt:
        return None
    # getpass normally falls back to echoing on stdin. Fail closed instead.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            password = getpass.getpass("Backup password: ")
            if ns.command == "create" and password != getpass.getpass("Repeat backup password: "):
                raise BackupError("Passwords do not match")
        except (getpass.GetPassWarning, EOFError) as exc:
            raise BackupError("No secure terminal available. Use --password-file") from exc
    return password


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="layered-memory-backup",
        description="Full SQLite backups of all owners and private text. Use --encrypt "
                    "or --password-file for authenticated encryption.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser(
        "create", help="Back up the primary and any existing StudyLedger sidecar",
        description="Back up all owners. Without --encrypt or --password-file, the archive is plaintext.",
    )
    create.add_argument("--db", type=Path, required=True)
    create.add_argument("-o", "--output", type=Path, required=True, help="New archive path")
    mode = create.add_mutually_exclusive_group()
    mode.add_argument("--sidecar", type=Path, help="Explicit StudyLedger database to include")
    mode.add_argument("--primary-only", action="store_true", help="Omit the StudyLedger sidecar")
    verify = sub.add_parser("verify", help="Validate the archive and SQLite databases without restoring")
    verify.add_argument("archive", type=Path)
    restore = sub.add_parser("restore", help="Restore trusted data into a new directory")
    restore.add_argument("archive", type=Path)
    restore.add_argument("--to", type=Path, required=True, help="New destination directory")
    for command in (create, verify, restore):
        command.allow_abbrev = False
        credentials = command.add_mutually_exclusive_group()
        credentials.add_argument("--encrypt", action="store_true", help="Prompt securely for a password")
        credentials.add_argument("--password-file", type=Path, metavar="PATH",
                                 help="Use encryption with a single-line password file ('-' reads stdin)")
    ns = parser.parse_args(argv)
    try:
        password = _password(ns)
        if ns.command == "create":
            if password is None:
                print("Warning: unencrypted archive of all owners. Use --encrypt or --password-file.",
                      file=sys.stderr)
            result = create_backup(ns.db, ns.output, sidecar_path=ns.sidecar,
                                   include_study=not ns.primary_only, password=password)
        elif ns.command == "verify":
            result = verify_backup(ns.archive, password=password)
        else:
            result = restore_backup(ns.archive, ns.to, password=password)
    except (BackupError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
