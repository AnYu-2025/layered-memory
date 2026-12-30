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
import re
import secrets
import sqlite3
import stat
import sys
import tempfile
import time
import warnings
import zipfile
from collections.abc import Callable, Iterator
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any, NoReturn

from layered_memory import APP_ID, SCHEMA, SCHEMA_VERSION, __version__
from layered_memory.backup_crypto import (
    MAX_PASSWORD_BYTES, EncryptionUnavailable, archive_reader, archive_writer, password_bytes,
)
from layered_memory.backup_retention import RetentionPolicy
from layered_memory.study_transaction import PAIR_TABLE, PairMismatch, check_pair, generation
from layered_memory.study_glossary import _GLOSSARY_SCHEMA, default_sidecar_path
from layered_memory.study_guardrail import _STUDY_SCHEMA

FORMAT = "layered-memory.backup.v1"
PRIMARY = "memory.db"
STUDY = "memory.study.db"
MANIFEST = "manifest.json"
_CHUNK = 1024 * 1024


class BackupError(ValueError):
    """A backup operation or validation failed."""

    alert_code: str | None = None


@contextmanager
def _backup_errors(*, alert_code: str | None = None) -> Iterator[None]:
    try:
        yield
    except BackupError as exc:
        exc.alert_code = exc.alert_code or alert_code
        raise
    except (OSError, sqlite3.Error, zipfile.BadZipFile, ValueError, EOFError,
            RecursionError, NotImplementedError) as exc:
        failure = BackupError(str(exc))
        failure.alert_code = "encryption_unavailable" if isinstance(exc, EncryptionUnavailable) else alert_code
        raise failure from exc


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
    migratable = {"study_cards": {"concepts_auto", "thumbnail_data_url"}, "review_attempts": {"memory_version"}}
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


def _guard_sqlite_paths(target: Path, sources: dict[str, Path]) -> None:
    db = sources[PRIMARY]
    # SQLite can create these files on a later connection even when absent now.
    destination = target.parent.resolve() / target.name
    for path in (default_sidecar_path(db), *sources.values()):
        resolved = path.resolve()
        if any(destination == Path(str(resolved) + suffix) for suffix in ("", "-wal", "-shm", "-journal")):
            raise BackupError(f"Reserved SQLite path: {target}")


def _source_files(
    db: Path, sidecar_path: str | Path | None, include_study: bool = True,
) -> dict[str, Path]:
    sources = {PRIMARY: db}
    if not include_study and sidecar_path is not None:
        raise BackupError("Cannot specify a sidecar in primary-only mode")
    if include_study:
        sidecar = Path(sidecar_path) if sidecar_path is not None else default_sidecar_path(db)
        if sidecar_path is not None or os.path.lexists(sidecar):
            if not sidecar.is_file() or (db.is_file() and sidecar.samefile(db)):
                raise BackupError("Expected a separate StudyLedger sidecar file")
            sources[STUDY] = sidecar
    return sources


def _prepare_snapshot(sources: dict[str, Path], folder: Path, *, primary_only: bool = False) -> None:
    _copy_snapshots(sources, folder)
    if STUDY not in sources:
        with closing(_read_only(folder / PRIMARY, snapshot=True)) as snapshot:
            paired = generation(snapshot) is not None
        if paired and not primary_only:
            raise BackupError("Paired StudyLedger database missing. Supply --sidecar or --primary-only")
        if paired:
            # Explicit single-file restores must be able to start a new
            # ledger. Detach the marker on the disposable copy only.
            with closing(sqlite3.connect(folder / PRIMARY)) as standalone:
                standalone.execute(f"DROP TABLE main.{PAIR_TABLE}")
                standalone.commit()
    _validate_snapshots(folder, STUDY in sources)


def _file_digests(folder: Path, sources: dict[str, Path]) -> dict[str, dict[str, Any]]:
    files = {}
    for name in sources:
        with (folder / name).open("rb") as stream:
            files[name] = _digest(stream)
    return files


def _publish_archive(
    target: Path, folder: Path, manifest: dict[str, Any], password: str | bytes | None,
    *, verify_output: bool = False,
) -> None:
    """Publish only after closing the authenticated stream and syncing the file."""
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".lm-create-") as out:
        staged = Path(out) / "snapshot.lmb"
        with staged.open("xb") as output:
            os.chmod(staged, 0o600)
            with (archive_writer(output, password) as stream_out,
                  zipfile.ZipFile(stream_out, "w", compression=zipfile.ZIP_STORED) as archive):
                archive.writestr(MANIFEST, json.dumps(manifest, sort_keys=True))
                for name in manifest["files"]:
                    archive.write(folder / name, arcname=name)
            output.flush()
            os.fsync(output.fileno())
        if verify_output and verify_backup(staged, password=password) != manifest:
            raise BackupError("Re-encrypted archive does not match the verified input")
        # Link rather than replace so even a concurrent creator wins safely.
        os.link(staged, target)


def create_backup(
    db_path: str | Path,
    archive_path: str | Path,
    *,
    sidecar_path: str | Path | None = None,
    include_study: bool = True,
    password: str | bytes | None = None,
    scratch_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Publish a snapshot. A custom scratch directory must be private to the caller."""
    db, target = Path(db_path).resolve(), Path(archive_path)
    _require_new_target(target)
    sources = _source_files(db, sidecar_path, include_study)
    _guard_sqlite_paths(target, sources)
    # Plain SQLite snapshots stay in private system scratch space even
    # when exporting encrypted backups to removable or shared storage.
    with _backup_errors(), tempfile.TemporaryDirectory(prefix="lm-snapshot-", dir=scratch_dir) as tmp:
        folder = Path(tmp)
        _prepare_snapshot(sources, folder, primary_only=not include_study)
        manifest = {
            "format": FORMAT,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "package_version": __version__,
            "schema_version": SCHEMA_VERSION,
            "files": _file_digests(folder, sources),
        }
        _publish_archive(target, folder, manifest, password)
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
    # Reports may be retained by automation. Do not echo arbitrary metadata
    # or a parsing exception containing the original timestamp.
    timestamp = data["created_at"]
    if (len(data["package_version"]) > 64 or
            not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}(?:(?:a|b|rc|\.post|\.dev)[0-9]+)*",
                             data["package_version"]) or
            not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)",
                             timestamp, re.ASCII)):
        raise BackupError("Invalid backup manifest metadata")
    try:
        datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        raise BackupError("Invalid backup creation time") from None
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


def verify_backup(
    archive_path: str | Path, *, password: str | bytes | None = None,
    scratch_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Check structure, digests, SQLite integrity and pairing using private scratch space."""
    with _backup_errors(), tempfile.TemporaryDirectory(prefix="lm-verify-", dir=scratch_dir) as tmp:
        return _unpack_checked(Path(archive_path), Path(tmp), password)


def rekey_backup(
    archive_path: str | Path, output_path: str | Path, *,
    new_password: str | bytes, password: str | bytes | None = None,
) -> dict[str, Any]:
    """Seal a legacy backup or rotate its password into a new encrypted file.

    Repack the verified private copies, never a second read of the input path.
    The original timestamp and the exact SQLite bytes remain unchanged.
    """
    target = Path(output_path)
    _require_new_target(target)
    with _backup_errors(), tempfile.TemporaryDirectory(prefix="lm-rekey-") as tmp:
        key = password_bytes(new_password)
        if password is not None and secrets.compare_digest(password_bytes(password), key):
            raise BackupError("Choose a different new backup password")
        folder = Path(tmp)
        manifest = _unpack_checked(Path(archive_path), folder, password)
        _publish_archive(target, folder, manifest, key, verify_output=True)
        return manifest


def _reference_state(
    sources: dict[str, Path], observers: dict[str, sqlite3.Connection],
) -> dict[str, tuple[int, int, int]]:
    """Detect file replacement as well as SQLite commits, including WAL."""
    result = {}
    for name, path in sources.items():
        info = path.stat()
        version = observers[name].execute("PRAGMA data_version").fetchone()[0]
        result[name] = (info.st_dev, info.st_ino, version)
    return result


@contextmanager
def _watch_reference(
    against: str | Path, sidecar_path: str | Path | None,
) -> Iterator[tuple[dict[str, Path], Callable[[], None]]]:
    # Keep the observers open through the last check before publication.
    # No write access to the reference is needed, even in WAL mode.
    db = Path(against).resolve()
    sources = _source_files(db, sidecar_path)
    with ExitStack() as stack:
        observers = {name: stack.enter_context(closing(_read_only(path))) for name, path in sources.items()}
        before = _reference_state(sources, observers)

        def check_unchanged() -> None:
            if (Path(against).resolve() != db or _source_files(db, sidecar_path) != sources
                    or _reference_state(sources, observers) != before):
                raise BackupError("Reference databases changed during comparison. Run plan again")

        yield sources, check_unchanged


def _restore_report(
    candidate: Path, manifest: dict[str, Any], sources: dict[str, Path],
) -> dict[str, Any]:
    from layered_memory.recovery import compare_snapshots

    with tempfile.TemporaryDirectory(prefix="lm-reference-") as tmp:
        reference = Path(tmp)
        _prepare_snapshot(sources, reference)
        comparison = compare_snapshots(candidate, reference)
        current_files = _file_digests(reference, sources)
        archived_files = manifest["files"]
        fingerprint = {
            "format": "layered-memory.restore-plan.v1",
            "archive": manifest,
            "reference": current_files,
            "comparison": comparison,
        }
        encoded = json.dumps(fingerprint, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return {
            "plan_id": hashlib.sha256(encoded).hexdigest(),
            "archive_created_at": manifest["created_at"],
            "database_bytes": sum(entry["size"] for entry in archived_files.values()),
            "files_changed": [
                name for name in (PRIMARY, STUDY) if archived_files.get(name) != current_files.get(name)
            ],
            "archive_has_study": STUDY in archived_files,
            "reference_has_study": STUDY in sources,
            **comparison,
        }


def plan_restore(
    archive_path: str | Path, *, against: str | Path,
    sidecar_path: str | Path | None = None, password: str | bytes | None = None,
) -> dict[str, Any]:
    """Compare a verified archive with an existing live pair, returning counts only."""
    with _backup_errors(), tempfile.TemporaryDirectory(prefix="lm-plan-") as tmp:
        candidate = Path(tmp)
        manifest = _unpack_checked(Path(archive_path), candidate, password)
        with _watch_reference(against, sidecar_path) as (sources, check_unchanged):
            report = _restore_report(candidate, manifest, sources)
            check_unchanged()
            return report


def restore_backup(
    archive_path: str | Path, target_dir: str | Path, *, password: str | bytes | None = None,
    against: str | Path | None = None, sidecar_path: str | Path | None = None,
    expected_plan_id: str | None = None,
) -> dict[str, Any]:
    """Publish a verified copy into a new directory, optionally checking a prior plan."""
    from layered_memory.backup_files import verify_restored_files
    from layered_memory.backup_publish import publish_restored_directory, restore_workspace

    if against is None:
        if expected_plan_id is not None or sidecar_path is not None:
            raise BackupError("--expect-plan and --sidecar require --against")
    elif not isinstance(expected_plan_id, str) or not expected_plan_id.strip():
        raise BackupError("Guarded restore requires --expect-plan from a previous plan")
    target = Path(target_dir)
    _require_new_target(target)
    with _backup_errors(), ExitStack() as stack, restore_workspace(target.parent) as tmp:
        check_unchanged = None
        if against is not None:
            sources, check_unchanged = stack.enter_context(_watch_reference(against, sidecar_path))
            _guard_sqlite_paths(target, sources)
        stage = tmp / "restored"
        stage.mkdir(mode=0o700)
        manifest = _unpack_checked(Path(archive_path), stage, password)
        if check_unchanged is not None:
            report = _restore_report(stage, manifest, sources)
            if expected_plan_id != report["plan_id"]:
                raise BackupError("Restore plan changed or invalid. Run plan again")
            if report["blocked"]:
                raise BackupError("Restore blocked by safety checks: " + ", ".join(report["blockers"]))
        check_restored = verify_restored_files(stage, manifest["files"])
        _require_new_target(target)
        if check_unchanged is not None:
            check_unchanged()
        check_restored()
        publish_restored_directory(stage, target)
        return manifest


def _password_file(path: Path) -> bytes:
    if str(path) == "-":
        data = sys.stdin.buffer.read(MAX_PASSWORD_BYTES + 3)
    else:
        with path.open("rb") as source:
            data = source.read(MAX_PASSWORD_BYTES + 3)
    data = data.removesuffix(b"\n").removesuffix(b"\r")
    if b"\n" in data or b"\r" in data or len(data) > MAX_PASSWORD_BYTES or not data.strip():
        raise BackupError("Password file must contain one nonblank line of at most 4096 bytes")
    return data


def _prompt_password(*, confirm: bool, new: bool = False) -> str:
    # getpass normally falls back to echoing on stdin. Fail closed instead.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            password = getpass.getpass("New backup password: " if new else "Backup password: ")
            if confirm and password != getpass.getpass("Repeat backup password: "):
                raise BackupError("Passwords do not match")
        except (getpass.GetPassWarning, EOFError) as exc:
            raise BackupError("No secure terminal available. Use a password file") from exc
    return password


def _alert(ns: argparse.Namespace, code: str) -> None:
    from layered_memory.backup_alerts import emit_alert

    def guard_directory(directory: Path) -> None:
        # Even a credentials failure can trigger this before SQLite is opened.
        # An alert must never occupy a reserved database path or initialize the
        # very repository or restore destination that the command failed to use.
        target = directory.resolve()
        for option, path in vars(ns).items():
            if isinstance(path, Path) and option != "alert_dir" and target.is_relative_to(path.resolve()):
                raise BackupError("Alert directory overlaps an operation path")
        db = getattr(ns, "db", None) or getattr(ns, "against", None)
        if db is not None:
            sources = {PRIMARY: db.resolve()}
            if ns.sidecar is not None:
                sources[STUDY] = ns.sidecar
            _guard_sqlite_paths(target, sources)

    emit_alert(ns.command, code, alert_dir=ns.alert_dir, webhook_file=ns.alert_webhook_file,
               check_directory=guard_directory)


def _print_result(data: dict[str, Any], *, compact: bool = False) -> None:
    with _backup_errors(alert_code="output_failed"):
        print(json.dumps(data, indent=None if compact else 2), flush=True)


def _run_recovery(ns: argparse.Namespace) -> int:
    with _backup_errors(alert_code="credentials_failed"):
        key = _password_file(ns.password_file)
    if ns.command == "points":
        from layered_memory.backup_points import list_recovery_points

        result = list_recovery_points(ns.dir, password=key, at_or_before=ns.at_or_before,
                                      limit=ns.limit, lock_wait_seconds=ns.lock_wait_seconds)
        problem = "points_unavailable" if result["status"] != "ok" else None
    else:
        from layered_memory.backup_recover import recover_backup

        result = recover_backup(
            ns.dir, ns.to, password=key, point_id=ns.point_id, at_or_before=ns.at_or_before,
            require_study=ns.require_study, require_drill=ns.require_drill, against=ns.against,
            sidecar_path=ns.sidecar, execute=ns.execute, expected_plan_id=ns.expect_plan,
            lock_wait_seconds=ns.lock_wait_seconds,
        )
        problem = "recovery_blocked" if result["blocked"] else None
    del key
    _print_result(result)
    if problem:
        _alert(ns, problem)
        return 1
    return 0


def _run_schedule(ns: argparse.Namespace) -> int:
    from layered_memory.backup_auto import auto_backup, drill_latest, prune_backups

    with _backup_errors(alert_code="configuration_failed"):
        if ns.command == "auto" and ns.watch and str(ns.password_file) == "-":
            raise BackupError("--watch requires a reusable password file")
        if ns.command in {"auto", "prune"}:
            policy = RetentionPolicy(**{key: getattr(ns, key) for key in asdict(RetentionPolicy())})
    while True:
        with _backup_errors(alert_code="credentials_failed"):
            key = _password_file(ns.password_file)
        if ns.command == "health":
            from layered_memory.backup_health import check_backup_health

            result = check_backup_health(
                ns.dir, password=key, max_age_hours=ns.max_age_hours, min_copies=ns.min_copies,
                min_free_mib=ns.min_free_mib, require_study=ns.require_study, require_drill=ns.require_drill,
            )
        elif ns.command == "drill":
            if ns.dir is not None:
                result = drill_latest(ns.dir, password=key)
            else:
                from layered_memory.backup_drill import drill_backup
                result = drill_backup(ns.archive, password=key)
        elif ns.command == "prune":
            result = prune_backups(ns.dir, password=key, policy=policy, execute=ns.execute,
                                   expected_plan_id=ns.expect_plan)
        else:
            result = auto_backup(ns.db, ns.dir, password=key, policy=policy, prune=ns.prune,
                                 sidecar_path=ns.sidecar, include_study=not ns.primary_only,
                                 interval_hours=ns.interval_hours, drill=ns.drill,
                                 lock_wait_seconds=ns.lock_wait_seconds)
        del key
        _print_result(result, compact=True)
        if ns.command == "health" and result["status"] != "ok":
            _alert(ns, "unhealthy")
            return 1
        if ns.command != "auto" or not ns.watch:
            return 0
        time.sleep(max(1, min(86400, result["due_in_seconds"])))


def _print_metrics(result: dict[str, Any]) -> None:
    from layered_memory.backup_metrics import prometheus_metrics

    with _backup_errors(alert_code="output_failed"):
        text = prometheus_metrics(result)
        # Use LF and ASCII even when a redirected terminal defaults to CRLF
        # or a non-UTF-8 encoding. Embedded CLI users may provide a StringIO.
        stream = getattr(sys.stdout, "buffer", None)
        written = stream.write(text.encode("ascii")) if stream is not None else sys.stdout.write(text)
        if written != len(text):
            raise BackupError("Incomplete metric output")
        sys.stdout.flush()


def _run_monitor(ns: argparse.Namespace) -> int:
    from layered_memory.backup_alerts import _stderr
    from layered_memory.backup_auto import _LockBusy
    from layered_memory.backup_incident import IncidentPolicy
    from layered_memory.backup_monitor import monitor_backups, monitor_status, retry_notifications

    if ns.command == "monitor-status":
        result = monitor_status(ns.state_dir, max_check_age_minutes=ns.max_check_age_minutes,
                                max_pending_age_minutes=ns.max_pending_age_minutes,
                                lock_wait_seconds=ns.lock_wait_seconds)
        if ns.format == "prometheus":
            _print_metrics(result)
        else:
            _print_result(result)
        # A freshness-only probe can watch a live but unhealthy monitor.
        if ns.fail_on_error and result["status"] != "ok":
            return 1
        if ns.max_check_age_minutes is not None or ns.max_pending_age_minutes is not None:
            return int(result["check_overdue"] or result["delivery_overdue"] or result["clock_rollback"])
        return 0
    with _backup_errors(alert_code="configuration_failed"):
        policy = IncidentPolicy(ns.fail_after, ns.recover_after, ns.remind_hours)
        if ns.command == "monitor":
            if ns.watch and str(ns.password_file) == "-":
                raise BackupError("--watch requires a reusable password file")
            if ns.check_minutes is not None and (not ns.watch or not 1 <= ns.check_minutes <= 1440):
                raise BackupError("--check-minutes requires --watch and an interval of 1 to 1440 minutes")
    options: dict[str, Any] = {
        "policy": policy, "max_age_hours": ns.max_age_hours, "min_copies": ns.min_copies,
        "min_free_mib": ns.min_free_mib, "require_study": ns.require_study, "require_drill": ns.require_drill,
        "alert_dir": ns.alert_dir, "webhook_file": ns.alert_webhook_file, "lock_wait_seconds": ns.lock_wait_seconds,
    }
    if ns.command == "monitor-retry":
        result = retry_notifications(ns.dir, ns.state_dir, execute=ns.execute, limit=ns.limit, **options)
        _print_result(result)
        return 2 if ns.execute and result["pending"] else 0
    deferred = False
    while True:
        try:
            result = monitor_backups(ns.dir, ns.state_dir, password_file=ns.password_file, **options)
        except _LockBusy:
            if not ns.watch:
                raise
            # A concurrent retry can outlast the lock wait. It must not stop
            # the watcher or produce a synthetic health observation.
            if not deferred:
                _stderr(json.dumps({"event": "monitor_deferred", "code": "state_busy", "retry_in_seconds": 30}))
            deferred = True
            time.sleep(30)
            continue
        deferred = False
        _print_result(result, compact=True)
        if not ns.watch:
            if result["pending"]:
                return 2
            return 0 if result["status"] == "ok" else 1
        time.sleep((ns.check_minutes or 60) * 60)


class _RecoveryParser(argparse.ArgumentParser):
    """Malformed recovery options can contain sensitive paths or misplaced secrets."""

    def error(self, message: str) -> NoReturn:
        from layered_memory.backup_alerts import _stderr

        _stderr(json.dumps({"event": "invalid_arguments", "code": "configuration_failed"}))
        raise SystemExit(2)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    parser_class = _RecoveryParser if args and args[0] in ("points", "recover") else argparse.ArgumentParser
    parser = parser_class(
        prog="layered-memory-backup",
        description="Full SQLite backups of all owners and private text. Authenticated encryption requires "
                    "layered-memory[backup] and --encrypt or --password-file.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser(
        "create", help="Back up the primary and any existing StudyLedger sidecar",
        description="Back up all owners. Without --encrypt or --password-file, the archive is plaintext.",
    )
    create.add_argument("-o", "--output", type=Path, required=True, help="New archive path")
    auto = sub.add_parser("auto", allow_abbrev=False, help="Create an encrypted backup when due")
    for command in (create, auto):
        command.add_argument("--db", type=Path, required=True)
        mode = command.add_mutually_exclusive_group()
        mode.add_argument("--sidecar", type=Path, help="Explicit StudyLedger database to include")
        mode.add_argument("--primary-only", action="store_true", help="Omit the StudyLedger sidecar")
    auto.add_argument("--interval-hours", default=24, type=int, help="Minimum interval in hours (default 24)")
    auto.add_argument("--lock-wait-seconds", type=int, default=0,
                      help="Wait up to 300 seconds for the backup directory lock (default 0)")
    auto.add_argument("--watch", action="store_true", help="Run in the foreground, rechecking when due")
    auto.add_argument("--prune", action="store_true",
                      help="Apply retention after each new verified backup. Deletes expired managed files")
    auto.add_argument("--drill", action="store_true",
                      help="Rehearse each new backup before pruning and retry unfinished drills")
    health = sub.add_parser("health", allow_abbrev=False,
                            help="Verify every managed backup and check recovery readiness")
    monitor = sub.add_parser("monitor", allow_abbrev=False,
                             help="Track health across checks and deliver failure and recovery notifications")
    status = sub.add_parser("monitor-status", allow_abbrev=False, help="Read the last check and delivery backlog")
    retry = sub.add_parser("monitor-retry", allow_abbrev=False,
                           help="Preview or retry pending notifications without another health check",
                           description="Use the monitor's original directory, thresholds and notification targets. "
                                       "No backup password or archive scan is needed. Preview by default.")
    retry.add_argument("--execute", action="store_true", help="Deliver queued notifications to their original channels")
    retry.add_argument("--limit", type=int, default=8, help="Maximum attempts per channel, 1 to 64 (default 8)")
    status.add_argument("--max-check-age-minutes", type=int, help="Exit 1 if the last check is older than this limit")
    status.add_argument("--max-pending-age-minutes", type=int, help="Exit 1 if the oldest pending notice is overdue")
    status.add_argument("--fail-on-error", action="store_true",
                        help="Also exit 1 for unhealthy checks, incomplete recovery, clock rollback or any backlog")
    status.add_argument("--format", choices=("json", "prometheus"), default="json", help="Output format (default JSON)")
    for command in (monitor, status, retry):
        command.add_argument("--state-dir", type=Path, required=True, help="Separate private monitor directory")
        command.add_argument("--lock-wait-seconds", type=int, default=0,
                             help="Wait up to 300 seconds for the monitor state lock (default 0)")
    for command in (monitor, retry):
        command.add_argument("--fail-after", type=int, default=2, help="Consecutive failures to open an incident (2)")
        command.add_argument("--recover-after", type=int, default=2, help="Consecutive healthy checks to close it (2)")
        command.add_argument("--remind-hours", type=int, default=24, help="Reminder interval (24 hours, 0 disables)")
    monitor.add_argument("--watch", action="store_true", help="Run repeat checks in the foreground")
    monitor.add_argument("--check-minutes", type=int, help="With --watch, wait 1 to 1440 minutes between checks (60)")
    for command in (health, monitor, retry):
        command.add_argument("--max-age-hours", type=int, default=30, help="Maximum age of newest valid copy (default 30)")
        command.add_argument("--min-copies", type=int, default=1, help="Minimum verified copies (default 1)")
        command.add_argument("--min-free-mib", type=int, default=0, help="Minimum free MiB on the backup volume")
        command.add_argument("--require-study", action="store_true", help="Require verified copies including StudyLedger")
        command.add_argument("--require-drill", action="store_true", help="Require a successful drill of the latest copy")
    drill = sub.add_parser("drill", allow_abbrev=False, help="Rehearse an encrypted restore in private scratch space")
    target = drill.add_mutually_exclusive_group(required=True)
    target.add_argument("--dir", type=Path, help="Rehearse the newest managed backup and record success")
    target.add_argument("--archive", type=Path, help="Rehearse a standalone backup without saving a receipt")
    points = sub.add_parser("points", allow_abbrev=False, help="List and verify registered recovery points")
    points.add_argument("--limit", type=int, default=20, help="Maximum points to verify, 1 to 1000 (default 20)")
    recover = sub.add_parser("recover", allow_abbrev=False, help="Preview or restore one registered recovery point",
                             description="Defaults to the newest registered point. Never falls back on failure. "
                                         "Review the plan before restoring to a new directory.")
    recover.add_argument("--to", type=Path, required=True, help="New destination directory outside the repository")
    selection = recover.add_mutually_exclusive_group()
    selection.add_argument("--point-id", help="Exact point ID from the points command")
    cutoff_help = "Newest first, up to this ISO 8601 time including seconds and timezone"
    selection.add_argument("--at-or-before", help=cutoff_help)
    points.add_argument("--at-or-before", help=cutoff_help)
    for command in (points, recover):
        command.add_argument("--lock-wait-seconds", type=int, default=0,
                             help="Wait up to 300 seconds for the backup directory lock (default 0)")
    recover.add_argument("--require-study", action="store_true", help="Require a verified StudyLedger sidecar")
    recover.add_argument("--require-drill", action="store_true", help="Require a current managed drill receipt")
    recover.add_argument("--execute", action="store_true", help="Publish the selected point after checking the plan")
    recover.add_argument("--expect-plan", metavar="PLAN_ID", help="Reviewed recover plan ID, required with --execute")
    prune = sub.add_parser("prune", allow_abbrev=False, help="Preview cleanup of managed encrypted backups")
    rule_help = {
        "keep_last": "Always keep at least this many recent copies (minimum 1)",
        "keep_daily": "Keep one per occupied UTC day, newest first",
        "keep_weekly": "Keep one per occupied ISO week, newest first",
        "keep_monthly": "Keep one per occupied UTC month, newest first",
        "min_age_hours": "Protect all backups younger than this many hours",
    }
    for command in (auto, prune, health, monitor, retry, points, recover):
        command.add_argument("--dir", type=Path, required=True, help="Dedicated automatic backup directory")
    for command in (auto, prune, health, drill, monitor, points, recover):
        command.add_argument("--password-file", type=Path, required=True,
                             help="One-line password file ('-' for stdin except with --watch)")
    for command in (auto, prune):
        for field, default in asdict(RetentionPolicy()).items():
            command.add_argument("--" + field.replace("_", "-"), type=int, default=default,
                                 help=f"{rule_help[field]} (default {default})")
    verify = sub.add_parser("verify", help="Validate the archive and SQLite databases without restoring")
    verify.add_argument("archive", type=Path)
    restore = sub.add_parser("restore", help="Restore trusted data into a new directory")
    restore.add_argument("archive", type=Path)
    restore.add_argument("--to", type=Path, required=True, help="New destination directory")
    plan = sub.add_parser("plan", help="Preview restore changes and risks against a current database")
    plan.add_argument("archive", type=Path)
    plan.add_argument("--fail-on-risk", action="store_true",
                      help="Emit the JSON report and exit 1 if the restore would be blocked")
    for command in (plan, restore, recover):
        command.add_argument("--against", type=Path, required=command is plan,
                             help="Current database to compare with the archive")
        command.add_argument("--sidecar", type=Path, help="Explicit sidecar of the current database")
    restore.add_argument("--expect-plan", metavar="PLAN_ID", help="Require this unchanged, unblocked plan")
    rekey = sub.add_parser(
        "rekey", help="Encrypt a legacy backup or rotate an encrypted backup's password",
        description="Publish a new verified encrypted copy. Use --encrypt or --password-file "
                    "for the current password only when the source is encrypted.",
    )
    rekey.add_argument("-o", "--output", type=Path, required=True, help="New encrypted archive path")
    retire = sub.add_parser("retire", help="Preview removal of a manual backup after verified rekey")
    retire.add_argument("--replacement", type=Path, required=True, help="Matching encrypted rekey output")
    for command in (retire, prune):
        command.add_argument("--execute", action="store_true", help="Delete files in the reviewed plan")
        command.add_argument("--expect-plan", metavar="PLAN_ID", help="Plan ID required with --execute")
    for command in (rekey, retire):
        command.add_argument("archive", type=Path)
        command.add_argument("--new-password-file", type=Path, metavar="PATH",
                             help="New password file ('-' reads stdin). Default: prompt securely")
    for command in (create, verify, restore, plan, rekey, retire):
        command.allow_abbrev = False
        credentials = command.add_mutually_exclusive_group()
        credentials.add_argument("--encrypt", action="store_true", help="Prompt securely for a password")
        credentials.add_argument("--password-file", type=Path, metavar="PATH",
                                 help="Use encryption with a single-line password file ('-' reads stdin)")
    for command in (create, verify, restore, plan, rekey, retire, auto, prune, health, drill, monitor, retry,
                    points, recover):
        command.add_argument("--alert-dir", type=Path, help="Write private JSON notifications to this directory")
        command.add_argument("--alert-webhook-file", type=Path,
                             help="Private file containing the HTTPS destination for notifications")
    ns = parser.parse_args(args)
    try:
        if ns.command in {"points", "recover"}:
            return _run_recovery(ns)
        if ns.command in {"monitor", "monitor-status", "monitor-retry"}:
            return _run_monitor(ns)
        if ns.command in {"auto", "prune", "health", "drill"}:
            return _run_schedule(ns)
        if ns.command in {"rekey", "retire"} and str(ns.password_file) == str(ns.new_password_file) == "-":
            raise BackupError("Only one password may be read from stdin")
        password: str | bytes | None = None
        with _backup_errors(alert_code="credentials_failed"):
            if ns.password_file is not None:
                password = _password_file(ns.password_file)
            elif ns.encrypt:
                password = _prompt_password(confirm=ns.command == "create")
        if ns.command == "create":
            if password is None:
                print("Warning: unencrypted archive of all owners. Use --encrypt or --password-file.",
                      file=sys.stderr)
            result = create_backup(ns.db, ns.output, sidecar_path=ns.sidecar,
                                   include_study=not ns.primary_only, password=password)
        elif ns.command == "verify":
            result = verify_backup(ns.archive, password=password)
        elif ns.command in {"rekey", "retire"}:
            with _backup_errors(alert_code="credentials_failed"):
                new_password = (_password_file(ns.new_password_file) if ns.new_password_file is not None
                                else _prompt_password(confirm=ns.command == "rekey", new=True))
            if ns.command == "rekey":
                result = rekey_backup(ns.archive, ns.output, password=password, new_password=new_password)
            else:
                from layered_memory.backup_retire import retire_backup
                result = retire_backup(ns.archive, ns.replacement, password=password, new_password=new_password,
                                       execute=ns.execute, expected_plan_id=ns.expect_plan)
        elif ns.command == "plan":
            result = plan_restore(ns.archive, against=ns.against, sidecar_path=ns.sidecar, password=password)
        else:
            result = restore_backup(ns.archive, ns.to, password=password, against=ns.against,
                                    sidecar_path=ns.sidecar, expected_plan_id=ns.expect_plan)
        _print_result(result)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        if ns.command in {"monitor", "monitor-status", "monitor-retry"}:
            # Invalid state or configuration must never trigger an unreviewed
            # network delivery or recursively enqueue another monitor event.
            from layered_memory.backup_alerts import _stderr
            code = getattr(exc, "alert_code", None)
            if code not in ("clock_rollback", "configuration_changed", "configuration_failed",
                            "queue_full", "output_failed"):
                code = "state_unavailable"
            _stderr(json.dumps({"event": "monitor_failed", "operation": ns.command, "code": code}))
            return 2
        # A scheduled failure must remain visible even if the exception
        # contains secret material. Never forward free-form text to a sink.
        failure = {
            "create": "backup_failed", "auto": "backup_failed", "drill": "drill_failed",
            "prune": "prune_failed", "health": "health_failed",
            "points": "points_unavailable", "recover": "recovery_failed",
        }
        configured = ns.alert_dir is not None or ns.alert_webhook_file is not None
        if configured or ns.command in failure:
            _alert(ns, getattr(exc, "alert_code", None) or failure.get(ns.command, "operation_failed"))
        else:
            detail = str(exc) if isinstance(exc, (OSError, ValueError)) else "Backup operation failed"
            print(f"error: {detail}", file=sys.stderr)
        return 2
    if ns.command == "plan" and ns.fail_on_risk and result["blocked"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
