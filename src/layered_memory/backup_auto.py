"""Due-aware encrypted backups and retention for one operator-owned local directory."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import errno
import json
import math
import os
import re
import secrets
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from layered_memory.backup import (
    PRIMARY, STUDY, BackupError, _backup_errors, _guard_sqlite_paths, _read_only,
    _source_files, _unique_keys, _unpack_checked, create_backup, verify_backup,
)
from layered_memory.backup_crypto import password_bytes
from layered_memory.backup_files import (
    check_identity, check_plan, fingerprint, identity, plan_id, reject_link, remove_checked, sync_directory,
)
from layered_memory.backup_retention import RetentionPolicy
from layered_memory.study_glossary import default_sidecar_path

_LOCK = ".lm-auto.lock"
_INDEX = ".lm-auto.json"
_DRILL = ".lm-drill.json"
_DRILL_FORMAT = "layered-memory.drill.v1"
_FORMAT = "layered-memory.auto.v1"
_NAME = re.compile(r"lm-auto-[0-9]{8}T[0-9]{12}Z-[a-f0-9]{32}\.lmb")
_HASH = re.compile(r"[a-f0-9]{64}")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _validate_lock_wait(seconds: int) -> None:
    if type(seconds) is not int or not 0 <= seconds <= 300:
        raise BackupError("lock_wait_seconds must be an integer in [0, 300]")


class _LockBusy(BackupError):
    """The OS reported actual contention on an otherwise valid lock."""


def _lock_once(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _lock_busy(exc: OSError) -> bool:
    if sys.platform == "win32":
        # msvcrt usually exposes the C runtime's EACCES for a lock violation.
        winerror = getattr(exc, "winerror", None)
        return winerror == 33 if winerror is not None else exc.errno in (errno.EACCES, errno.EDEADLK)
    return exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK)


@contextmanager
def _locked(
    directory: Path, *, create: bool, lock_name: str = _LOCK, wait_seconds: int = 0,
) -> Iterator[Path]:
    """An OS lock survives neither a crash nor process exit. Never unlink the lock."""
    _validate_lock_wait(wait_seconds)
    if create:
        directory.mkdir(mode=0o700, exist_ok=True)
    directory_state = directory.lstat()
    reject_link(directory_state)
    root = directory.resolve(strict=True)
    lock = root / lock_name
    before = identity(lock.lstat()) if os.path.lexists(lock) else None
    if before is not None and before["size"]:
        raise BackupError("Unexpected backup lock file")
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | (os.O_CREAT if create else 0)
    fd = os.open(lock, flags, 0o600)
    try:
        opened = identity(os.fstat(fd))
        if opened["size"] or (before is not None and before != opened):
            raise BackupError("Backup lock changed")

        def check_lock() -> None:
            try:
                if not os.path.samestat(directory_state, directory.lstat()) or identity(lock.lstat()) != opened:
                    raise BackupError("Backup lock changed")
            except OSError as exc:
                raise BackupError("Backup lock unavailable") from exc

        deadline = time.monotonic() + wait_seconds if wait_seconds else 0.0
        check_lock()
        while True:
            try:
                _lock_once(fd)
                break
            except OSError as exc:
                if not _lock_busy(exc):
                    raise BackupError("Backup directory locking unavailable") from exc
                if not wait_seconds:
                    raise _LockBusy("Backup directory busy") from exc
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise _LockBusy("Timed out waiting for the backup directory lock") from exc
            time.sleep(min(0.1, remaining))
            # Keep the original descriptor and reject a new directory entry
            # even if the previous owner released the old lock in the meantime.
            check_lock()
            if time.monotonic() >= deadline:
                raise _LockBusy("Timed out waiting for the backup directory lock")
        check_lock()
        yield root
    finally:
        os.close(fd)


def _read_index(root: Path) -> dict[str, Any]:
    path = root / _INDEX
    identity(path.lstat())
    data = json.loads(path.read_bytes(), object_pairs_hook=_unique_keys)
    if (not isinstance(data, dict) or set(data) != {"format", "source", "archives"}
            or data["format"] != _FORMAT or not isinstance(data["source"], str)
            or not _HASH.fullmatch(data["source"]) or not isinstance(data["archives"], dict)
            or not data["archives"] or any(
                not _NAME.fullmatch(name) or not isinstance(digest, str) or not _HASH.fullmatch(digest)
                for name, digest in data["archives"].items())):
        raise BackupError("Invalid automatic backup index")
    return data


def _write_index(root: Path, index: dict[str, Any], *, initial: bool = False) -> None:
    _write_metadata(root, _INDEX, index, initial=initial)


def _write_metadata(
    root: Path, name: str, data: dict[str, Any], *, initial: bool,
    before_publish: Callable[[], None] | None = None,
) -> None:
    path = root / name
    with tempfile.TemporaryDirectory(dir=root, prefix=".lm-index-") as tmp:
        stage = Path(tmp) / "index"
        with stage.open("x", encoding="ascii") as stream:
            os.chmod(stage, 0o600)
            json.dump(data, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        if before_publish is not None:
            before_publish()
        if initial:
            os.link(stage, path)
        else:
            identity(path.lstat())
            stage.replace(path)
    sync_directory(root)


def _stamp(created: datetime) -> str:
    return created.strftime("%Y%m%dT%H%M%S%fZ")


def _read_drill(root: Path) -> dict[str, Any]:
    path = root / _DRILL
    if identity(path.lstat())["size"] > 2048:
        raise BackupError("Unexpected drill receipt size")
    data = json.loads(path.read_bytes(), object_pairs_hook=_unique_keys)
    if (not isinstance(data, dict) or set(data) != {"format", "archive", "sha256", "completed_at"}
            or data["format"] != _DRILL_FORMAT or not isinstance(data["archive"], str)
            or not _NAME.fullmatch(data["archive"]) or not isinstance(data["sha256"], str)
            or not _HASH.fullmatch(data["sha256"])):
        raise BackupError("Invalid recovery drill receipt")
    # Null marks an unfinished attempt, including a crash during a rerun.
    completed = data["completed_at"]
    if completed is not None:
        if not isinstance(completed, str) or not completed.endswith("+00:00"):
            raise BackupError("Invalid drill completion time")
        at = datetime.fromisoformat(completed)
        if at.isoformat() != completed:
            raise BackupError("Invalid drill completion time")
    return data


def _current_drill_receipt(root: Path, name: str, digest: str) -> dict[str, Any] | None:
    """Return precisely the receipt we validated, or None for an unfinished or invalid drill."""
    try:
        receipt = _read_drill(root)
        if (receipt["archive"] != name or receipt["sha256"] != digest
                or receipt["completed_at"] is None):
            return None
        completed = datetime.fromisoformat(receipt["completed_at"])
        if completed <= _now() and _stamp(completed) >= name.removeprefix("lm-auto-").split("-")[0]:
            return receipt
    except (OSError, ValueError, RecursionError):
        return None
    return None


def _drill_current(root: Path, name: str, digest: str) -> bool:
    return _current_drill_receipt(root, name, digest) is not None


def _run_drill(root: Path, index: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Caller holds the schedule lock. Invalidate an earlier success before retrying."""
    from layered_memory.backup_drill import drill_backup

    name = max(index["archives"])
    digest = index["archives"][name]
    initial = not os.path.lexists(root / _DRILL)
    if not initial:
        _read_drill(root)  # Never overwrite unrelated files or links.
    receipt = {"format": _DRILL_FORMAT, "archive": name, "sha256": digest, "completed_at": None}
    _write_metadata(root, _DRILL, receipt, initial=initial)
    report = drill_backup(root / name, password=key, expected_sha256=digest)
    created = datetime.fromisoformat(report["created_at"].replace("Z", "+00:00"))
    completed = _now()
    if (report["status"] != "ok" or created.utcoffset() != timedelta(0) or created > completed
            or not name.startswith(f"lm-auto-{_stamp(created)}-")
            or _read_index(root) != index or _read_drill(root) != receipt):
        raise BackupError("Backup or drill state changed during recovery drill")
    receipt["completed_at"] = completed.isoformat()
    _write_metadata(root, _DRILL, receipt, initial=False)
    return {**report, "completed_at": receipt["completed_at"]}


def drill_latest(directory: str | Path, *, password: str | bytes) -> dict[str, Any]:
    """Rehearse restoring the newest registered archive, even after prior success."""
    with _backup_errors(alert_code="drill_failed"):
        key = password_bytes(password)
        with _locked(Path(directory), create=False) as root:
            return _run_drill(root, _read_index(root), key)


def _inspect(
    path: Path, digest: str, key: bytes, *, folder: Path | None = None,
) -> tuple[datetime, bool, dict[str, Any]]:
    state = fingerprint(path)
    if state["sha256"] != digest:
        raise BackupError("Managed archive differs from its registered digest")
    manifest = verify_backup(path, password=key) if folder is None else _unpack_checked(path, folder, key)
    created = datetime.fromisoformat(manifest["created_at"].replace("Z", "+00:00"))
    check_identity(path, state)
    if created.utcoffset() != timedelta(0) or not path.name.startswith(f"lm-auto-{_stamp(created)}-"):
        raise BackupError("Managed archive changed or timestamp does not match")
    return created, STUDY in manifest["files"], state


def _shares_history(older: Path, latest: Path) -> bool:
    """An in-place SQLite restore can reuse a path AND its file identity.

    Empty old databases need no overlap. Use the same identifiers as recovery
    comparisons, never independently assigned numeric point IDs.
    """
    with closing(_read_only(older / PRIMARY, snapshot=True)) as db:
        db.execute("ATTACH DATABASE ? AS recent", ((latest / PRIMARY).as_uri() + "?mode=ro&immutable=1",))
        return bool(db.execute("""
            SELECT (NOT EXISTS (SELECT 1 FROM main.memories) AND NOT EXISTS (SELECT 1 FROM main.points))
                OR EXISTS (SELECT 1 FROM main.memories JOIN recent.memories USING(owner, id))
                OR EXISTS (SELECT 1 FROM main.points JOIN recent.points USING(owner, source_hash))
        """).fetchone()[0])


def _prune(
    root: Path, index: dict[str, Any], key: bytes, policy: RetentionPolicy, *,
    execute: bool, expected_plan_id: str | None = None, automatic: bool = False,
) -> dict[str, Any]:
    # Only registered names are considered. Never infer ownership by globbing.
    records = index["archives"]
    newest = max(records)
    review = []
    times = {}
    states = {}
    # Hold only two private verified snapshots at once. Check continuity using
    # the same bytes already decrypted for validation.
    with tempfile.TemporaryDirectory(prefix="lm-latest-") as tmp:
        latest = Path(tmp).resolve()
        times[newest], with_study, states[newest] = _inspect(
            root / newest, records[newest], key, folder=latest,
        )
        for name, digest in records.items():
            if name == newest:
                continue
            with tempfile.TemporaryDirectory(prefix="lm-older-") as scratch:
                older = Path(scratch)
                times[name], had_study, states[name] = _inspect(root / name, digest, key, folder=older)
                if had_study and not with_study:
                    raise BackupError("Latest backup is missing the previously backed-up sidecar")
                if not _shares_history(older, latest):
                    review.append(name)
    reasons = policy.select(times, now=_now())
    candidates = [name for name, keep in reasons.items() if not keep]
    flagged = sorted(set(candidates).intersection(review))
    if flagged and automatic:
        raise BackupError("New backup saved. No shared history with old backups. Review prune manually")
    rules = asdict(policy)
    token = plan_id({
        "operation": "layered-memory.prune.v1", "root": str(root), "index": index,
        "files": states, "policy": rules, "reasons": reasons, "manual_review": flagged,
    })
    if not automatic:
        check_plan(token, execute, expected_plan_id)
    report = {
        "manual_review": flagged,
        "plan_id": token, "executed": execute, "policy": rules,
        "keep": {name: keep for name, keep in reasons.items() if keep},
        "remove": candidates, "bytes": sum(states[name]["size"] for name in candidates),
    }
    if execute and candidates:
        retained = {root / name: states[name] for name, keep in reasons.items() if keep}

        def check_retained() -> None:
            if fingerprint(root / newest) != states[newest]:
                raise BackupError("Latest backup changed during cleanup")

        # Preflight the whole batch before any removal, including retained files.
        for name, state in states.items():
            check_identity(root / name, state)
        for name in reversed(candidates):
            if _read_index(root) != index:
                raise BackupError("Backup index changed during cleanup")
            # Withdraw ownership first. A crash can leave an unmanaged extra
            # copy, never authorization to delete a new file at the same path.
            digest = records.pop(name)
            try:
                _write_index(root, index)
                remove_checked(root / name, states[name], before_unlink=check_retained, retained=retained)
            except BaseException:
                if (_read_index(root) == index and os.path.lexists(root / name)
                        and fingerprint(root / name) == states[name]):
                    records[name] = digest
                    _write_index(root, index)
                raise
    return report


def prune_backups(
    directory: str | Path, *, password: str | bytes, policy: RetentionPolicy = RetentionPolicy(),
    execute: bool = False, expected_plan_id: str | None = None,
) -> dict[str, Any]:
    """Preview retention, or apply exactly the plan previously reviewed."""
    with _backup_errors():
        key = password_bytes(password)
        if not isinstance(policy, RetentionPolicy):
            raise BackupError("Expected a RetentionPolicy")
        with _locked(Path(directory), create=False) as root:
            return _prune(root, _read_index(root), key, policy, execute=execute,
                          expected_plan_id=expected_plan_id)


def _source_id(db: Path, sidecar: Path | None, with_study: bool) -> str:
    # Bind paths AND file identities. Reusing a path after a restore must not
    # silently authorize pruning the previous database's backup history.
    def file_id(path: Path) -> tuple[int, int]:
        info = path.stat()
        return info.st_dev, info.st_ino

    return plan_id({
        "db": os.path.normcase(db), "primary_id": file_id(db),
        "sidecar": os.path.normcase(sidecar.resolve()) if sidecar is not None else None,
        "study_id": file_id(sidecar) if with_study and sidecar is not None else None,
    })


def auto_backup(
    db_path: str | Path, directory: str | Path, *, password: str | bytes,
    sidecar_path: str | Path | None = None, include_study: bool = True,
    interval_hours: int = 24, prune: bool = False, policy: RetentionPolicy = RetentionPolicy(),
    drill: bool = False, lock_wait_seconds: int = 0,
) -> dict[str, Any]:
    """Run one scheduler tick. A skipped or failed creation never invokes cleanup."""
    with _backup_errors():
        _validate_lock_wait(lock_wait_seconds)
        key = password_bytes(password)
        if type(interval_hours) is not int or not 1 <= interval_hours <= 876_000:
            raise BackupError("interval_hours must be an integer in [1, 876000]")
        if not isinstance(policy, RetentionPolicy):
            raise BackupError("Expected a RetentionPolicy")
        if any(type(value) is not bool for value in (prune, include_study, drill)):
            raise BackupError("prune, include_study and drill must be booleans")
        db = Path(db_path).resolve(strict=True)
        if not db.is_file():
            raise BackupError("Expected a primary database file")
        folder = Path(directory)
        sources = _source_files(db, sidecar_path, include_study)
        _guard_sqlite_paths(folder, sources)
        sidecar = None
        if include_study:
            sidecar = Path(sidecar_path) if sidecar_path is not None else default_sidecar_path(db)
        interval = timedelta(hours=interval_hours)
        source = _source_id(db, sidecar, STUDY in sources)

        def sources_changed() -> bool:
            return (Path(db_path).resolve(strict=True) != db
                    or _source_files(db, sidecar_path, include_study) != sources
                    or _source_id(db, sidecar, STUDY in sources) != source)

        with _locked(folder, create=True, wait_seconds=lock_wait_seconds) as root:
            if sources_changed():
                raise BackupError("Database or sidecar changed while acquiring the backup lock")
            if os.path.lexists(root / _INDEX):
                index = _read_index(root)
            else:
                if any(_NAME.fullmatch(p.name) for p in root.iterdir()):
                    raise BackupError("Backup index missing. Inspect existing backups or use a new directory")
                index = {"format": _FORMAT, "source": source, "archives": {}}
            records = index["archives"]
            needed = True
            previous = None
            if records:
                name = max(records)
                created, with_study, _ = _inspect(root / name, records[name], key)
                previous = created
                elapsed = _now() - created
                if elapsed < timedelta(0):
                    raise BackupError("Latest backup time is in the future. Check the system clock")
                if with_study and STUDY not in sources:
                    raise BackupError("Previously backed-up StudyLedger sidecar is missing")
                if _source_id(db, sidecar, with_study) != index["source"]:
                    raise BackupError("Database or sidecar changed. Use a new backup directory")
                needed = elapsed >= interval or with_study != (STUDY in sources)
            if needed:
                with tempfile.TemporaryDirectory(dir=root, prefix=".lm-auto-") as tmp:
                    staged = Path(tmp) / "snapshot.lmb"
                    manifest = create_backup(db, staged, sidecar_path=sidecar_path,
                                             include_study=include_study, password=key)
                    if (verify_backup(staged, password=key) != manifest or set(manifest["files"]) != set(sources)
                            or sources_changed()):
                        raise BackupError("Backup changed or database set changed during creation")
                    created = datetime.fromisoformat(manifest["created_at"])
                    if created > _now() or (previous is not None and created <= previous):
                        raise BackupError("Backup clock did not advance")
                    name = f"lm-auto-{_stamp(created)}-{secrets.token_hex(16)}.lmb"
                    digest = fingerprint(staged)["sha256"]
                    os.link(staged, root / name)
                initial = not records
                if not initial and _read_index(root) != index:
                    raise BackupError("Backup index changed during creation")
                index["source"] = source
                records[name] = digest
                _write_index(root, index, initial=initial)
            # A failed drill leaves the registered backup and all earlier copies
            # intact. A later tick retries even before the next backup is due.
            rehearsal = None
            if drill and (needed or not _drill_current(root, name, records[name])):
                with _backup_errors(alert_code="drill_failed"):
                    rehearsal = _run_drill(root, index, key)
            cleanup = None
            if needed and prune:
                with _backup_errors(alert_code="prune_failed"):
                    cleanup = _prune(root, index, key, policy, execute=True, automatic=True)
            return {
                "created": needed, "archive": name, "created_at": created.isoformat(),
                "due_in_seconds": max(0, math.ceil((interval - (_now() - created)).total_seconds())),
                "prune": cleanup, "drill": rehearsal,
            }
