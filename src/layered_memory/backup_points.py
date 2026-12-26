"""Select and verify registered recovery points without disclosing archive paths."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import re
import stat
from collections.abc import Callable
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from typing import Any

from layered_memory import backup_auto
from layered_memory.backup import BackupError
from layered_memory.backup_crypto import password_bytes
from layered_memory.backup_files import check_identity, fingerprint, identity, plan_id, reject_link


_CUTOFF = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,6}))?"
    r"(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_READ_ERRORS = (OSError, ValueError, RuntimeError, OverflowError)


class _EncryptionUnavailable(BackupError):
    alert_code = "encryption_unavailable"


def normalize_cutoff(value: str | None) -> str | None:
    """Parse a timezone-qualified ISO timestamp without rounding or truncation."""
    if value is None:
        return None
    match = _CUTOFF.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise BackupError("Expected YYYY-MM-DDTHH:MM:SS with optional microseconds and Z or a UTC offset")
    # Python 3.10 accepts only certain fraction lengths and needs an explicit offset.
    fraction = (match[2] or "").ljust(6, "0")
    stamp = f"{match[1]}.{fraction}{match[3].replace('Z', '+00:00')}"
    try:
        return datetime.fromisoformat(stamp).astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        raise BackupError("Invalid recovery point cutoff") from None


def recovery_point_id(name: str, digest: str) -> str:
    """Bind a public identifier to one registered name and its encrypted bytes."""
    return plan_id({"format": "layered-memory.recovery-point.v1", "archive": name, "sha256": digest})


def _matching(index: dict[str, Any], cutoff: str | None) -> dict[str, datetime]:
    """Return indexed UTC times newest first, breaking ties like the scheduler."""
    records = index.get("archives")
    if not isinstance(records, dict):
        raise BackupError("Invalid recovery point index")
    limit = datetime.fromisoformat(cutoff) if cutoff is not None else None
    times = {}
    for name, digest in records.items():
        if (not isinstance(name, str) or not backup_auto._NAME.fullmatch(name)
                or not isinstance(digest, str) or not backup_auto._HASH.fullmatch(digest)):
            raise BackupError("Invalid recovery point record")
        try:
            stamp = name.removeprefix("lm-auto-").split("-")[0]
            created = datetime.strptime(stamp, "%Y%m%dT%H%M%S%fZ").replace(tzinfo=timezone.utc)
        except ValueError:
            raise BackupError("Invalid recovery point timestamp") from None
        if limit is None or created <= limit:
            times[name] = created
    return {name: times[name] for name in sorted(times, reverse=True)}


def select_point(
    index: dict[str, Any], *, point_id: str | None = None, at_or_before: str | None = None,
) -> str:
    """Choose a registered name without opening files or falling back after a failure."""
    if point_id is not None:
        if at_or_before is not None:
            raise BackupError("Choose either a recovery point ID or a cutoff")
        if not isinstance(point_id, str) or not backup_auto._HASH.fullmatch(point_id):
            raise BackupError("Invalid recovery point ID")
    for name in _matching(index, normalize_cutoff(at_or_before)):
        if point_id is None or recovery_point_id(name, index["archives"][name]) == point_id:
            return name
    raise BackupError("No matching recovery point")


def _directory_id(root: Path) -> tuple[int, int]:
    info = root.lstat()
    reject_link(info)
    if not stat.S_ISDIR(info.st_mode):
        raise BackupError("Expected a backup directory")
    return info.st_dev, info.st_ino


def read_inventory(root: Path) -> tuple[dict[str, Any], Callable[[], None]]:
    """Read under the caller's schedule lock and return a guard for the same lock session.

    This guards the directory, lock and index. Callers verify their selected archives.
    """
    lock_path = root / backup_auto._LOCK
    index_path = root / backup_auto._INDEX
    try:
        directory = _directory_id(root)
        lock = identity(lock_path.lstat())
        state = fingerprint(index_path)
        index = backup_auto._read_index(root)
    except _READ_ERRORS:
        raise BackupError("Recovery point inventory unavailable") from None

    def recheck() -> None:
        try:
            if (not lock["size"] and _directory_id(root) == directory
                    and identity(lock_path.lstat()) == lock and fingerprint(index_path) == state
                    and backup_auto._read_index(root) == index):
                check_identity(index_path, state)
                check_identity(lock_path, lock)
                if _directory_id(root) == directory:
                    return
        except _READ_ERRORS:
            pass
        raise BackupError("Recovery point inventory changed")

    recheck()
    return index, recheck


def _verify_points(
    root: Path, records: dict[str, str], selected: dict[str, datetime], key: bytes,
) -> list[dict[str, Any]]:
    # Pin all selected entries before the first expensive verification.
    initial = {}
    issues: dict[str, str] = {}
    now = backup_auto._now()
    for name, created in selected.items():
        if created > now:
            issues[name] = "clock_rollback"
            continue
        try:
            initial[name] = identity((root / name).lstat())
        except FileNotFoundError:
            issues[name] = "archive_missing"
        except _READ_ERRORS:
            issues[name] = "archive_invalid"

    studies = {}
    for name, expected in initial.items():
        path = root / name
        try:
            check_identity(path, expected)
        except _READ_ERRORS:
            issues[name] = "archive_changed"
            continue
        try:
            created, study, state = backup_auto._inspect(path, records[name], key)
            if state != {**expected, "sha256": records[name]} or created != selected[name]:
                issues[name] = "archive_changed"
            else:
                studies[name] = study
        except _READ_ERRORS as exc:
            if isinstance(exc, BackupError) and exc.alert_code == "encryption_unavailable":
                raise _EncryptionUnavailable("Encrypted recovery point verification unavailable") from None
            issues[name] = "archive_invalid"

    # Detect in-place edits even if size and modification time were preserved.
    for name in studies:
        try:
            if fingerprint(root / name) == {**initial[name], "sha256": records[name]}:
                continue
        except _READ_ERRORS:
            pass
        issues[name] = "archive_changed"
    latest = max(records)
    drilled = (latest in studies and latest not in issues
               and backup_auto._drill_current(root, latest, records[latest]))
    # A later digest may have taken time. Recheck every pinned directory entry.
    for name, expected in initial.items():
        try:
            check_identity(root / name, expected)
        except _READ_ERRORS:
            issues[name] = "archive_changed"

    end = backup_auto._now()
    points = []
    for name, created in selected.items():
        issue = "clock_rollback" if created > end else issues.get(name)
        points.append({
            "point_id": recovery_point_id(name, records[name]), "created_at": created.isoformat(),
            "has_study": studies[name] if issue is None else None,
            "drill_current": issue is None and name == latest and drilled,
            "status": "ok" if issue is None else "error", "issue": issue,
        })
    return points


def list_recovery_points(
    directory: str | Path, *, password: str | bytes, at_or_before: str | None = None,
    limit: int = 20, lock_wait_seconds: int = 0,
) -> dict[str, Any]:
    """Verify the newest matching entries up to the limit, keeping failed rows visible.

    Matching counts come from the index. Verification and status cover displayed rows
    only. An unavailable or changing inventory cannot supply a reliable report.
    """
    if not isinstance(directory, (str, Path)) or not str(directory).strip() or "\0" in str(directory):
        raise BackupError("Expected a nonempty backup directory")
    if str(directory).startswith(("//", "\\\\")):
        raise BackupError("Expected a local backup directory")
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise BackupError("limit must be an integer in [1, 1000]")
    backup_auto._validate_lock_wait(lock_wait_seconds)
    cutoff = normalize_cutoff(at_or_before)
    key = password_bytes(password)
    try:
        with backup_auto._locked(Path(directory), create=False, wait_seconds=lock_wait_seconds) as root:
            index, recheck = read_inventory(root)
            matching = _matching(index, cutoff)
            selected = dict(islice(matching.items(), limit))
            points = _verify_points(root, index["archives"], selected, key)
            recheck()
            if Path(directory).resolve(strict=True) != root:
                raise BackupError("Backup directory changed")
    except (backup_auto._LockBusy, _EncryptionUnavailable):
        raise
    except _READ_ERRORS:
        raise BackupError("Unable to read stable recovery point inventory") from None
    verified = sum(row["status"] == "ok" for row in points)
    return {
        "status": "ok" if verified and verified == len(points) else "error",
        "registered": len(index["archives"]), "matching": len(matching),
        "verified": verified, "points": points,
    }
