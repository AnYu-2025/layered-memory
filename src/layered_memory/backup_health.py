"""Read-only health checks for a managed directory of encrypted backups."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from layered_memory import backup_auto
from layered_memory.backup_crypto import password_bytes
from layered_memory.backup_files import check_identity, fingerprint, identity


_TEMP_PREFIXES = (".lm-auto-", ".lm-index-", ".lm-create-", ".lm-restore-", ".lm-retire-", ".lm-drill-")
_READ_ERRORS = (OSError, ValueError, RuntimeError, OverflowError)


def _inspect_archives(
    root: Path, records: dict[str, str], key: bytes, issues: set[str],
) -> tuple[dict[str, tuple[datetime, bool]], bool]:
    # Pin the whole inventory before the potentially long verification pass.
    # A later file may be replaced while we are checking an earlier one.
    initial = {}
    for name in records:
        try:
            initial[name] = identity((root / name).lstat())
        except FileNotFoundError:
            issues.add("archive_missing")
        except _READ_ERRORS:
            issues.add("archive_invalid")

    valid = {}
    for name, expected in initial.items():
        path = root / name
        try:
            created, has_study, _ = backup_auto._inspect(path, records[name], key)
            check_identity(path, expected)
            valid[name] = (created, has_study)
        except _READ_ERRORS:
            issues.add("archive_invalid")

    latest = max(records)
    drill_current = (
        latest in valid and valid[latest][0] <= backup_auto._now()
        and backup_auto._drill_current(root, latest, records[latest])
    )
    # The repository lock serializes cooperating operators. Also detect
    # out-of-band file replacements and in-place edits during verification.
    for name in sorted(valid):
        try:
            if fingerprint(root / name) == {**initial[name], "sha256": records[name]}:
                continue
        except _READ_ERRORS:
            pass
        del valid[name]
        issues.add("archive_changed")
    # Hashing later files can be slow. Recheck the earlier directory entries
    # just before reporting, without another full pass through their contents.
    for name in list(valid):
        try:
            check_identity(root / name, initial[name])
        except _READ_ERRORS:
            del valid[name]
            issues.add("archive_changed")
    if latest not in valid:
        issues.add("latest_unverified")
    return valid, drill_current and latest in valid


def _scan(root: Path, key: bytes, max_age: timedelta, report: dict[str, Any], issues: set[str]) -> None:
    lock_path = root / backup_auto._LOCK
    index_path = root / backup_auto._INDEX
    lock_state = identity(lock_path.lstat())
    try:
        report["free_mib"] = shutil.disk_usage(root).free // (1024 * 1024)
    except OSError:
        issues.add("space_unavailable")

    # Inspect names only. Do not descend into interrupted operations, follow
    # links, open unregistered files or include their names in the report.
    managed = set()
    for entry in root.iterdir():
        name = entry.name.casefold()
        if name.startswith(_TEMP_PREFIXES):
            report["temporary_entries"] += 1
        elif name.startswith("lm-auto-") and name.endswith(".lmb"):
            managed.add(entry.name)
    if report["temporary_entries"]:
        issues.add("temporary_entries")
    try:
        index_state = fingerprint(index_path)
        records: dict[str, str] = backup_auto._read_index(root)["archives"]
    except FileNotFoundError:
        issues.add("index_missing")
        report["unregistered"] = len(managed)
        return
    except _READ_ERRORS:
        issues.add("index_invalid")
        return
    report["registered"] = len(records)
    report["unregistered"] = len(managed.difference(records))
    if report["unregistered"]:
        issues.add("unregistered_archives")

    valid, drill_current = _inspect_archives(root, records, key, issues)
    check_identity(lock_path, lock_state)
    if fingerprint(index_path) != index_state:
        issues.add("repository_changed")
        return
    report["verified"] = len(valid)
    report["verified_with_study"] = sum(study for _, study in valid.values())
    if valid:
        created, study = valid[max(valid)]
        age = backup_auto._now() - created
        report["latest_verified_at"] = created.isoformat()
        report["latest_age_seconds"] = age // timedelta(seconds=1)
        report["latest_has_study"] = study
        if age < timedelta(0):
            issues.add("clock_rollback")
        else:
            report["drill_current"] = drill_current
            if age > max_age:
                issues.add("stale")


def _validate_thresholds(
    max_age_hours: int, min_copies: int, min_free_mib: int, require_study: bool, require_drill: bool,
) -> None:
    if type(max_age_hours) is not int or not 1 <= max_age_hours <= 876_000:
        raise ValueError("max_age_hours must be an integer in [1, 876000]")
    if type(min_copies) is not int or not 1 <= min_copies <= 100_000:
        raise ValueError("min_copies must be an integer in [1, 100000]")
    if type(min_free_mib) is not int or min_free_mib < 0:
        raise ValueError("min_free_mib must be a nonnegative integer")
    if type(require_study) is not bool or type(require_drill) is not bool:
        raise ValueError("require_study and require_drill must be booleans")


def _empty_report() -> dict[str, Any]:
    return {
        "registered": 0, "verified": 0, "verified_with_study": 0,
        "latest_verified_at": None, "latest_age_seconds": None, "latest_has_study": None,
        "drill_current": False, "free_mib": None, "unregistered": 0, "temporary_entries": 0,
    }


def check_backup_health(
    directory: str | Path, *, password: str | bytes, max_age_hours: int = 30,
    min_copies: int = 1, min_free_mib: int = 0, require_study: bool = False,
    require_drill: bool = False,
) -> dict[str, Any]:
    """Check all registered copies without creating or repairing repository files.

    Invalid options raise ValueError. Operational failures return fixed issue
    codes. Latest timestamps describe the newest successfully verified copy.
    A failed newer entry still prevents a healthy result and a current drill.
    """
    if not isinstance(directory, (str, Path)) or not str(directory).strip() or "\0" in str(directory):
        raise ValueError("directory must be a nonempty path")
    key = password_bytes(password)
    _validate_thresholds(max_age_hours, min_copies, min_free_mib, require_study, require_drill)
    issues: set[str] = set()
    report = _empty_report()
    try:
        with backup_auto._locked(Path(directory), create=False) as root:
            try:
                _scan(root, key, timedelta(hours=max_age_hours), report, issues)
            except _READ_ERRORS:
                issues.add("repository_changed")
    except (FileNotFoundError, NotADirectoryError):
        issues.add("repository_unavailable")
    except _READ_ERRORS:
        issues.add("lock_unavailable")

    if report["verified"] < min_copies:
        issues.add("insufficient_copies")
    if report["free_mib"] is not None and report["free_mib"] < min_free_mib:
        issues.add("low_space")
    if require_study and ("latest_unverified" in issues or not report["latest_has_study"]
                          or report["verified_with_study"] < min_copies):
        issues.add("study_required")
    if require_drill and not report["drill_current"]:
        issues.add("drill_required")
    return {"status": "error" if issues else "ok", "issues": sorted(issues), **report}
