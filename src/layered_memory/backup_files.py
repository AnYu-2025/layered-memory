"""Checks shared by automatic retention and explicit retirement of a rekeyed backup."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from collections.abc import Callable, Mapping
from errno import EEXIST, ENOTEMPTY
from pathlib import Path
from typing import Any

from layered_memory.backup import BackupError, _digest


def sync_directory(path: Path) -> None:
    """Flush replacement directory entries before retiring earlier copies."""
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def reject_link(info: os.stat_result) -> None:
    # Includes Windows directory junctions on Python versions before Path.is_junction.
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise BackupError("Backup management refuses symbolic links and reparse points")


def identity(info: os.stat_result) -> dict[str, int]:
    reject_link(info)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise BackupError("Expected a regular backup file without additional links")
    return {"dev": info.st_dev, "ino": info.st_ino, "size": info.st_size, "mtime_ns": info.st_mtime_ns}


def fingerprint(path: Path) -> dict[str, Any]:
    before = identity(path.lstat())
    with path.open("rb") as stream:
        if identity(os.fstat(stream.fileno())) != before:
            raise BackupError("File changed before reading")
        digest = _digest(stream)
    if before != identity(path.lstat()) or before["size"] != digest["size"]:
        raise BackupError("File changed during verification")
    return {**before, **digest}


def check_identity(path: Path, expected: dict[str, Any]) -> None:
    if identity(path.lstat()) != {k: v for k, v in expected.items() if k != "sha256"}:
        raise BackupError("Archive changed after verification")


def plan_id(payload: dict[str, Any]) -> str:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def check_plan(actual: str, execute: bool, expected_plan_id: str | None) -> None:
    if type(execute) is not bool or execute != (expected_plan_id is not None):
        raise BackupError("Execution requires both --execute and --expect-plan")
    if execute and actual != expected_plan_id:
        raise BackupError("Cleanup plan changed or invalid. Preview again")


def remove_checked(
    path: Path, expected: dict[str, Any], *, before_unlink: Callable[[], None] | None = None,
    retained: Mapping[Path, dict[str, Any]] | None = None,
) -> None:
    """Move into private staging, then unlink only the exact reviewed regular file.

    Never recursively clean this staging directory. A raced-in replacement or
    an interrupted removal must stay recoverable even if the old name is taken.
    """
    check_identity(path, expected)
    folder = Path(tempfile.mkdtemp(prefix=".lm-retire-", dir=path.parent))
    staged = folder / path.name
    try:
        path.rename(staged)
        check_identity(staged, expected)
        if before_unlink:
            before_unlink()
        if fingerprint(staged) != expected:
            raise BackupError("Archive changed during removal")
        # Reading a large archive takes time. Recheck all retained directory
        # entries after the read and immediately before the irreversible step.
        if retained:
            for other, state in retained.items():
                check_identity(other, state)
        check_identity(staged, expected)
        staged.unlink()
    except BaseException:
        if os.path.lexists(staged):
            try:
                identity(staged.lstat())
                os.link(staged, path)
                staged.unlink()
            except (OSError, BackupError) as exc:
                raise BackupError(f"Removal interrupted. Inspect preserved file at {staged}") from exc
        raise
    finally:
        if not os.path.lexists(staged):
            try:
                folder.rmdir()
            except OSError as exc:
                if exc.errno not in (ENOTEMPTY, EEXIST):
                    raise
