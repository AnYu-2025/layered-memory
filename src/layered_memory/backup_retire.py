"""Plan or retire a manual archive after verifying its encrypted replacement."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from layered_memory.backup import BackupError, _backup_errors, verify_backup
from layered_memory.backup_crypto import password_bytes
from layered_memory.backup_files import check_plan, fingerprint, plan_id, reject_link, remove_checked, sync_directory


def _manual_path(path: str | Path) -> Path:
    archive = Path(path)
    # Keep the final component unresolved so fingerprint checks the directory
    # entry itself. Anchor relative paths before any long-running verification.
    reject_link(archive.parent.lstat())
    archive = archive.parent.resolve(strict=True) / archive.name
    reject_link(archive.lstat())
    # Windows can also address a managed archive by its short 8.3 name.
    names = (archive.name, archive.resolve(strict=True).name)
    if any(name.casefold().startswith("lm-auto-") for name in names):
        raise BackupError("Use automatic retention for managed archives")
    return archive


def retire_backup(
    archive_path: str | Path,
    replacement_path: str | Path,
    *,
    new_password: str | bytes,
    password: str | bytes | None = None,
    execute: bool = False,
    expected_plan_id: str | None = None,
) -> dict[str, Any]:
    """Preview by default. Remove only the reviewed source of a verified rekey.

    This unlinks one regular file. Other copies and storage-level remnants
    are outside the scope of retirement.
    """
    with _backup_errors():
        key = password_bytes(new_password)
        if password is not None and secrets.compare_digest(password_bytes(password), key):
            raise BackupError("The replacement must use a different password")
        source = _manual_path(archive_path)
        replacement = _manual_path(replacement_path)
        if source == replacement or source.samefile(replacement):
            raise BackupError("Retirement requires two distinct archives")

        original = fingerprint(source)
        retained = fingerprint(replacement)
        token = plan_id({
            "operation": "layered-memory.retire.v1",
            "source": {"path": str(source), **original},
            "replacement": {"path": str(replacement), **retained},
        })
        check_plan(token, execute, expected_plan_id)
        manifest = verify_backup(source, password=password)
        # Supplying a nonblank key requires an authenticated encrypted archive.
        if verify_backup(replacement, password=key) != manifest:
            raise BackupError("Replacement backup manifest differs from the original")

        def check_replacement() -> None:
            if fingerprint(replacement) != retained:
                raise BackupError("Replacement archive changed during retirement")

        if execute:
            # The source is checked again in private staging. Verify the retained
            # file at that point too, while the original can still be recovered.
            sync_directory(replacement.parent)
            remove_checked(source, original, before_unlink=check_replacement,
                           retained={replacement: retained})
        else:
            if fingerprint(source) != original:
                raise BackupError("Source archive changed during verification")
            check_replacement()
        return {
            "plan_id": token,
            "executed": execute,
            "bytes": original["size"],
            "replacement_bytes": retained["size"],
            "source_encrypted": password is not None,
            "replacement_encrypted": True,
        }
