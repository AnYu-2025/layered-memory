"""Plan and publish a verified, explicitly reviewed managed recovery point."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from layered_memory import backup_auto
from layered_memory.backup import (
    STUDY, BackupError, _backup_errors, _guard_sqlite_paths, _require_new_target,
    _restore_report, _unpack_checked, _watch_reference,
)
from layered_memory.backup_crypto import password_bytes
from layered_memory.backup_drill import _stage_archive
from layered_memory.backup_files import check_identity, fingerprint, plan_id, reject_link, verify_restored_files
from layered_memory.backup_points import normalize_cutoff, read_inventory, recovery_point_id, select_point
from layered_memory.backup_publish import publish_restored_directory, restore_workspace


class _PlanChanged(BackupError):
    alert_code = "recovery_plan_changed"


class _Blocked(BackupError):
    alert_code = "recovery_blocked"


@contextmanager
def _recovery_io() -> Iterator[None]:
    """Do not echo private paths, SQLite diagnostics or archive metadata to API callers."""
    try:
        with _backup_errors():
            yield
    except (_PlanChanged, _Blocked, backup_auto._LockBusy):
        raise
    except (ValueError, RuntimeError, OverflowError) as exc:
        error = BackupError("Recovery inventory, archive, reference or destination unavailable or changed")
        error.alert_code = getattr(exc, "alert_code", None) or "recovery_failed"
        raise error from None


def _location(path: Path) -> tuple[str, int, int]:
    """Bind the reviewed path and the actual filesystem object, without exposing either."""
    resolved = path.resolve(strict=True)
    info = resolved.stat()
    return os.path.normcase(resolved), info.st_dev, info.st_ino


def _destination(target: Path, root: Path) -> tuple[Path, tuple[str, int, int]]:
    _require_new_target(target)
    reject_link(target.parent.lstat())
    path = target.parent.resolve(strict=True) / target.name
    if path.is_relative_to(root) or root.is_relative_to(path):
        raise BackupError("Recover outside the backup directory")
    return path, _location(path.parent)


def _receipt(root: Path, name: str, digest: str, latest: bool) -> dict[str, Any] | None:
    return backup_auto._current_drill_receipt(root, name, digest) if latest else None


def _build_report(
    name: str, digest: str, manifest: dict[str, Any], latest: bool, drilled: bool,
    comparison: dict[str, Any] | None, require_study: bool, require_drill: bool,
) -> dict[str, Any]:
    has_study = STUDY in manifest["files"]
    blockers = list(comparison["blockers"]) if comparison is not None else []
    if require_study and not has_study:
        blockers.append("study_required")
    if require_drill and not drilled:
        blockers.append("drill_required")
    return {
        "point_id": recovery_point_id(name, digest), "created_at": manifest["created_at"],
        "database_bytes": sum(item["size"] for item in manifest["files"].values()),
        "is_latest": latest, "has_study": has_study, "drill_current": drilled,
        "comparison": comparison, "blocked": bool(blockers), "blockers": blockers,
    }


def recover_backup(
    directory: str | Path, target_dir: str | Path, *, password: str | bytes,
    point_id: str | None = None, at_or_before: str | None = None,
    against: str | Path | None = None, sidecar_path: str | Path | None = None,
    require_study: bool = False, require_drill: bool = False,
    execute: bool = False, expected_plan_id: str | None = None, lock_wait_seconds: int = 0,
) -> dict[str, Any]:
    """Select exactly one registered archive. Verify again on every execution.

    Without a live reference, this can validate the archive and the selection
    but cannot detect deletion or permission changes after the snapshot.
    """
    with _backup_errors(alert_code="configuration_failed"):
        key = password_bytes(password)
        backup_auto._validate_lock_wait(lock_wait_seconds)
        if any(type(flag) is not bool for flag in (require_study, require_drill, execute)):
            raise BackupError("Expected boolean recovery options")
        if execute != (expected_plan_id is not None) or (execute and (
                not isinstance(expected_plan_id, str) or not backup_auto._HASH.fullmatch(expected_plan_id))):
            raise BackupError("Execution requires both --execute and a valid --expect-plan")
        if sidecar_path is not None and against is None:
            raise BackupError("--sidecar requires --against")
        cutoff = normalize_cutoff(at_or_before)
        paths = [directory, target_dir] + [p for p in (against, sidecar_path) if p is not None]
        for path in paths:
            if (not isinstance(path, (str, Path)) or not str(path).strip() or "\0" in str(path)
                    or str(path).startswith(("//", "\\\\"))):
                raise BackupError("Expected nonempty local paths")
        folder, requested = Path(directory), Path(target_dir)

    with (_recovery_io(), backup_auto._locked(folder, create=False, wait_seconds=lock_wait_seconds) as root,
          ExitStack() as stack):
        index, check_inventory = read_inventory(root)
        name = select_point(index, point_id=point_id, at_or_before=cutoff)
        digest = index["archives"][name]
        latest = name == max(index["archives"])
        archive = root / name
        target, parent = _destination(requested, root)
        receipt = _receipt(root, name, digest, latest)
        sources: dict[str, Path] = {}
        check_reference = None
        if against is not None:
            sources, check_reference = stack.enter_context(_watch_reference(against, sidecar_path))
            _guard_sqlite_paths(target, sources)
        locations = {k: _location(path) for k, path in sources.items()}

        # Preview uses private system scratch. Execute stages next to the
        # destination for a single same-filesystem, no-replace publication.
        if execute:
            scratch = stack.enter_context(restore_workspace(target.parent))
        else:
            scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="lm-preview-")))
        stage = scratch / "restored"
        stage.mkdir(mode=0o700)
        sealed = scratch / "archive.lmb"
        state = _stage_archive(archive, sealed, digest)
        manifest = _unpack_checked(sealed, stage, key)
        sealed.unlink()
        created = datetime.fromisoformat(manifest["created_at"].replace("Z", "+00:00"))
        if (created.utcoffset() != timedelta(0) or created > backup_auto._now()
                or not name.startswith(f"lm-auto-{backup_auto._stamp(created)}-")):
            raise BackupError("Invalid managed recovery point time")

        comparison = _restore_report(stage, manifest, sources) if sources else None
        report = _build_report(name, digest, manifest, latest, receipt is not None, comparison,
                               require_study, require_drill)
        token = plan_id({
            "format": "layered-memory.managed-recovery.v1",
            "repository": _location(root), "index": index, "archive": state,
            "selector": {"point_id": point_id, "at_or_before": cutoff},
            "target": os.path.normcase(target), "parent": parent, "references": locations,
            "require_study": require_study, "require_drill": require_drill, "receipt": receipt,
            "report": report,
        })
        if execute and expected_plan_id != token:
            raise _PlanChanged("Recovery plan changed. Preview again")
        if execute and report["blocked"]:
            raise _Blocked("Recovery blocked by safety checks")

        # Keep the repository locked and reference observers alive through
        # publication. Recheck after the potentially slow comparison and hashes.
        if fingerprint(archive) != state:
            raise BackupError("Recovery point changed during verification")
        check_restored = verify_restored_files(stage, manifest["files"])
        check_inventory()
        if (created > backup_auto._now() or folder.resolve(strict=True) != root
                or _destination(requested, root) != (target, parent)
                or _receipt(root, name, digest, latest) != receipt
                or any(_location(path) != locations[k] for k, path in sources.items())):
            raise BackupError("Recovery inputs changed during verification")
        check_identity(archive, state)
        if check_reference is not None:
            check_reference()
        check_restored()
        if execute:
            publish_restored_directory(stage, target)
        return {**report, "plan_id": token, "executed": execute}
