"""Rehearse an encrypted restore in disposable, private system scratch space."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import os
import secrets
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from layered_memory.backup import PRIMARY, STUDY, BackupError, _digest, _validate_snapshots, restore_backup
from layered_memory.backup_crypto import password_bytes
from layered_memory.backup_files import check_identity, fingerprint, identity, reject_link
from layered_memory.doctor import run_doctor


def _stage_archive(path: Path, target: Path, expected_sha256: str | None) -> dict[str, Any]:
    state = fingerprint(path)
    if expected_sha256 is not None and state["sha256"] != expected_sha256:
        raise BackupError("Unexpected archive digest")
    # Restore from exactly the ciphertext checked here, even if the original
    # pathname is swapped and then swapped back during decryption.
    with path.open("rb") as src, target.open("xb") as dst:
        if identity(os.fstat(src.fileno())) != {k: v for k, v in state.items() if k != "sha256"}:
            raise BackupError("Archive replaced during staging")
        if _digest(src, dst) != {"size": state["size"], "sha256": state["sha256"]}:
            raise BackupError("Archive changed during staging")
    check_identity(path, state)
    return state


def _check_restored(folder: Path, files: dict[str, Any]) -> dict[str, dict[str, Any]]:
    reject_link(folder.lstat())
    if set(files) not in ({PRIMARY}, {PRIMARY, STUDY}) or {p.name for p in folder.iterdir()} != set(files):
        raise BackupError("Unexpected restored files")
    states = {}
    for name, expected in files.items():
        state = fingerprint(folder / name)
        if {"size": state["size"], "sha256": state["sha256"]} != expected:
            raise BackupError("Restored bytes differ from manifest")
        states[name] = state
    return states


def _rollback_probe(folder: Path, has_study: bool) -> None:
    """Exercise real writes in every restored database, never creating a missing file."""
    uri = (folder / PRIMARY).resolve().as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, isolation_level=None)) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        if has_study:
            sidecar = (folder / STUDY).resolve().as_uri() + "?mode=rw"
            db.execute("ATTACH DATABASE ? AS study", (sidecar,))
        schemas = ("main", "study") if has_study else ("main",)
        name = "lm_drill_" + secrets.token_hex(12)
        db.execute("BEGIN IMMEDIATE")
        try:
            for schema in schemas:
                table = f"{schema}.{name}"
                db.execute(f"CREATE TABLE {table} (value INTEGER)")
                db.execute(f"INSERT INTO {table} VALUES (1)")
                if db.execute(f"SELECT value FROM {table}").fetchone() != (1,):
                    raise BackupError("Failed to read probe write")
        finally:
            db.rollback()
        for schema in schemas:
            if db.execute(f"SELECT 1 FROM {schema}.sqlite_master WHERE name=?", (name,)).fetchone():
                raise BackupError("Probe write survived rollback")


def drill_backup(
    archive_path: str | Path, *, password: str | bytes, expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Restore, inspect, exercise and discard an encrypted snapshot, returning aggregate checks."""
    started = time.monotonic_ns()
    phase = "archive validation"
    try:
        key = password_bytes(password)
        archive = Path(archive_path)
        with tempfile.TemporaryDirectory(prefix="lm-drill-") as tmp:
            sealed = Path(tmp) / "archive.lmb"
            state = _stage_archive(archive, sealed, expected_sha256)
            phase = "restore"
            restored = Path(tmp) / "restored"
            manifest = restore_backup(sealed, restored, password=key)
            sealed.unlink()
            phase = "restored file validation"
            files = manifest["files"]
            has_study = STUDY in files
            restored_states = _check_restored(restored, files)
            _validate_snapshots(restored, has_study)
            phase = "deep diagnostics"
            doctor = run_doctor(restored / PRIMARY, deep=True)
            if doctor.status not in ("ok", "warn"):
                raise BackupError("Restored health checks failed")
            phase = "write and rollback"
            # Deep diagnostics can take time. Do not open a replaced copy for writes.
            reject_link(restored.lstat())
            for name, expected in restored_states.items():
                check_identity(restored / name, expected)
            _rollback_probe(restored, has_study)
            phase = "temporary cleanup"
        phase = "final archive validation"
        check_identity(archive, state)
        if fingerprint(archive) != state:
            raise BackupError("Archive changed during drill")
    except Exception:
        # I/O, SQLite and diagnostics may include paths or data in their errors.
        raise BackupError(f"Recovery drill failed during {phase}") from None
    return {
        "status": "ok",
        "created_at": manifest["created_at"],
        "has_study": has_study,
        "duration_ms": (time.monotonic_ns() - started) // 1_000_000,
        "doctor_warnings": doctor.summary["warn"],
        "checks": {"restored_bytes": True, "sqlite_integrity": True, "deep_doctor": True, "write_rollback": True},
    }
