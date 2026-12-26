"""Locked, private storage for local backup monitor state."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import os
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, NoReturn

from layered_memory.backup import BackupError, _unique_keys
from layered_memory.backup_alerts import _private
from layered_memory.backup_auto import _locked, _validate_lock_wait, _write_metadata
from layered_memory.backup_files import identity, reject_link, sync_directory

_LOCK = ".lm-monitor.lock"
_STATE = ".lm-monitor.json"
_MAX_BYTES = 2 * 1024 * 1024
_Snapshot = tuple[dict[str, int], bytes]


@contextmanager
def _store_errors() -> Iterator[None]:
    try:
        yield
    except BackupError:
        raise
    except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
        raise BackupError("Failed to access private monitor state") from None


def _directory_id(path: Path) -> tuple[int, int]:
    info = path.lstat()
    reject_link(info)
    _private(info)
    if not stat.S_ISDIR(info.st_mode) or (os.name == "posix" and info.st_mode & 0o700 != 0o700):
        raise BackupError("Expected a private monitor directory")
    return info.st_dev, info.st_ino


def _file_id(info: os.stat_result) -> dict[str, int]:
    _private(info)
    return identity(info)


def _invalid_number(_token: str) -> NoReturn:
    raise BackupError("Invalid JSON number in monitor state")


def _decode(raw: bytes) -> dict[str, Any]:
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys, parse_constant=_invalid_number)
    if not isinstance(data, dict):
        raise BackupError("Expected a monitor state object")
    return data


def _load(path: Path) -> _Snapshot | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    expected = _file_id(info)
    if expected["size"] > _MAX_BYTES:
        raise BackupError("Monitor state too large")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if _file_id(os.fstat(stream.fileno())) != expected:
            raise BackupError("Monitor state replaced before reading")
        raw = stream.read(_MAX_BYTES + 1)
        if _file_id(os.fstat(stream.fileno())) != expected or len(raw) != expected["size"]:
            raise BackupError("Monitor state changed during read")
    if _file_id(path.lstat()) != expected:
        raise BackupError("Monitor state replaced during read")
    return expected, raw


class MonitorStore:
    """One locked session. Retain both file identity and bytes across updates."""

    def __init__(self, root: Path, *, writable: bool, allow_create: bool = False) -> None:
        self._root = root
        self._directory = _directory_id(root)
        self._lock = _file_id((root / _LOCK).lstat())
        self._writable = writable
        self._allow_create = allow_create
        self._active = False
        self._ready = False
        self._expected: _Snapshot | None = None

    def _check_lock(self) -> None:
        if (not self._active or _directory_id(self._root) != self._directory
                or _file_id((self._root / _LOCK).lstat()) != self._lock):
            raise BackupError("Monitor lock no longer valid")

    def _snapshot(self) -> _Snapshot | None:
        self._check_lock()
        snapshot = _load(self._root / _STATE)
        self._check_lock()
        return snapshot

    def _before_publish(self) -> None:
        if self._snapshot() != self._expected:
            raise BackupError("Monitor state changed since last read")

    def read(self) -> dict[str, Any] | None:
        """Return None only for an absent state file in a locked directory."""
        self._ready = False
        with _store_errors():
            snapshot = self._snapshot()
            result = _decode(snapshot[1]) if snapshot is not None else None
            self._expected = snapshot
            self._ready = True
            return result

    def write(self, data: dict[str, Any]) -> None:
        """Publish only after a successful read, rechecking after staging and fsync."""
        if not self._writable or not self._ready or not self._active:
            raise BackupError("Monitor update requires a writable session and a successful read")
        self._ready = False
        initial = self._expected is None
        if initial and not self._allow_create:
            raise BackupError("Monitor state missing")
        with _store_errors():
            encoded = json.dumps(data, allow_nan=False, sort_keys=True).encode("ascii")
            if len(encoded) > _MAX_BYTES:
                raise BackupError("Monitor state too large")
            # Snapshot the caller's JSON before staging. Do not publish a value
            # that would be rejected or change shape on the next read.
            document = _decode(encoded)
            if document != data:
                raise BackupError("Invalid monitor state")
            self._check_lock()
            _write_metadata(self._root, _STATE, document, initial=initial, before_publish=self._before_publish)
            published = self._snapshot()
            if published is None or published[1] != encoded:
                raise BackupError("Published monitor state changed")
            self._expected = published
            self._ready = True


@contextmanager
def monitor_store(
    directory: str | Path, *, create: bool, writable: bool | None = None, lock_wait_seconds: int = 0,
) -> Iterator[MonitorStore]:
    """Lock the store, allowing updates to existing state independently of initialization.

    By default only creating sessions can write. With create=False, writable=True
    permits updates but never initializes the directory, lock or state file.
    """
    with ExitStack() as stack:
        with _store_errors():
            _validate_lock_wait(lock_wait_seconds)
            if type(create) is not bool or not isinstance(directory, (str, Path)) or not str(directory).strip():
                raise BackupError("Invalid monitor directory or mode")
            if writable is None:
                writable = create
            if type(writable) is not bool or (create and not writable):
                raise BackupError("Invalid monitor write mode")
            path = Path(directory)
            if str(path).startswith(("//", "\\\\")):
                raise BackupError("Expected a local monitor directory")
            reject_link(path.parent.lstat())
            try:
                expected = _directory_id(path)
            except FileNotFoundError:
                if not create:
                    raise
                path.mkdir(mode=0o700, exist_ok=True)
                expected = _directory_id(path)
                sync_directory(path.parent)
            root = stack.enter_context(_locked(
                path, create=create, lock_name=_LOCK, wait_seconds=lock_wait_seconds,
            ))
            store = MonitorStore(root, writable=writable, allow_create=create)
            if store._directory != expected:
                raise BackupError("Monitor directory replaced before locking")
        try:
            store._active = True
            yield store
        finally:
            store._active = False
