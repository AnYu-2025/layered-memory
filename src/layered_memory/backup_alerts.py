"""Minimal backup failure notices for stderr and opt-in delivery channels."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import ssl
import stat
import sys
import tempfile
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timezone
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

from layered_memory.backup_files import fingerprint, identity, reject_link, sync_directory


_OPERATIONS = {"auto", "health", "drill", "prune", "create", "verify", "restore", "retire", "rekey", "plan",
               "points", "recover"}
_CODES = {
    "operation_failed", "credentials_failed", "configuration_failed", "backup_failed",
    "drill_failed", "prune_failed", "health_failed", "unhealthy", "output_failed", "encryption_unavailable",
    "points_unavailable", "recovery_failed", "recovery_blocked", "recovery_plan_changed",
}
_MAX_URL = 4096


def _private(info: os.stat_result) -> None:
    # Windows relies on ACLs inherited from the operator's private directory.
    if sys.platform == "win32":
        return
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError


def _spool(directory: Path, payload: bytes, *, event_id: str | None = None) -> None:
    reject_link(directory.parent.lstat())
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    reject_link(info)
    _private(info)
    if not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError
    root = directory.resolve(strict=True)
    if event_id is not None and not re.fullmatch("[a-f0-9]{32}", event_id):
        raise ValueError("Invalid event ID")
    target = root / f"lm-alert-{event_id or secrets.token_hex(16)}.json"
    if event_id is not None and os.path.lexists(target):
        # A crash between publishing and saving the receipt may replay this ID.
        info = target.lstat()
        _private(info)
        if info.st_size != len(payload) or fingerprint(target)["sha256"] != hashlib.sha256(payload).hexdigest():
            raise ValueError("Alert destination already taken")
        sync_directory(root)
        return
    with tempfile.TemporaryDirectory(prefix=".lm-alert-", dir=root) as tmp:
        stage = Path(tmp) / "event"
        with stage.open("xb") as stream:
            os.chmod(stage, 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # Never expose a partial JSON file or replace a concurrent delivery.
        os.link(stage, target)
    sync_directory(root)


def _webhook_url(path: Path) -> str:
    if str(path) == "-" or str(path).startswith(("//", "\\\\")):
        raise ValueError
    reject_link(path.parent.lstat())
    info = path.lstat()
    _private(info)
    expected = identity(info)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        current = os.fstat(stream.fileno())
        _private(current)
        if identity(current) != expected:
            raise ValueError
        raw = stream.read(_MAX_URL + 3)
    final = path.lstat()
    _private(final)
    if identity(final) != expected or len(raw) != expected["size"]:
        raise ValueError
    if raw.endswith(b"\n"):
        raw = raw[:-1].removesuffix(b"\r")
    # Reject control characters before urlsplit can silently remove them.
    if len(raw) > _MAX_URL or not re.fullmatch(rb"[!-~]+", raw) or b"\\" in raw or b"#" in raw:
        raise ValueError
    return raw.decode("ascii")


def _post(path: Path, payload: bytes, *, event_id: str | None = None) -> None:
    url = urlsplit(_webhook_url(path))
    if (url.scheme != "https" or not url.hostname or url.port == 0
            or not re.fullmatch(r"(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(?::[0-9]{1,5})?", url.netloc)):
        raise ValueError
    resource = url.path or "/"
    if url.query:
        resource += "?" + url.query
    # HTTPSConnection uses neither proxy environment variables nor redirects.
    with closing(HTTPSConnection(
        url.hostname, port=url.port or 443, timeout=5, context=ssl.create_default_context(),
    )) as conn:
        conn.set_debuglevel(0)
        headers = {"Content-Type": "application/json"}
        if event_id is not None:
            if not re.fullmatch("[a-f0-9]{32}", event_id):
                raise ValueError("Invalid event ID")
            headers["Idempotency-Key"] = event_id
        conn.request("POST", resource, body=payload, headers=headers)
        with closing(conn.getresponse()) as response:
            if not 200 <= response.status < 300:
                raise ValueError


def _stderr(line: str) -> bool:
    try:
        written = sys.stderr.write(line + "\n")
        sys.stderr.flush()
        return written == len(line) + 1
    except Exception:
        return False


def emit_alert(
    operation: str, code: str, *, alert_dir: str | Path | None = None,
    webhook_file: str | Path | None = None, check_directory: Callable[[Path], None] | None = None,
) -> bool:
    """Attempt every selected channel and keep arbitrary error text out of all reports."""
    valid_op = type(operation) is str and operation in _OPERATIONS
    valid_code = type(code) is str and code in _CODES
    line = json.dumps({
        "event": "backup_failure",
        "operation": operation if valid_op else "unknown",
        "code": code if valid_code else "operation_failed",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }, separators=(",", ":"))
    ok = _stderr(line)
    if not ok:
        _stderr('{"event":"alert_delivery_failed","channel":"stderr"}')
    if not valid_op or not valid_code:
        return False
    payload = line.encode("ascii")
    for channel, destination, deliver in (("spool", alert_dir, _spool), ("webhook", webhook_file, _post)):
        if destination is None:
            continue
        try:
            if channel == "spool" and check_directory is not None:
                check_directory(Path(destination))
            deliver(Path(destination), payload)
        except Exception:
            # A channel failure must never mask the original backup failure.
            ok = False
            _stderr(json.dumps({"event": "alert_delivery_failed", "channel": channel}))
    return ok
