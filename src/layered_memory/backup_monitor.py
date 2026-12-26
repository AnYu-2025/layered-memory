"""Persistent health monitoring with ordered, independently acknowledged notices."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import os
import re
import secrets
import time
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from layered_memory import backup_alerts
from layered_memory.backup import BackupError, _backup_errors, _password_file
from layered_memory.backup_auto import _validate_lock_wait
from layered_memory.backup_files import plan_id
from layered_memory.backup_health import _empty_report, _validate_thresholds, check_backup_health
from layered_memory.backup_incident import Incident, IncidentPolicy
from layered_memory.backup_metrics import _validate_age_limits, evaluate_status
from layered_memory.backup_monitor_store import MonitorStore, monitor_store

_FORMAT = "layered-memory.monitor.v1"
_MAX_PENDING = 512
_BATCH = 8
_CHANNELS = ("stderr", "spool", "webhook")
_KINDS = ("backup_failure", "backup_reminder", "backup_recovered")
# Persist and forward only known diagnostics. No free-form error messages,
# credentials, archive paths or webhook addresses enter a notice.
_ISSUES = frozenset({
    "archive_missing", "archive_invalid", "archive_changed", "latest_unverified",
    "space_unavailable", "temporary_entries", "unregistered_archives", "index_missing",
    "index_invalid", "repository_changed", "clock_rollback", "stale",
    "repository_unavailable", "lock_unavailable", "insufficient_copies", "low_space",
    "study_required", "drill_required", "credentials_failed",
})


class _ConfigurationChanged(BackupError):
    alert_code = "configuration_changed"


class _QueueFull(BackupError):
    alert_code = "queue_full"


def _scope(
    directory: Path, state_dir: Path, password_file: Path | None, alert_dir: Path | None,
    webhook_file: Path | None, policy: IncidentPolicy, thresholds: dict[str, Any],
) -> str:
    """A different target or policy cannot silently close a previous incident."""
    for path in (directory, state_dir, password_file, alert_dir, webhook_file):
        if path is not None and str(path).startswith(("//", "\\\\")):
            raise BackupError("Monitor paths must be local")
    folders = [directory.resolve(), state_dir.resolve()]
    if alert_dir is not None:
        folders.append(alert_dir.resolve())
    for i, folder in enumerate(folders):
        for other in folders[:i]:
            if folder.is_relative_to(other) or other.is_relative_to(folder):
                raise BackupError("Backup, monitor and alert directories must be separate")
    for path in (password_file, webhook_file):
        if path is not None and str(path) != "-":
            resolved = path.resolve()
            if any(resolved.is_relative_to(folder) or folder.is_relative_to(resolved) for folder in folders):
                raise BackupError("Keep credentials outside backup, monitor and alert directories")
    if webhook_file is not None and (str(webhook_file) == "-" or (
            password_file is not None and webhook_file.resolve() == password_file.resolve())):
        raise BackupError("Expected a separate webhook file")
    return plan_id({
        "folders": [os.path.normcase(path) for path in folders],
        "webhook": os.path.normcase(webhook_file.resolve()) if webhook_file else None,
        "policy": asdict(policy), "thresholds": thresholds,
    })


def _configuration(
    directory: str | Path, state_dir: str | Path, policy: IncidentPolicy,
    max_age_hours: int, min_copies: int, min_free_mib: int, require_study: bool, require_drill: bool,
    alert_dir: str | Path | None, webhook_file: str | Path | None, password_file: Path | None = None,
) -> tuple[str, dict[str, Path | None], dict[str, Any]]:
    """Reproduce the original v1 binding even for a credential-free retry."""
    with _backup_errors(alert_code="configuration_failed"):
        paths = [directory, state_dir] + [p for p in (alert_dir, webhook_file) if p is not None]
        if any(not isinstance(p, (str, Path)) or not str(p).strip() for p in paths):
            raise BackupError("Expected nonempty paths")
        if not isinstance(policy, IncidentPolicy):
            raise BackupError("Expected an IncidentPolicy")
        _validate_thresholds(max_age_hours, min_copies, min_free_mib, require_study, require_drill)
        thresholds: dict[str, Any] = {
            "max_age_hours": max_age_hours, "min_copies": min_copies, "min_free_mib": min_free_mib,
            "require_study": require_study, "require_drill": require_drill,
        }
        channels: dict[str, Path | None] = {"stderr": None}
        if alert_dir is not None:
            channels["spool"] = Path(alert_dir)
        if webhook_file is not None:
            channels["webhook"] = Path(webhook_file)
        scope = _scope(Path(directory), Path(state_dir), password_file, channels.get("spool"),
                       channels.get("webhook"), policy, thresholds)
        return scope, channels, thresholds


def _valid_issues(issues: Any) -> bool:
    return (isinstance(issues, list) and all(isinstance(s, str) and s in _ISSUES for s in issues)
            and issues == sorted(set(issues)))


def _validate(data: dict[str, Any]) -> Incident:
    """Check the entire queue before sending anything, including later entries."""
    if (set(data) != {"format", "scope", "incident", "issues", "pending"}
            or data["format"] != _FORMAT or not isinstance(data["scope"], str)
            or not re.fullmatch("[0-9a-f]{64}", data["scope"])
            or not isinstance(data["incident"], dict) or set(data["incident"]) != set(asdict(Incident()))
            or not _valid_issues(data["issues"]) or not isinstance(data["pending"], list)
            or len(data["pending"]) > _MAX_PENDING):
        raise BackupError("Invalid monitor state")
    incident = Incident(**data["incident"])
    if (incident.last_check is None
            or bool(data["issues"]) != (incident.phase in ("failing", "open"))):
        raise BackupError("Inconsistent incident state")
    ids: set[str] = set()
    previous = 0
    previous_kind = None
    waiting: set[str] = set()
    for item in data["pending"]:
        if (not isinstance(item, dict) or set(item) != {"id", "kind", "at", "issues", "channels"}
                or not isinstance(item["id"], str) or not re.fullmatch("[0-9a-f]{32}", item["id"])
                or item["id"] in ids or item["kind"] not in _KINDS
                or type(item["at"]) is not int or not previous <= item["at"] <= incident.last_check
                or not _valid_issues(item["issues"])
                or bool(item["issues"]) != (item["kind"] != "backup_recovered")
                or not isinstance(item["channels"], list) or not item["channels"]
                or item["channels"] != [c for c in _CHANNELS if c in item["channels"]]):
            raise BackupError("Invalid queued notification")
        # Each channel can only have an undelivered suffix of the event stream.
        # Completed incidents alternate with a failure and optional reminders.
        if (not waiting.issubset(item["channels"]) or (previous_kind is not None and
                (previous_kind == "backup_recovered") != (item["kind"] == "backup_failure"))):
            raise BackupError("Invalid notification order")
        ids.add(item["id"])
        previous = item["at"]
        previous_kind = item["kind"]
        waiting = set(item["channels"])
    if previous_kind is not None:
        if incident.opened_at is None:
            if previous_kind != "backup_recovered":
                raise BackupError("Missing recovery notification")
        elif (previous_kind == "backup_recovered" or previous != incident.last_alert
              or (previous_kind == "backup_failure") != (previous == incident.opened_at)):
            raise BackupError("Notification does not match the open incident")
    return incident


def _summary(data: dict[str, Any]) -> dict[str, Any]:
    pending = data["pending"]
    return {
        **data["incident"], "issues": data["issues"], "pending": len(pending),
        "pending_by_channel": {c: sum(c in p["channels"] for p in pending) for c in _CHANNELS},
        "oldest_pending_at": pending[0]["at"] if pending else None,
        "status": "ok" if not pending and data["incident"]["phase"] == "healthy" else "error",
    }


def _validate_for_delivery(
    data: dict[str, Any], scope: str, channels: dict[str, Path | None], policy: IncidentPolicy,
) -> Incident:
    incident = _validate(data)
    if (data["scope"] != scope
            or any(not set(item["channels"]) <= channels.keys() for item in data["pending"])):
        raise _ConfigurationChanged("Monitor configuration changed. Use a separate state directory")
    if ((incident.phase == "failing" and incident.failures >= policy.fail_after)
            or (incident.phase == "recovering" and incident.successes >= policy.recover_after)):
        raise BackupError("Incident streak inconsistent with policy")
    interval = policy.remind_hours * 3600
    if (incident.opened_at is not None and incident.last_alert is not None
            and incident.last_alert != incident.opened_at
            and (not interval or incident.last_alert - incident.opened_at < interval)):
        raise BackupError("Invalid incident reminder time")
    # Acknowledged events may have been removed from the head. Check each
    # remaining reminder against its predecessor and the known opening time.
    pending = data["pending"]
    opened = incident.opened_at
    for index in range(len(pending) - 1, -1, -1):
        item = pending[index]
        if item["kind"] == "backup_recovered":
            opened = None
        elif item["kind"] == "backup_failure":
            if opened is not None and item["at"] != opened:
                raise BackupError("Incorrect incident opening time")
        elif (not interval or (index and item["at"] - pending[index - 1]["at"] < interval)
              or (opened is not None and item["at"] - opened < interval)):
            raise BackupError("Reminder inconsistent with policy")
    return incident


def monitor_status(
    state_dir: str | Path, *, max_check_age_minutes: int | None = None,
    max_pending_age_minutes: int | None = None, lock_wait_seconds: int = 0,
) -> dict[str, Any]:
    """Inspect the last persisted result without checking backups or delivering events."""
    with _backup_errors(alert_code="configuration_failed"):
        _validate_age_limits(max_check_age_minutes, max_pending_age_minutes)
        _validate_lock_wait(lock_wait_seconds)
    with monitor_store(state_dir, create=False, lock_wait_seconds=lock_wait_seconds) as store:
        data = store.read()
        if data is None:
            raise BackupError("Monitor state missing")
        _validate(data)
        with _backup_errors(alert_code="configuration_failed"):
            return evaluate_status(_summary(data), now=int(time.time()),
                                   max_check_age_minutes=max_check_age_minutes,
                                   max_pending_age_minutes=max_pending_age_minutes)


def _deliver(channel: str, target: Path | None, item: dict[str, Any]) -> None:
    timestamp = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=item["at"])
    line = json.dumps({
        "operation": "monitor", "event": item["kind"], "event_id": item["id"],
        "issues": item["issues"], "timestamp": timestamp.isoformat(),
    }, separators=(",", ":"))
    if channel == "stderr":
        if not backup_alerts._stderr(line):
            raise OSError("Unable to write event")
    elif target is None:
        raise BackupError("Missing notification destination")
    elif channel == "spool":
        backup_alerts._spool(target, line.encode("ascii"), event_id=item["id"])
    else:
        backup_alerts._post(target, line.encode("ascii"), event_id=item["id"])


def _drain(
    store: MonitorStore, data: dict[str, Any], channels: dict[str, Path | None], remaining: dict[str, int],
) -> None:
    # Do not send recovery before failure on the same channel. A failed
    # webhook never delays local publication. A crash can replay an ID.
    pending = data["pending"]
    for channel, target in channels.items():
        backlog = [item for item in pending if channel in item["channels"]]
        for item in backlog[:remaining[channel]]:
            remaining[channel] -= 1
            try:
                _deliver(channel, target, item)
            except Exception:
                remaining[channel] = 0
                backup_alerts._stderr(json.dumps({"event": "alert_delivery_failed", "channel": channel}))
                break
            item["channels"].remove(channel)
            if not item["channels"]:
                pending.remove(item)
            store.write(data)


def retry_notifications(
    directory: str | Path, state_dir: str | Path, *, execute: bool = False,
    limit: int = _BATCH, lock_wait_seconds: int = 0,
    policy: IncidentPolicy = IncidentPolicy(), max_age_hours: int = 30, min_copies: int = 1,
    min_free_mib: int = 0, require_study: bool = False, require_drill: bool = False,
    alert_dir: str | Path | None = None, webhook_file: str | Path | None = None,
) -> dict[str, Any]:
    """Preview or retry existing events without advancing the monitor's heartbeat."""
    with _backup_errors(alert_code="configuration_failed"):
        if type(execute) is not bool or type(limit) is not int or not 1 <= limit <= 64:
            raise BackupError("Expected a boolean execute and an integer limit in [1, 64]")
        _validate_lock_wait(lock_wait_seconds)
    scope, channels, _ = _configuration(
        directory, state_dir, policy, max_age_hours, min_copies, min_free_mib, require_study,
        require_drill, alert_dir, webhook_file,
    )
    with monitor_store(state_dir, create=False, writable=execute, lock_wait_seconds=lock_wait_seconds) as store:
        data = store.read()
        if data is None:
            raise BackupError("Monitor state missing")
        _validate_for_delivery(data, scope, channels, policy)
        before = _summary(data)
        if execute and before["pending"]:
            with _backup_errors(alert_code="clock_rollback"):
                if int(time.time()) < before["last_check"]:
                    raise BackupError("Monitor time moved backwards")
            _drain(store, data, channels, dict.fromkeys(channels, limit))
        after = _summary(data)
        return {
            **after, "executed": execute, "pending_before": before["pending"],
            "eligible_by_channel": {c: min(limit, before["pending_by_channel"][c]) for c in _CHANNELS},
            "delivered_by_channel": {
                c: before["pending_by_channel"][c] - after["pending_by_channel"][c] for c in _CHANNELS
            },
        }


def monitor_backups(
    directory: str | Path, state_dir: str | Path, *, password_file: str | Path,
    policy: IncidentPolicy = IncidentPolicy(), max_age_hours: int = 30, min_copies: int = 1,
    min_free_mib: int = 0, require_study: bool = False, require_drill: bool = False,
    alert_dir: str | Path | None = None, webhook_file: str | Path | None = None,
    lock_wait_seconds: int = 0,
) -> dict[str, Any]:
    """Record a single observation and deliver queued notifications in order."""
    with _backup_errors(alert_code="configuration_failed"):
        _validate_lock_wait(lock_wait_seconds)
        if not isinstance(password_file, (str, Path)) or not str(password_file).strip():
            raise BackupError("Expected a nonempty password path")
    scope, channels, thresholds = _configuration(
        directory, state_dir, policy, max_age_hours, min_copies, min_free_mib, require_study,
        require_drill, alert_dir, webhook_file, Path(password_file),
    )
    with monitor_store(state_dir, create=True, lock_wait_seconds=lock_wait_seconds) as store:
        data = store.read()
        if data is None:
            data = {"format": _FORMAT, "scope": scope, "pending": []}
            incident = Incident()
        else:
            incident = _validate_for_delivery(data, scope, channels, policy)

        try:
            key = _password_file(Path(password_file))
        except (OSError, ValueError):
            health = {**_empty_report(), "status": "error", "issues": ["credentials_failed"]}
        else:
            health = check_backup_health(directory, password=key, **thresholds)
            del key
        now = int(time.time())
        with _backup_errors(alert_code="clock_rollback"):
            incident, event = incident.observe(healthy=health["status"] == "ok", now=now, policy=policy)
        pending = data["pending"]
        # Never discard undelivered events, even during an extended outage.
        remaining = dict.fromkeys(channels, _BATCH)
        if event and len(pending) == _MAX_PENDING:
            _drain(store, data, channels, remaining)
            if len(pending) == _MAX_PENDING:
                raise _QueueFull("Monitor queue full. Restore notification delivery")
        data.update(incident=asdict(incident), issues=health["issues"])
        if event:
            pending.append({
                "id": secrets.token_hex(16), "kind": event, "at": now,
                "issues": health["issues"], "channels": list(channels),
            })
        _validate(data)
        store.write(data)
        _drain(store, data, channels, remaining)
        return {**_summary(data), "event": event, "health": health}
