"""Evaluate the age of saved monitor results and render Prometheus text metrics."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

from copy import deepcopy
from typing import Any

from layered_memory.backup_incident import _MAX_TIME, _integer


_PREFIX = "layered_memory_backup_monitor_"
_CHANNELS = ("stderr", "spool", "webhook")
_PHASES = ("healthy", "failing", "open", "recovering")


def _validate_age_limits(max_check_age_minutes: int | None, max_pending_age_minutes: int | None) -> None:
    for name, limit in (("max_check_age_minutes", max_check_age_minutes),
                        ("max_pending_age_minutes", max_pending_age_minutes)):
        if limit is not None:
            _integer(name, limit, 1, 5_256_000)


def evaluate_status(
    summary: dict[str, Any], *, now: int, max_check_age_minutes: int | None = None,
    max_pending_age_minutes: int | None = None,
) -> dict[str, Any]:
    """Add freshness checks to a validated monitor summary at a given Unix second.

    A deadline is inclusive. Age limits are independent and disabled by default.
    Clock rollback is always an error, even when both limits are disabled.
    """
    _integer("now", now, 0, _MAX_TIME)
    _validate_age_limits(max_check_age_minutes, max_pending_age_minutes)

    elapsed = now - summary["last_check"]
    oldest = summary["oldest_pending_at"]
    pending_age = None if oldest is None else max(0, now - oldest)
    check_overdue = max_check_age_minutes is not None and elapsed > max_check_age_minutes * 60
    delivery_overdue = (max_pending_age_minutes is not None and pending_age is not None
                        and pending_age > max_pending_age_minutes * 60)
    report = deepcopy(summary)
    report.update(
        check_age_seconds=max(0, elapsed),
        oldest_pending_age_seconds=pending_age,
        check_overdue=check_overdue,
        delivery_overdue=delivery_overdue,
        clock_rollback=elapsed < 0,
    )
    if elapsed < 0 or check_overdue or delivery_overdue:
        report["status"] = "error"
    return report


def _number(value: int) -> int:
    """Accept only integer samples and render flags as zero or one."""
    if type(value) not in (int, bool) or value < 0:
        raise ValueError("Expected a nonnegative integer metric")
    return int(value)


def prometheus_metrics(report: dict[str, Any]) -> str:
    """Render Prometheus 0.0.4 text with a fixed set of gauge names and labels.

    An empty queue has age zero. Iterate only over known channels and phases
    so arbitrary keys or text from a report cannot become labels or samples.
    """
    lines: list[str] = []

    def family(name: str, description: str) -> str:
        metric = _PREFIX + name
        lines.extend((f"# HELP {metric} {description}", f"# TYPE {metric} gauge"))
        return metric

    def gauge(name: str, description: str, value: int) -> None:
        metric = family(name, description)
        lines.append(f"{metric} {_number(value)}")

    gauge("last_check_timestamp_seconds", "Unix time of the last backup health check.", report["last_check"])
    gauge("check_age_seconds", "Seconds since the last check.", report["check_age_seconds"])
    gauge("check_overdue", "Whether the last check exceeds its age limit.", report["check_overdue"])
    gauge("delivery_overdue", "Whether a queued notice exceeds its age limit.", report["delivery_overdue"])
    gauge("clock_rollback", "Whether the last check is in the future.", report["clock_rollback"])
    gauge("ok", "Whether the evaluated monitor status is OK.", report["status"] == "ok")
    gauge("pending", "Notices awaiting delivery to any channel.", report["pending"])
    by_channel = family("pending_by_channel", "Notices awaiting delivery on each channel.")
    for channel in _CHANNELS:
        count = _number(report["pending_by_channel"][channel])
        lines.append(f'{by_channel}{{channel="{channel}"}} {count}')

    age = report["oldest_pending_age_seconds"]
    gauge("oldest_pending_age_seconds", "Age of the oldest queued notice or zero for an empty queue.",
          0 if age is None else age)
    phase = family("phase", "One for the current incident phase and zero for all other phases.")
    for value in _PHASES:
        lines.append(f'{phase}{{phase="{value}"}} {int(report["phase"] == value)}')
    gauge("consecutive_failures", "Current number of consecutive failed checks.", report["failures"])
    gauge("consecutive_successes", "Current number of consecutive successful checks.", report["successes"])
    return "\n".join(lines) + "\n"
