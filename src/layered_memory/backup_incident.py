"""Classify consecutive backup health observations without performing I/O."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

from dataclasses import dataclass


_MAX_THRESHOLD = 1000
_MAX_TIME = 253_402_300_799  # 9999-12-31T23:59:59Z
_MAX_COUNT = (1 << 63) - 1


def _integer(name: str, value: int, low: int, high: int) -> None:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")


@dataclass(frozen=True)
class IncidentPolicy:
    """Thresholds count consecutive checks. Zero reminder hours disables reminders."""

    fail_after: int = 2
    recover_after: int = 2
    remind_hours: int = 24

    def __post_init__(self) -> None:
        _integer("fail_after", self.fail_after, 1, _MAX_THRESHOLD)
        _integer("recover_after", self.recover_after, 1, _MAX_THRESHOLD)
        _integer("remind_hours", self.remind_hours, 0, 876_000)


@dataclass(frozen=True)
class Incident:
    """Persistable streaks and UTC Unix seconds for one monitored directory.

    An open incident retains its opening and latest alert times through partial
    recovery. Both times clear on recovery. Only the initial state has no check.
    """

    phase: str = "healthy"
    failures: int = 0
    successes: int = 0
    last_check: int | None = None
    opened_at: int | None = None
    last_alert: int | None = None

    def __post_init__(self) -> None:
        if type(self.phase) is not str or self.phase not in ("healthy", "failing", "open", "recovering"):
            raise ValueError("Invalid incident phase")
        _integer("failures", self.failures, 0, _MAX_COUNT)
        _integer("successes", self.successes, 0, _MAX_COUNT)
        for name, value in (("last_check", self.last_check), ("opened_at", self.opened_at),
                            ("last_alert", self.last_alert)):
            if value is not None:
                _integer(name, value, 0, _MAX_TIME)

        if self.last_check is None:
            if (self.phase != "healthy" or self.failures or self.successes
                    or self.opened_at is not None or self.last_alert is not None):
                raise ValueError("Incident history requires a last_check")
            return

        if self.phase in ("open", "recovering"):
            if (self.opened_at is None or self.last_alert is None
                    or not self.opened_at <= self.last_alert <= self.last_check):
                raise ValueError("Invalid incident alert times")
        elif self.opened_at is not None or self.last_alert is not None:
            raise ValueError("Inactive incidents cannot have alert times")

        if self.phase in ("healthy", "recovering"):
            if not self.successes or self.failures:
                raise ValueError("Expected consecutive successes")
        elif not self.failures or self.successes:
            raise ValueError("Expected consecutive failures")
        if self.phase in ("failing", "recovering") and max(self.successes, self.failures) >= _MAX_THRESHOLD:
            raise ValueError("Pending streak already reached every possible threshold")

    def observe(self, *, healthy: bool, now: int, policy: IncidentPolicy) -> tuple[Incident, str | None]:
        """Advance one check. Only a failing check can trigger a reminder.

        Delayed checks emit at most one reminder and start a new interval
        from the observation time. Multiple checks in one second are allowed.
        """
        if type(healthy) is not bool:
            raise ValueError("healthy must be a boolean")
        if not isinstance(policy, IncidentPolicy):
            raise ValueError("Expected an IncidentPolicy")
        _integer("now", now, 0, _MAX_TIME)
        if self.last_check is not None and now < self.last_check:
            raise ValueError("Backup check time moved backwards")

        if healthy:
            successes = min(self.successes + 1, _MAX_COUNT)
            if self.opened_at is not None and successes < policy.recover_after:
                return Incident("recovering", successes=successes, last_check=now,
                                opened_at=self.opened_at, last_alert=self.last_alert), None
            recovered = self.opened_at is not None
            return Incident(successes=successes, last_check=now), "backup_recovered" if recovered else None

        failures = min(self.failures + 1, _MAX_COUNT)
        if self.opened_at is None:
            if failures < policy.fail_after:
                return Incident("failing", failures=failures, last_check=now), None
            return Incident("open", failures=failures, last_check=now,
                            opened_at=now, last_alert=now), "backup_failure"

        last_alert = self.last_alert
        event = None
        if policy.remind_hours and last_alert is not None and now - last_alert >= policy.remind_hours * 3600:
            last_alert = now
            event = "backup_reminder"
        return Incident("open", failures=failures, last_check=now,
                        opened_at=self.opened_at, last_alert=last_alert), event
