"""Select backups to retain from verified creation times, without filesystem access."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone


def _utc(value: datetime, name: str) -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")
    try:
        return value.astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError(f"{name} is outside the supported UTC range") from exc


@dataclass(frozen=True)
class RetentionPolicy:
    """Keep recent archives and the latest archive in each selected UTC period."""

    keep_last: int = 7
    keep_daily: int = 7
    keep_weekly: int = 4
    keep_monthly: int = 6
    min_age_hours: int = 24

    def __post_init__(self) -> None:
        for name, value, low, high in (
            ("keep_last", self.keep_last, 1, 100_000),
            ("keep_daily", self.keep_daily, 0, 100_000),
            ("keep_weekly", self.keep_weekly, 0, 100_000),
            ("keep_monthly", self.keep_monthly, 0, 100_000),
            ("min_age_hours", self.min_age_hours, 0, 876_000),
        ):
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"{name} must be an integer in [{low}, {high}]")

    def select(self, archives: Mapping[str, datetime], *, now: datetime) -> dict[str, list[str]]:
        """Return all names newest first, breaking ties by ascending filename.

        Only occupied UTC days, ISO weeks and months count toward the limits.
        Each rule selects independently. An empty list marks a cleanup candidate.
        """
        current = _utc(now, "now")
        entries = []
        for name, created in archives.items():
            if not isinstance(name, str) or not name:
                raise ValueError("archive name must be a nonempty string")
            created = _utc(created, "archive creation time")
            if created > current:
                raise ValueError("archive creation time is in the future")
            entries.append((current - created, name, created))

        minimum_age = timedelta(hours=self.min_age_hours)
        days: set[date] = set()
        weeks: set[tuple[int, int]] = set()
        months: set[tuple[int, int]] = set()
        result: dict[str, list[str]] = {}
        for age, name, created in sorted(entries):
            reasons: list[str] = []
            day = created.date()
            iso = day.isocalendar()
            week = (iso.year, iso.week)
            month = (day.year, day.month)
            if len(result) < self.keep_last:
                reasons.append("latest")
            if len(days) < self.keep_daily and day not in days:
                days.add(day)
                reasons.append("daily")
            if len(weeks) < self.keep_weekly and week not in weeks:
                weeks.add(week)
                reasons.append("weekly")
            if len(months) < self.keep_monthly and month not in months:
                months.add(month)
                reasons.append("monthly")
            if age < minimum_age:
                reasons.append("young")
            result[name] = reasons
        return result
