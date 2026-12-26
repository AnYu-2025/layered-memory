# SPDX-License-Identifier: MIT
"""Boundary cases for deterministic UTC backup retention."""

from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone, tzinfo
from types import MappingProxyType

from layered_memory.backup_retention import RetentionPolicy


NOW = datetime(2025, 3, 1, 10, tzinfo=timezone.utc)


class RetentionPolicyTests(unittest.TestCase):
    def test_defaults_are_immutable_and_empty_input_is_valid(self):
        policy = RetentionPolicy()
        self.assertEqual(policy, RetentionPolicy(7, 7, 4, 6, 24))
        with self.assertRaises(FrozenInstanceError):
            setattr(policy, "keep_last", 0)
        self.assertEqual(policy.select({}, now=NOW), {})
        self.assertEqual(policy.select({"one": NOW}, now=NOW), {
            "one": ["latest", "daily", "weekly", "monthly", "young"],
        })

    def test_all_limits_are_strict_bounded_integers(self):
        for name in ("keep_last", "keep_daily", "keep_weekly", "keep_monthly", "min_age_hours"):
            low = 1 if name == "keep_last" else 0
            high = 876_000 if name == "min_age_hours" else 100_000
            for value in (low, high):
                self.assertEqual(getattr(RetentionPolicy(**{name: value}), name), value)
            for invalid in (low - 1, high + 1, True, False, 1.0, "1", None):
                with self.subTest(name=name, value=invalid), self.assertRaisesRegex(ValueError, name):
                    RetentionPolicy(**{name: invalid})

    def test_every_timestamp_requires_an_offset(self):
        class MissingOffset(tzinfo):
            def utcoffset(self, dt):
                return None

        for invalid in (NOW.replace(tzinfo=None), NOW.replace(tzinfo=MissingOffset()), NOW.date(), None):
            with self.subTest(value=invalid):
                with self.assertRaisesRegex(ValueError, "timezone-aware"):
                    RetentionPolicy().select({}, now=invalid)
                with self.assertRaisesRegex(ValueError, "timezone-aware"):
                    RetentionPolicy().select({"bad": invalid}, now=NOW)

    def test_future_times_and_unrepresentable_utc_dates_fail_closed(self):
        later = NOW + timedelta(microseconds=1)
        archives = {"old": NOW, "future": later.astimezone(timezone(timedelta(hours=-8)))}
        with self.assertRaisesRegex(ValueError, "future"):
            RetentionPolicy().select(archives, now=NOW)
        east = timezone(timedelta(hours=1))
        with self.assertRaisesRegex(ValueError, "UTC range"):
            RetentionPolicy().select({"early": datetime.min.replace(tzinfo=east)}, now=NOW)

    def test_disabling_calendar_and_age_rules_keeps_only_the_latest_n(self):
        policy = RetentionPolicy(keep_last=2, keep_daily=0, keep_weekly=0, keep_monthly=0, min_age_hours=0)
        archives = {"old": NOW - timedelta(days=500), "new": NOW, "recent": NOW - timedelta(hours=1)}
        self.assertEqual(policy.select(archives, now=NOW), {
            "new": ["latest"], "recent": ["latest"], "old": [],
        })

    def test_age_cutoff_is_exclusive_even_for_fractional_seconds(self):
        policy = RetentionPolicy(1, 0, 0, 0, 24)
        cutoff = NOW - timedelta(hours=24)
        result = policy.select({
            "first": NOW,
            "young": cutoff + timedelta(microseconds=1),
            "exact": cutoff,
            "older": cutoff - timedelta(microseconds=1),
        }, now=NOW)
        self.assertEqual(result, {"first": ["latest", "young"], "young": ["young"], "exact": [], "older": []})

    def test_equal_instants_use_filename_order_independent_of_input_order(self):
        policy = RetentionPolicy(1, 1, 1, 1, 0)
        same = NOW.astimezone(timezone(timedelta(hours=-11)))
        items = [("z", same), ("b", NOW), ("a", same)]
        for entries in (items, reversed(items)):
            originals = MappingProxyType(dict(entries))
            result = policy.select(originals, now=NOW)
            self.assertEqual(list(result), ["a", "b", "z"])
            self.assertEqual(result, {"a": ["latest", "daily", "weekly", "monthly"], "b": [], "z": []})

    def test_sparse_calendar_buckets_keep_one_newest_entry_per_occupied_period(self):
        policy = RetentionPolicy(1, 2, 2, 3, 0)
        archives = {
            "monday": datetime(2025, 2, 24, tzinfo=timezone.utc),
            "friday": datetime(2025, 2, 28, tzinfo=timezone.utc),
            "first": NOW,
            "second": NOW - timedelta(minutes=30),
            "prior-year": datetime(2024, 3, 1, tzinfo=timezone.utc),
            "old": datetime(2024, 2, 29, tzinfo=timezone.utc),
        }
        self.assertEqual(policy.select(archives, now=NOW), {
            "first": ["latest", "daily", "weekly", "monthly"],
            "second": [],
            "friday": ["daily", "monthly"],
            "monday": [],
            "prior-year": ["weekly", "monthly"],
            "old": [],
        })

    def test_iso_week_crosses_calendar_year_and_turns_over_on_monday(self):
        policy = RetentionPolicy(1, 0, 3, 0, 0)
        archives = {
            "mon": datetime(2021, 1, 4, tzinfo=timezone.utc),
            "sun": datetime(2021, 1, 3, 23, 59, tzinfo=timezone.utc),
            "thu": datetime(2020, 12, 31, tzinfo=timezone.utc),
            "earlier-week-one": datetime(2019, 12, 30, tzinfo=timezone.utc),
        }
        self.assertEqual(policy.select(archives, now=NOW), {
            "mon": ["latest", "weekly"], "sun": ["weekly"], "thu": [], "earlier-week-one": ["weekly"],
        })

    def test_day_and_month_use_utc_instead_of_local_calendar(self):
        policy = RetentionPolicy(1, 2, 0, 2, 0)
        east = timezone(timedelta(hours=8))
        west = timezone(timedelta(hours=-5))
        archives = {
            "march-utc": datetime(2025, 2, 28, 19, tzinfo=west),
            "feb-utc": datetime(2025, 3, 1, 7, 59, tzinfo=east),
            "feb-older": datetime(2025, 2, 28, 12, tzinfo=west),
        }
        self.assertEqual(policy.select(archives, now=NOW.astimezone(east)), {
            "march-utc": ["latest", "daily", "monthly"],
            "feb-utc": ["daily", "monthly"],
            "feb-older": [],
        })
