# SPDX-License-Identifier: MIT
"""Backup incident transitions and validation of persisted counters and timestamps."""

from __future__ import annotations

import json
import unittest
from dataclasses import FrozenInstanceError, asdict

from layered_memory.backup_incident import Incident, IncidentPolicy


DEFAULT = IncidentPolicy()


class BackupIncidentTests(unittest.TestCase):
    def test_defaults_and_immutability(self):
        self.assertEqual(DEFAULT, IncidentPolicy(2, 2, 24))
        self.assertEqual(asdict(Incident()), {
            "phase": "healthy", "failures": 0, "successes": 0,
            "last_check": None, "opened_at": None, "last_alert": None,
        })
        for instance, name in ((DEFAULT, "fail_after"), (Incident(), "failures")):
            with self.assertRaises(FrozenInstanceError):
                setattr(instance, name, 1)

    def test_policy_requires_bounded_integers(self):
        for name, low, high in (("fail_after", 1, 1000), ("recover_after", 1, 1000),
                                ("remind_hours", 0, 876_000)):
            for value in (low, high):
                self.assertEqual(getattr(IncidentPolicy(**{name: value}), name), value)
            for invalid in (low - 1, high + 1, True, False, 1.0, "1", None):
                with self.subTest(name=name, value=invalid), self.assertRaisesRegex(ValueError, name):
                    IncidentPolicy(**{name: invalid})

    def test_success_before_threshold_resets_failures_without_recovery(self):
        state = Incident()
        for now, healthy, expected in (
            (0, True, Incident(successes=1, last_check=0)),
            (1, True, Incident(successes=2, last_check=1)),
            (2, False, Incident("failing", failures=1, last_check=2)),
            (3, True, Incident(successes=1, last_check=3)),
            (4, False, Incident("failing", failures=1, last_check=4)),
        ):
            state, event = state.observe(healthy=healthy, now=now, policy=DEFAULT)
            self.assertEqual(state, expected)
            self.assertIsNone(event)

    def test_open_recover_relapse_and_reopen_across_serialized_checks(self):
        state = Incident()
        for now, healthy, expected, event in (
            (1, False, Incident("failing", 1, 0, 1), None),
            (2, False, Incident("open", 2, 0, 2, 2, 2), "backup_failure"),
            (3, False, Incident("open", 3, 0, 3, 2, 2), None),
            (4, True, Incident("recovering", 0, 1, 4, 2, 2), None),
            (5, False, Incident("open", 1, 0, 5, 2, 2), None),
            (6, True, Incident("recovering", 0, 1, 6, 2, 2), None),
            (7, True, Incident("healthy", 0, 2, 7), "backup_recovered"),
            (8, True, Incident("healthy", 0, 3, 8), None),
            (9, False, Incident("failing", 1, 0, 9), None),
            (10, False, Incident("open", 2, 0, 10, 10, 10), "backup_failure"),
        ):
            previous = asdict(state)
            resumed = Incident(**json.loads(json.dumps(previous)))
            self.assertEqual(resumed.observe(healthy=healthy, now=now, policy=DEFAULT), (expected, event))
            self.assertEqual(asdict(resumed), previous)
            state = expected

    def test_immediate_failure_and_recovery_allow_same_second_and_epoch_zero(self):
        policy = IncidentPolicy(1, 1)
        state, event = Incident().observe(healthy=False, now=0, policy=policy)
        self.assertEqual((state, event), (Incident("open", 1, 0, 0, 0, 0), "backup_failure"))
        self.assertEqual(state.observe(healthy=True, now=0, policy=policy),
                         (Incident(successes=1, last_check=0), "backup_recovered"))

    def test_reminder_boundary_is_inclusive_and_delays_do_not_generate_backlog(self):
        policy = IncidentPolicy(fail_after=1, remind_hours=1)
        state = Incident()
        for now, event, alert in (
            (0, "backup_failure", 0), (3599, None, 0), (3600, "backup_reminder", 3600),
            (3600, None, 3600), (7201, "backup_reminder", 7201),
            (36_000, "backup_reminder", 36_000), (36_001, None, 36_000),
        ):
            state, actual = state.observe(healthy=False, now=now, policy=policy)
            self.assertEqual((actual, state.opened_at, state.last_alert), (event, 0, alert))

    def test_reminder_waits_for_another_failure_during_recovery(self):
        state = Incident("open", 2, 0, 1, 1, 1)
        recovering, event = state.observe(healthy=True, now=86_401, policy=DEFAULT)
        self.assertIsNone(event)
        self.assertEqual(recovering.last_alert, 1)
        self.assertEqual(recovering.observe(healthy=False, now=86_402, policy=DEFAULT),
                         (Incident("open", 1, 0, 86_402, 1, 86_402), "backup_reminder"))
        self.assertEqual(recovering.observe(healthy=True, now=86_402, policy=DEFAULT)[1], "backup_recovered")

    def test_disabled_reminders_still_allow_open_and_recovery(self):
        policy = IncidentPolicy(1, 1, 0)
        state, event = Incident().observe(healthy=False, now=0, policy=policy)
        self.assertEqual(event, "backup_failure")
        state, event = state.observe(healthy=False, now=253_402_300_799, policy=policy)
        self.assertIsNone(event)
        self.assertEqual(state.last_alert, 0)
        self.assertEqual(state.observe(healthy=True, now=state.last_check, policy=policy)[1], "backup_recovered")

    def test_longest_thresholds_open_and_resolve_on_exact_check(self):
        policy = IncidentPolicy(1000, 1000, 876_000)
        state = Incident()
        for healthy, expected in ((False, "backup_failure"), (True, "backup_recovered")):
            for i in range(1, 1001):
                state, event = state.observe(healthy=healthy, now=0, policy=policy)
                self.assertEqual(event, expected if i == 1000 else None)

    def test_streaks_saturate_without_wrapping_or_replaying_alerts(self):
        limit = (1 << 63) - 1
        for healthy, state in ((True, Incident("healthy", 0, limit, 0)),
                               (False, Incident("open", limit, 0, 0, 0, 0))):
            self.assertEqual(state.observe(healthy=healthy, now=0, policy=DEFAULT), (state, None))

    def test_policy_changes_apply_to_next_check_without_reopening(self):
        policy = IncidentPolicy(3, 3)
        state, _ = Incident().observe(healthy=False, now=0, policy=policy)
        state, event = state.observe(healthy=False, now=1, policy=IncidentPolicy(1, 1))
        self.assertEqual(event, "backup_failure")
        state, event = state.observe(healthy=False, now=2, policy=policy)
        self.assertIsNone(event)
        state, _ = state.observe(healthy=True, now=3, policy=policy)
        self.assertEqual(state.observe(healthy=True, now=4, policy=IncidentPolicy(1, 1))[1], "backup_recovered")

    def test_observation_rejects_invalid_types_times_and_clock_rollback(self):
        state = Incident("open", 2, 0, 20, 10, 10)
        for bad in (True, False, None, -1, 19, 20.0, "20", 253_402_300_800):
            with self.subTest(now=bad), self.assertRaises(ValueError):
                state.observe(healthy=True, now=bad, policy=DEFAULT)
        for bad in (1, 0, "yes", None):
            with self.subTest(healthy=bad), self.assertRaises(ValueError):
                state.observe(healthy=bad, now=20, policy=DEFAULT)
        with self.assertRaises(ValueError):
            state.observe(healthy=True, now=20, policy=asdict(DEFAULT))

    def test_persisted_numeric_fields_reject_non_integers_and_out_of_range_values(self):
        state = asdict(Incident("open", 1, 0, 1, 1, 1))
        for name in ("failures", "successes", "last_check", "opened_at", "last_alert"):
            for invalid in (False, True, -1, 0.0, 1.0, "1", 10**100):
                with self.subTest(name=name, value=invalid), self.assertRaises(ValueError):
                    Incident(**{**state, name: invalid})
        with self.assertRaises(TypeError):
            Incident(**{**state, "unknown": 1})

    def test_persisted_phase_must_match_streak_and_alert_history(self):
        for values in (
            ("unknown", 0, 1, 1), ([], 0, 0), ("healthy", 0, 1), ("healthy", 0, 0, 1),
            ("healthy", 1, 1, 1), ("healthy", 0, 1, 2, 1, 1), ("failing", 0, 0, 1),
            ("failing", 1, 0), ("failing", 1, 0, 1, 1), ("failing", 1000, 0, 1),
            ("open", 1, 0, 1), ("open", 1, 0, 1, 1), ("open", 1, 0, 1, None, 1),
            ("open", 1, 0, 2, 2, 1), ("open", 1, 0, 2, 1, 3), ("open", 0, 1, 2, 1, 2),
            ("recovering", 0, 0, 2, 1, 2), ("recovering", 0, 1, 2), ("recovering", 0, 1000, 2, 1, 1),
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                Incident(*values)
