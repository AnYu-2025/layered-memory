# SPDX-License-Identifier: MIT
"""Freshness limits and the fixed Prometheus format for backup monitor status."""

from __future__ import annotations

import copy
import unittest
from dataclasses import asdict

from layered_memory.backup_incident import Incident
from layered_memory.backup_metrics import evaluate_status, prometheus_metrics
from layered_memory.backup_monitor import _summary


PREFIX = "layered_memory_backup_monitor_"


def healthy():
    return _summary({"incident": asdict(Incident(successes=3, last_check=120)), "issues": [], "pending": []})


def queued(*, opened_at=0):
    return _summary({
        "incident": asdict(Incident("open", 6, 0, 120, opened_at, opened_at)),
        "issues": ["stale"],
        "pending": [{"at": opened_at, "channels": ["spool", "webhook"]}],
    })


class MonitorStatusTests(unittest.TestCase):
    def test_without_limits_preserves_status_and_summary_without_mutation(self):
        for summary in (healthy(), queued()):
            before = copy.deepcopy(summary)
            report = evaluate_status(summary, now=1_000_000)
            self.assertEqual(summary, before)
            self.assertEqual(report, {
                **summary, "check_age_seconds": 999_880,
                "oldest_pending_age_seconds": 1_000_000 if summary["pending"] else None,
                "check_overdue": False, "delivery_overdue": False, "clock_rollback": False,
            })
            report["pending_by_channel"]["stderr"] = 10
            report["issues"].append("changed")
            self.assertEqual(summary, before)

    def test_check_deadline_is_not_overdue_until_next_second(self):
        for now, overdue in ((120, False), (179, False), (180, False), (181, True)):
            report = evaluate_status(healthy(), now=now, max_check_age_minutes=1, max_pending_age_minutes=1)
            self.assertIs(report["check_overdue"], overdue)
            self.assertEqual(report["status"], "error" if overdue else "ok")
            self.assertIsNone(report["oldest_pending_age_seconds"])
            self.assertIs(report["delivery_overdue"], False)

    def test_check_and_delivery_limits_are_independent_and_support_epoch_zero(self):
        for now, check, delivery in ((120, False, False), (121, False, True),
                                     (180, False, True), (181, True, True)):
            report = evaluate_status(queued(), now=now, max_check_age_minutes=1, max_pending_age_minutes=2)
            self.assertEqual(report["oldest_pending_age_seconds"], now)
            self.assertIs(report["delivery_overdue"], delivery)
            self.assertIs(report["check_overdue"], check)
            self.assertEqual(report["status"], "error")
        self.assertFalse(evaluate_status(queued(), now=181, max_check_age_minutes=1)["delivery_overdue"])
        self.assertFalse(evaluate_status(queued(), now=181, max_pending_age_minutes=1)["check_overdue"])

    def test_rollback_fails_status_and_clamps_each_age_independently(self):
        report = evaluate_status(healthy(), now=119)
        self.assertIs(report["clock_rollback"], True)
        self.assertEqual(report["status"], "error")
        self.assertEqual(report["check_age_seconds"], 0)
        self.assertFalse(evaluate_status(healthy(), now=120)["clock_rollback"])
        backlog = queued(opened_at=20)
        for now, age in ((0, 0), (20, 0), (119, 99)):
            report = evaluate_status(backlog, now=now, max_check_age_minutes=1, max_pending_age_minutes=1)
            self.assertTrue(report["clock_rollback"])
            self.assertFalse(report["check_overdue"])
            self.assertEqual(report["oldest_pending_age_seconds"], age)
            self.assertEqual(report["delivery_overdue"], age > 60)

    def test_maximum_limits_use_exact_integer_seconds(self):
        limit = 5_256_000
        first = evaluate_status(queued(), now=limit * 60, max_pending_age_minutes=limit)
        self.assertFalse(first["delivery_overdue"])
        late = evaluate_status(queued(), now=limit * 60 + 1, max_pending_age_minutes=limit)
        self.assertTrue(late["delivery_overdue"])
        self.assertEqual(evaluate_status(healthy(), now=253_402_300_799)["check_age_seconds"], 253_402_300_679)

    def test_limits_and_observation_time_require_strict_bounded_integers(self):
        for field in ("max_check_age_minutes", "max_pending_age_minutes"):
            for value in (0, -1, 5_256_001, 1.0, "1", True, False):
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, field):
                    evaluate_status(healthy(), now=120, **{field: value})
        for now in (None, -1, 253_402_300_800, 1.0, "120", False, True):
            with self.subTest(now=now), self.assertRaisesRegex(ValueError, "now"):
                evaluate_status(healthy(), now=now)


class PrometheusMetricsTests(unittest.TestCase):
    def samples(self, report):
        text = prometheus_metrics(report)
        self.assertEqual(text, prometheus_metrics(report))
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn("\r", text)
        self.assertTrue(text.isascii())
        samples = {}
        help_names = set()
        gauges = set()
        for line in text.splitlines():
            if line.startswith("# HELP "):
                _, _, name, explanation = line.split(" ", 3)
                self.assertTrue(explanation)
                self.assertNotIn(name, help_names)
                help_names.add(name)
            elif line.startswith("# TYPE "):
                _, _, name, kind = line.split(" ")
                self.assertEqual(kind, "gauge")
                self.assertNotIn(name, gauges)
                gauges.add(name)
            else:
                name, number = line.split(" ")
                self.assertTrue(name.startswith(PREFIX))
                self.assertIn(name.split("{")[0], gauges)
                self.assertRegex(number, r"^(0|[1-9][0-9]*)$")
                key = name.removeprefix(PREFIX)
                self.assertNotIn(key, samples)
                samples[key] = int(number)
        self.assertEqual(gauges, help_names)
        self.assertEqual(gauges, {PREFIX + key.split("{")[0] for key in samples})
        return samples

    def test_all_gauges_and_allowed_label_values_on_a_queue(self):
        report = evaluate_status(queued(), now=181, max_check_age_minutes=1, max_pending_age_minutes=1)
        self.assertEqual(self.samples(report), {
            "last_check_timestamp_seconds": 120, "check_age_seconds": 61, "check_overdue": 1,
            "delivery_overdue": 1, "clock_rollback": 0, "ok": 0, "pending": 1,
            'pending_by_channel{channel="stderr"}': 0, 'pending_by_channel{channel="spool"}': 1,
            'pending_by_channel{channel="webhook"}': 1, "oldest_pending_age_seconds": 181,
            'phase{phase="healthy"}': 0, 'phase{phase="failing"}': 0,
            'phase{phase="open"}': 1, 'phase{phase="recovering"}': 0,
            "consecutive_failures": 6, "consecutive_successes": 0,
        })

    def test_empty_queue_outputs_zero_and_clock_rollback_overrides_ok(self):
        current = self.samples(evaluate_status(healthy(), now=120))
        self.assertEqual(current["ok"], 1)
        self.assertEqual(current["oldest_pending_age_seconds"], 0)
        self.assertEqual(current["consecutive_successes"], 3)
        earlier = self.samples(evaluate_status(healthy(), now=119))
        self.assertEqual(earlier, {**current, "ok": 0, "clock_rollback": 1})

    def test_phases_are_one_hot_and_counters_do_not_round(self):
        for state in (Incident("healthy", 0, 2**63 - 1, 120), Incident("failing", 1, 0, 120),
                      Incident("open", 2**63 - 1, 0, 120, 60, 60), Incident("recovering", 0, 1, 120, 60, 60)):
            summary = _summary({
                "incident": asdict(state), "issues": ["stale"] if state.failures else [], "pending": [],
            })
            samples = self.samples(evaluate_status(summary, now=120))
            self.assertEqual(samples[f'phase{{phase="{state.phase}"}}'], 1)
            self.assertEqual(sum(n for name, n in samples.items() if name.startswith("phase{")), 1)
            self.assertEqual(samples["consecutive_successes"], state.successes)
            self.assertEqual(samples["consecutive_failures"], state.failures)

    def test_unknown_keys_paths_and_issue_text_are_never_exported(self):
        report = evaluate_status(queued(), now=190)
        expected = prometheus_metrics(report)
        report.update(path="/PRIVATE/config", note="\nPRIVATE 1", issues=["PRIVATE"])
        report["pending_by_channel"]['unknown"}\nPRIVATE 1'] = 42
        self.assertEqual(prometheus_metrics(report), expected)

    def test_invalid_numeric_values_cannot_become_free_form_samples(self):
        for value in ("123\nPRIVATE 1", 0.25, -1):
            report = evaluate_status(queued(), now=181)
            report["pending_by_channel"]["spool"] = value
            with self.assertRaises(ValueError) as error:
                prometheus_metrics(report)
            self.assertNotIn("PRIVATE", str(error.exception))
