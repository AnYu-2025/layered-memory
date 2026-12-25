# SPDX-License-Identifier: MIT
"""Regression coverage for late expiration and in-process detail tickets."""

import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, DAY, Detail, Draft, MemoryService


class RetentionAndTicketTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.svc = MemoryService(Path(tmp.name) / "memory.db")
        self.access = Access("u", "s", "p", frozenset({
            "conversation:read", "conversation:write", "memory:write", "memory:confirm",
            "memory:decay_owner", "memory:read_pinned", "private",
        }))

    def make(self, key, **kwargs):
        point = self.svc.record_point(self.access, key, "answer", source_key=key, now=0)
        result = self.svc.consolidate(
            self.access, point, Draft(key, key, **kwargs), admission_score=1, now=0
        )
        self.assertEqual(result.status, "created")
        return point, result.memory_id

    def test_confirmed_summary_expires_after_final_stage(self):
        point, mid = self.make("late", expires_at=100 * DAY)
        self.svc.confirm_memory(self.access, mid, 1, now=0)
        self.assertEqual(self.svc.run_decay(self.access, now=90 * DAY), ())
        self.assertIsNotNone(self.svc.get_memory(self.access, mid, now=100 * DAY - 1))
        self.assertEqual(self.svc.run_decay(self.access, now=100 * DAY), (
            (mid, "expire", "summary", None),
            (mid, "forget", "memory", None),
        ))
        self.assertIsNone(self.svc.read_point(self.access, point, now=100 * DAY))
        with self.assertRaisesRegex(ValueError, "forgotten source"):
            self.svc.record_point(
                self.access, "late", "answer", source_key="late", now=101 * DAY
            )
        self.assertEqual(self.svc.run_decay(self.access, now=101 * DAY), ())

    def test_last_pinned_field_controls_cleanup_across_restarts_and_scopes(self):
        point, mid = self.make("details", scope="session", details=(
            Detail("a", "A", "first", expires_at=95 * DAY),
            Detail("b", "B", "last", expires_at=100 * DAY),
        ))
        self.svc.confirm_memory(
            self.access, mid, 1, include_summary=False, field_keys=["a", "b"], now=0
        )
        self.svc.run_decay(self.access, now=90 * DAY)
        svc = MemoryService(self.svc.path)
        self.assertEqual(svc.run_decay(self.access, now=95 * DAY), (
            (mid, "expire", "field", "a"),
        ))
        version, _ = svc.permanent_field_catalog(self.access, mid, now=95 * DAY)
        self.assertEqual(svc.read_permanent_details(
            self.access, mid, version, ["b"], now=95 * DAY
        ), {"b": "last"})
        self.assertEqual(svc.run_decay(
            self.access, now=100 * DAY, project="p", session="other"
        ), ())
        self.assertIsNotNone(svc.read_point(self.access, point, now=100 * DAY))
        self.assertEqual(svc.run_decay(
            self.access, now=100 * DAY, project="p", session="s"
        ), (
            (mid, "expire", "field", "b"),
            (mid, "forget", "memory", None),
        ))
        self.assertIsNone(svc.read_point(self.access, point, now=100 * DAY))

    def test_direct_ticket_does_not_search_or_fetch_short_term_points(self):
        _, mid = self.make("fact", details=(Detail("key", "label", "value"),))
        with patch.object(self.svc, "_search", side_effect=AssertionError), \
                patch.object(self.svc, "_short_ids", side_effect=AssertionError):
            token = self.svc.issue_detail_ticket(self.access, mid, 1, now=0)
            self.assertIsInstance(token, str)
            self.assertEqual(self.svc.open_details(
                self.access, token, ["key"], now=0
            ), {"key": "value"})

    def test_direct_ticket_respects_version_depth_location_and_permissions(self):
        _, mid = self.make("fact", details=(
            Detail("key", "label", "value", depth=2),
            Detail("secret", "label", "private", permission="private"),
            Detail("pinned", "label", "permanent"),
        ))
        version = self.svc.confirm_memory(
            self.access, mid, 1, include_summary=False, field_keys=["pinned"], now=0
        )
        access = replace(self.access, permissions=frozenset({"memory:read_pinned"}))
        issue = self.svc.issue_detail_ticket
        with self.assertRaises(PermissionError):
            issue(replace(access, permissions=frozenset()), mid, version, now=0)
        with self.assertRaises(ValueError):
            issue(access, mid, version, max_depth=11, now=0)
        self.assertIsNone(issue(access, mid, 1, now=0))
        self.assertIsNone(issue(replace(access, owner="other"), mid, version, now=0))
        shallow = issue(access, mid, version, now=0)
        self.assertIsNone(self.svc.open_details(access, shallow, ["key"], now=0))
        token = issue(access, mid, version, max_depth=2, now=0)
        for key in ("secret", "pinned"):
            self.assertIsNone(self.svc.open_details(self.access, token, [key], now=0))
        other = replace(access, session="other")
        self.assertIsNone(self.svc.open_details(other, token, ["key"], now=0))
        self.assertEqual(self.svc.open_details(access, token, ["key"], now=0), {"key": "value"})
        self.svc.confirm_memory(self.access, mid, version, now=1)
        self.assertIsNone(self.svc.open_details(access, token, ["key"], now=1))

    def test_catalog_reclaims_unredeemed_tickets_only_after_deadline(self):
        _, mid = self.make("fact", details=(Detail("key", "label", "value"),))
        with patch("layered_memory.service.time.monotonic", return_value=10) as clock:
            for _ in range(8):
                self.svc.field_catalog(self.access, "", mid, 1, now=0)
            clock.return_value = 14
            _, live = self.svc.field_catalog(self.access, "", mid, 1, now=0)
            clock.return_value = 15
            _, new = self.svc.field_catalog(self.access, "", mid, 1, now=0)
            self.assertEqual(set(self.svc._tickets), {live, new})
            self.assertEqual(self.svc.open_details(
                self.access, live, ["key"], now=0
            ), {"key": "value"})

    def test_concurrent_direct_issuance_keeps_all_live_tickets(self):
        _, mid = self.make("fact", details=(Detail("key", "label", "value"),))
        with patch("layered_memory.service.time.monotonic", return_value=10) as clock:
            self.svc.field_catalog(self.access, "", mid, 1, now=0)
            clock.return_value = 16
            with ThreadPoolExecutor(max_workers=4) as pool:
                tokens = list(pool.map(
                    lambda _: self.svc.issue_detail_ticket(self.access, mid, 1, now=0),
                    range(16),
                ))
            self.assertEqual(len(set(tokens)), 16)
            self.assertEqual(set(self.svc._tickets), set(tokens))

    def test_catalog_retains_points_and_constraints_without_ranking_facts(self):
        point, mid = self.make("fact", details=(Detail("key", "label", "value"),))
        for scope in ("session", "project", "user"):
            _, rule = self.make(scope, scope=scope, kind="constraint", canonical_key="rule")
            self.svc.confirm_memory(self.access, rule, 1, now=0)
        expected = self.svc.search(self.access, "", now=0)
        with patch("layered_memory.service.relevance", side_effect=AssertionError):
            search, _ = self.svc.field_catalog(self.access, "", mid, 1, now=0)
        self.assertIn(point, search.point_ids)
        self.assertEqual(search, expected)
        self.assertEqual([hit.summary for hit in search.constraints], ["session"])
