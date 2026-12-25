# SPDX-License-Identifier: MIT
"""Per-card field selection for course transfers."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, Detail, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_relay import StudyRelayService


class CourseTransferTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.svc = MemoryService(Path(tmp.name) / "source.db")
        self.access = Access("u", "s", "course", frozenset(DEFAULT_PERMS))
        self.study = StudyLedgerService(self.svc)
        self.relay = StudyRelayService(self.study)

    def add(self, key, *details):
        return self.study.capture_note(
            self.access, question="q", raw_transcript=key, source_key=key,
            summary=key, canonical_key=key, details=details, now=1,
        )["memory_id"]

    def test_bundle_scopes_requested_fields_per_card_and_filters_catalog(self):
        self.add("first", Detail("tip", "Tip", "public-a"))
        mid = self.add("second", Detail("tip", "private label", "private value", permission="memory:confirm"),
                       Detail("extra", "Extra", "public-b"))
        self.svc.confirm_memory(self.access, mid, 1, field_keys=["tip"], now=2)
        bundle = self.study.glossary.export_course_bundle(
            self.svc, self.access, now=3, field_keys=iter(["tip", "extra", "missing"]),
        )
        self.assertNotIn("private", str(bundle))
        ops = {op["summary"]: op["fields"] for op in bundle["import_ops"]}
        self.assertEqual(ops, {"first": {"tip": "public-a"}, "second": {"extra": "public-b"}})

    def test_expired_fields_do_not_suppress_live_siblings(self):
        mid = self.add("facts", Detail("past", "old", "expired", expires_at=5),
                       Detail("live", "current", "present"), Detail("more", "more", "additional"),
                       Detail("old", "old", "expired", expires_at=5))
        self.svc.confirm_memory(self.access, mid, 1, field_keys=["past", "live"], now=2)
        packet = self.relay.export_delta_packet(self.access, now=5)
        self.assertEqual(packet["import_ops"][0]["fields"], {"live": "present", "more": "additional"})
        md = self.relay.export_course_markdown(self.access, now=5)["markdown"]
        self.assertIn("present", md)
        self.assertNotIn("expired", md)

    def test_delta_skips_search_and_markdown_never_reads_soft_fields(self):
        self.add("facts", Detail("tip", "Tip", "temporary"))
        with patch.object(self.svc, "_search", side_effect=AssertionError):
            packet = self.relay.export_delta_packet(self.access, now=2)
        self.assertEqual(packet["import_ops"][0]["fields"], {"tip": "temporary"})
        with patch.object(self.svc, "open_details", side_effect=AssertionError):
            note = self.relay.export_course_markdown(self.access, now=2)
        self.assertNotIn("temporary", note["markdown"])
