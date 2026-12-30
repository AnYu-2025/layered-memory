# SPDX-License-Identifier: MIT
"""End-to-end StudyLedger sync, tamper rejection, grounding, and provenance."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

from layered_memory import Access, Draft, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.grounding import ground_claim, memory_provenance
from layered_memory.mcp_study import StudyMcpBridge
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.sync_bundle import (
    apply_sync_import,
    dump_sync_bundle,
    export_sync_bundle,
    preview_sync_import,
    verify_sync_bundle,
)


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "android-standalone" / "app" / "src" / "main" / "python" / "mobile_runtime.py"
INTEGRAL_NOW = 1798565094.0


def _access(owner: str = "stu", session: str = "Lec08", project: str = "CS-OS") -> Access:
    return Access(owner, session, project, frozenset(DEFAULT_PERMS))


def _schema(db: Path) -> tuple[int, int]:
    conn = sqlite3.connect(str(db))
    try:
        application_id = int(conn.execute("PRAGMA application_id").fetchone()[0])
        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        return application_id, user_version
    finally:
        conn.close()


def _memory_count(db: Path) -> int:
    conn = sqlite3.connect(str(db))
    try:
        return int(conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0])
    finally:
        conn.close()


def _load_runtime():
    runtime_dir = str(RUNTIME.parent)
    src_dir = str(ROOT / "src")
    for entry in (runtime_dir, src_dir):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    import mobile_runtime

    return mobile_runtime


class E2ESyncGroundingFlowTests(unittest.TestCase):
    def test_studyledger_sync_grounding_and_provenance_round_trip(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix="lm-e2e-sync-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        access = _access()
        now = time.time()

        device_a_db = root / "device-a.db"
        svc_a = MemoryService(device_a_db)
        study_a = StudyLedgerService(svc_a)
        captured = study_a.capture_note(
            access,
            question="What is demand paging?",
            raw_transcript="Demand paging loads a page only when a process faults on it.",
            source_key="e2e-demand-paging",
            summary="Demand paging loads a virtual memory page only after a page fault.",
            canonical_key="demand-paging",
            key_concepts=("demand paging", "page fault"),
            now=now,
        )
        memory_id = str(captured["memory_id"])
        self.assertTrue(memory_id)
        snapshot = study_a.get_workspace_snapshot(access, now=now)
        self.assertEqual([card["canonical_key"] for card in snapshot["cards"]], ["demand-paging"])
        self.assertEqual(_schema(device_a_db), (0x4D454D33, 4))

        bundle = export_sync_bundle(svc_a, access)
        bundle_json = dump_sync_bundle(bundle)
        verified = verify_sync_bundle(bundle_json)
        self.assertTrue(verified["valid"], verified["errors"])
        self.assertEqual(verified["item_count"], 1)
        self.assertEqual(
            json.loads(bundle_json)["items"][0]["summary"],
            "Demand paging loads a virtual memory page only after a page fault.",
        )

        tampered = json.loads(bundle_json)
        tampered["items"][0]["summary"] = "tampered demand paging claim"
        rejected = verify_sync_bundle(tampered)
        self.assertFalse(rejected["valid"])
        self.assertTrue(any("sha256 mismatch" in error for error in rejected["errors"]))

        device_b_db = root / "device-b.db"
        svc_b = MemoryService(device_b_db)
        with self.assertRaises(ValueError):
            preview_sync_import(svc_b, access, tampered)
        preview = preview_sync_import(svc_b, access, bundle_json)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["new"], 1)
        self.assertEqual(_memory_count(device_b_db), 0)

        applied = apply_sync_import(svc_b, access, bundle_json, conflict_policy="skip")
        self.assertEqual(applied["created"], 1)
        self.assertEqual(_memory_count(device_b_db), 1)
        created_id = str(applied["created_ids"][0])

        again = apply_sync_import(svc_b, access, bundle_json, conflict_policy="skip")
        self.assertEqual(again["created"], 0)
        self.assertEqual(again["writes"], 0)
        self.assertEqual(_memory_count(device_b_db), 1)
        preview_again = preview_sync_import(svc_b, access, bundle_json)
        self.assertEqual(preview_again["new"], 0)
        self.assertEqual(preview_again["identical"], 1)
        self.assertEqual(_memory_count(device_b_db), 1)

        claim = "Demand paging loads a virtual memory page only after a page fault."
        grounded = ground_claim(
            svc_b,
            claim,
            access,
            include_unconfirmed=True,
        )
        self.assertIn(grounded["verdict"], {"supported", "weakly_supported"})
        self.assertTrue(grounded["citations"])
        citation_ids = {item["memory_id"] for item in grounded["citations"]}
        self.assertIn(created_id, citation_ids)
        provenance = memory_provenance(svc_b, created_id, access)
        self.assertTrue(provenance["found"])
        self.assertEqual(provenance["memory_id"], created_id)
        self.assertEqual(provenance["summary"], claim)
        self.assertEqual(_schema(device_b_db), (0x4D454D33, 4))

    def test_mobile_runtime_json_export_preview_apply_integral_timestamps(self) -> None:
        runtime = _load_runtime()
        temp = tempfile.TemporaryDirectory(prefix="lm-e2e-mobile-sync-")
        self.addCleanup(temp.cleanup)
        self.addCleanup(runtime.stop_server)
        root = Path(temp.name)

        device_a = root / "phone-a.db"
        status_a = runtime.init_and_start_server(str(device_a), "127.0.0.1", 0)
        self.assertTrue(status_a["ok"], status_a)
        service = runtime._STATE["service"]
        access = runtime._access()
        point = service.record_point(
            access,
            "integral-meal",
            "integral timestamp lunch body",
            source_key="integral-meal",
            now=INTEGRAL_NOW,
        )
        admission = service.consolidate(
            access,
            point,
            Draft("integral timestamp lunch is wonton noodles", "integral-meal"),
            admission_score=1,
            now=INTEGRAL_NOW,
        )
        self.assertIsNotNone(admission.memory_id)

        bundle_json = runtime.export_sync_bundle_json()
        self.assertIsInstance(bundle_json, str)
        self.assertIn("1798565094.0", bundle_json)
        self.assertTrue(verify_sync_bundle(bundle_json)["valid"], bundle_json)
        started = json.loads(bundle_json)["items"][0]["started"]
        self.assertEqual(started, INTEGRAL_NOW)

        runtime.stop_server()
        device_b = root / "phone-b.db"
        status_b = runtime.init_and_start_server(str(device_b), "127.0.0.1", 0)
        self.assertTrue(status_b["ok"], status_b)

        tampered = json.loads(bundle_json)
        tampered["items"][0]["summary"] = "tampered integral lunch"
        with self.assertRaises(ValueError):
            runtime.preview_sync_import(json.dumps(tampered, ensure_ascii=False))

        preview = runtime.preview_sync_import(bundle_json)
        self.assertTrue(preview["ok"], preview)
        self.assertEqual(preview["new"], 1)
        applied = runtime.apply_sync_import(bundle_json, "skip")
        self.assertTrue(applied["ok"], applied)
        self.assertEqual(applied["created"], 1)
        again = runtime.apply_sync_import(bundle_json, "skip")
        self.assertEqual(again["created"], 0)
        self.assertEqual(again["writes"], 0)

        grounded = runtime.verify_claim(
            "integral timestamp lunch is wonton noodles",
            include_unconfirmed=True,
        )
        self.assertTrue(grounded["ok"], grounded)
        self.assertIn(grounded["verdict"], {"supported", "weakly_supported"})
        self.assertTrue(grounded["citations"])
        self.assertEqual(_schema(device_b), (0x4D454D33, 4))
        self.assertEqual(_memory_count(device_b), 1)

    def test_sync_import_then_mcp_study_verify_claim_redacts_reflection(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix="lm-e2e-sync-mcp-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        access = _access()
        now = time.time()
        summary = "Demand paging loads a virtual memory page only after a page fault."
        reflection = "E2E_PRIVATE_REFLECTION_DO_NOT_LEAK_4b91"

        device_a_db = root / "device-a.db"
        svc_a = MemoryService(device_a_db)
        study_a = StudyLedgerService(svc_a)
        captured = study_a.capture_note(
            access,
            question="What is demand paging?",
            raw_transcript="Demand paging loads a page only when a process faults on it.",
            source_key="e2e-mcp-demand-paging",
            summary=summary,
            canonical_key="demand-paging",
            key_concepts=("demand paging", "page fault"),
            reflection=reflection,
            now=now,
        )
        memory_id = str(captured["memory_id"])
        self.assertTrue(memory_id)
        opened = study_a.reveal_reflection_ticket(
            access, memory_id, int(captured["version"]), now=now
        )
        self.assertTrue(opened["issued"])
        self.assertEqual(opened["values"]["reflection"], reflection)

        bundle = export_sync_bundle(svc_a, access)
        bundle_json = dump_sync_bundle(bundle)
        verified = verify_sync_bundle(bundle_json)
        self.assertTrue(verified["valid"], verified["errors"])
        self.assertEqual(verified["item_count"], 1)
        self.assertNotIn(reflection, bundle_json)
        self.assertNotIn('"reflection"', bundle_json)

        device_b_db = root / "device-b.db"
        svc_b = MemoryService(device_b_db)
        preview = preview_sync_import(svc_b, access, bundle_json)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["new"], 1)
        self.assertEqual(_memory_count(device_b_db), 0)

        applied = apply_sync_import(svc_b, access, bundle_json, conflict_policy="skip")
        self.assertEqual(applied["created"], 1)
        created_id = str(applied["created_ids"][0])
        self.assertEqual(_memory_count(device_b_db), 1)
        self.assertEqual(_schema(device_b_db), (0x4D454D33, 4))

        # apply_sync_import stamps wall-clock time, which is after the capture clock.
        verify_now = time.time()
        imported = svc_b.get_memory(access, created_id, now=verify_now)
        self.assertIsNotNone(imported)
        assert imported is not None
        svc_b.confirm_memory(
            access, created_id, imported.version, include_summary=True, now=verify_now
        )

        bound = StudyMcpBridge(svc_b, access, now=verify_now, course="CS-OS")
        supported = bound.tool_verify_claim({"claim": summary})
        blob = json.dumps(supported, ensure_ascii=False)
        self.assertEqual(supported["verdict"], "supported")
        self.assertEqual(supported["course_id"], "CS-OS")
        self.assertTrue(supported["read_only"])
        self.assertTrue(supported["citations"])
        citation_ids = {item["memory_id"] for item in supported["citations"]}
        self.assertIn(created_id, citation_ids)
        cited = next(item for item in supported["citations"] if item["memory_id"] == created_id)
        self.assertEqual(cited["summary"], summary)
        provenance = memory_provenance(svc_b, created_id, access, now=verify_now)
        self.assertTrue(provenance["found"])
        self.assertEqual(provenance["summary"], summary)
        self.assertNotIn(reflection, blob)
        self.assertNotIn('"reflection"', blob)
        self.assertNotIn(reflection, json.dumps(provenance, ensure_ascii=False))

        isolated = StudyMcpBridge(svc_b, access, now=verify_now, course="CS-NET")
        unverified = isolated.tool_verify_claim({"claim": summary})
        isolated_blob = json.dumps(unverified, ensure_ascii=False)
        self.assertEqual(unverified["verdict"], "ungrounded")
        self.assertEqual(unverified["course_id"], "CS-NET")
        self.assertEqual(unverified["citations"], [])
        self.assertNotIn(created_id, isolated_blob)
        self.assertNotIn(reflection, isolated_blob)


if __name__ == "__main__":
    unittest.main()
