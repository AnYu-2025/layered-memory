# SPDX-License-Identifier: MIT
"""Unit, privacy, and CLI tests for StudyLedger Experiment 3 pilot telemetry harness."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest import mock

from layered_memory import DAY, Access, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_pilot import (
    PILOT_ARMS,
    StudyPilotService,
    format_pilot_markdown,
    main as pilot_main,
    run_pilot_smoke,
)


def _acc(owner: str = "stu", session: str = "Lec08", project: str | None = "CS-OS") -> Access:
    return Access(owner, session, project, frozenset(DEFAULT_PERMS))


class StudyPilotTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="lm-study-pilot-test-")
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "pilot.db"
        self.svc = MemoryService(str(self.db_path))
        self.study = StudyLedgerService(self.svc)
        self.pilot = StudyPilotService(self.study)
        self.t0 = 100.0 * DAY
        self.acc = _acc()

    def test_pseudonymization_balances_arms_and_never_persists_raw_code(self) -> None:
        raw_codes = ["202311001-ZhangSan", "202311002-LiSi", "202311003-WangWu", "202311004-ZhaoLiu"]
        assigned = []
        for i, code in enumerate(raw_codes):
            enr = self.pilot.enroll_participant(self.acc, code, now=self.t0 + i)
            self.assertFalse(enr["already_enrolled"])
            self.assertEqual(len(enr["participant_hash"]), 24)
            assigned.append(enr["arm"])

        # Balanced 2 vs 2 across both arms
        self.assertEqual(assigned.count(PILOT_ARMS[0]), 2)
        self.assertEqual(assigned.count(PILOT_ARMS[1]), 2)

        # Re-enrolling returns existing arm without flipping
        dup = self.pilot.enroll_participant(self.acc, raw_codes[0], arm=PILOT_ARMS[1], now=self.t0 + 10)
        self.assertTrue(dup["already_enrolled"])
        self.assertEqual(dup["arm"], assigned[0])

        # Verify zero raw codes exist anywhere in sidecar SQLite tables
        conn = sqlite3.connect(str(self.study.sidecar_path))
        try:
            dump = "\n".join(conn.iterdump())
        finally:
            conn.close()
        for code in raw_codes:
            self.assertNotIn(code, dump)

    def test_events_validation_and_48h_closed_book_quiz_eligibility(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="缺页中断",
            raw_transcript="缺页中断调页流程",
            source_key="p-pf",
            summary="从磁盘调入页面并更新页表恢复执行",
            canonical_key="page-fault",
            key_concepts=["磁盘调入", "更新页表", "恢复执行"],
            now=self.t0,
        )
        enr = self.pilot.enroll_participant(self.acc, "STU-A", arm=PILOT_ARMS[1], now=self.t0)
        ph = enr["participant_hash"]

        with self.assertRaises(ValueError):
            self.pilot.record_event(self.acc, ph, "invalid_event", now=self.t0)
        with self.assertRaises(ValueError):
            self.pilot.record_event(self.acc, ph, "correction_completed", duration_sec=-1.0, now=self.t0)
        with self.assertRaises(ValueError):
            self.pilot.record_event(self.acc, ph, "correction_completed", metadata={"bad": float("nan")}, now=self.t0)

        # Core correct_summary on auto-concept card must update pilot quiz scoring concepts
        # (scoped to a separate course so the main report counts below stay exact)
        auto_acc = _acc(project="CS-OS-AUTO")
        auto_enr = self.pilot.enroll_participant(auto_acc, "STU-AUTO", arm=PILOT_ARMS[1], now=self.t0)
        cap_auto = self.study.capture_note(
            auto_acc,
            question="调度公平性",
            raw_transcript="旧调度文本",
            source_key="p-sched-auto",
            summary="旧词甲 旧词乙",
            canonical_key="sched-auto",
            now=self.t0,
        )
        new_v = self.svc.correct_summary(
            auto_acc, cap_auto["memory_id"], cap_auto["version"], "多级反馈 响应时间", now=self.t0 + 1
        )
        assert new_v is not None
        q_auto = self.pilot.record_closed_book_quiz(
            auto_acc,
            auto_enr["participant_hash"],
            cap_auto["memory_id"],
            "多级反馈",
            study_ts=self.t0,
            quiz_ts=self.t0 + 49 * 3600.0,
        )
        self.assertEqual(q_auto["matched_count"], 1)
        self.assertEqual(q_auto["total_concepts"], 2)

        self.pilot.record_event(self.acc, ph, "correction_completed", duration_sec=18.5, now=self.t0 + 30)
        self.pilot.record_event(self.acc, ph, "quiz_confirmed", now=self.t0 + 60)

        # Quiz before study_ts rejected
        with self.assertRaises(ValueError):
            self.pilot.record_closed_book_quiz(
                self.acc, ph, cap["memory_id"], "text", study_ts=self.t0 + 100, quiz_ts=self.t0
            )

        # <48h quiz excluded from 48h eligible stats
        q_early = self.pilot.record_closed_book_quiz(
            self.acc,
            ph,
            cap["memory_id"],
            "磁盘调入 更新页表 恢复执行",
            study_ts=self.t0,
            quiz_ts=self.t0 + 24 * 3600.0,
        )
        self.assertFalse(q_early["eligible_48h"])
        self.assertEqual(q_early["score"], 1.0)

        # >=48h quiz included; raw response text must NOT be persisted in SQLite
        secret_resp = "唯一答卷原文-磁盘调入-更新页表"
        q_48 = self.pilot.record_closed_book_quiz(
            self.acc,
            ph,
            cap["memory_id"],
            secret_resp,
            study_ts=self.t0,
            quiz_ts=self.t0 + 50 * 3600.0,
        )
        self.assertTrue(q_48["eligible_48h"])
        self.assertEqual(q_48["matched_count"], 2)
        self.assertEqual(q_48["total_concepts"], 3)

        conn = sqlite3.connect(str(self.study.sidecar_path))
        try:
            dump = "\n".join(conn.iterdump())
        finally:
            conn.close()
        self.assertNotIn("唯一答卷原文", dump)

        rpt = self.pilot.generate_pilot_report(self.acc)
        self.assertEqual(rpt["data_origin"], "pilot_recorded")
        self.assertIsNone(rpt["p_value"])
        trt = rpt["arms"][PILOT_ARMS[1]]
        self.assertEqual(trt["n_quizzes_total"], 2)
        self.assertEqual(trt["n_quizzes_48h_eligible"], 1)
        self.assertEqual(trt["mean_score_48h"], round(2 / 3, 4))
        self.assertEqual(trt["mean_correction_sec"], 18.5)
        self.assertEqual(trt["quiz_confirmed_count"], 1)

    def test_empty_report_and_markdown_show_pending_placeholders(self) -> None:
        rpt = self.pilot.generate_pilot_report(self.acc)
        self.assertEqual(rpt["data_origin"], "empty")
        self.assertIsNone(rpt["p_value"])
        md = format_pilot_markdown(rpt)
        self.assertIn("待实测", md)
        self.assertIn("not_computed_honest_descriptive_only", md)

    def test_smoke_and_cli_json_output_are_isolated_and_labeled(self) -> None:
        smoke = run_pilot_smoke()
        self.assertEqual(smoke["data_origin"], "synthetic_smoke")
        self.assertIn("SYNTHETIC SMOKE", smoke["honesty_notice"])
        self.assertIsNone(smoke["p_value"])
        self.assertEqual(smoke["total_participants"], 4)

        buf = StringIO()
        with mock.patch("sys.stdout", buf):
            rc = pilot_main(["--smoke", "--format", "json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["data_origin"], "synthetic_smoke")

    def test_48h_eligibility_uses_unrounded_seconds(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="边界测试",
            raw_transcript="边界测试原文",
            source_key="b48-1",
            summary="边界测试摘要",
            canonical_key="b48-ck",
            key_concepts=["要点A"],
            now=self.t0,
        )
        enr = self.pilot.enroll_participant(self.acc, "STU-B48", arm=PILOT_ARMS[0], now=self.t0)
        ph = enr["participant_hash"]

        # 47.996h rounds to 48.00h display, yet MUST stay ineligible (< 48 * 3600s)
        q_just_short = self.pilot.record_closed_book_quiz(
            self.acc,
            ph,
            cap["memory_id"],
            "要点A",
            study_ts=self.t0,
            quiz_ts=self.t0 + 47.996 * 3600.0,
        )
        self.assertEqual(q_just_short["elapsed_hours"], 48.0)
        self.assertFalse(q_just_short["eligible_48h"])

        q_exact = self.pilot.record_closed_book_quiz(
            self.acc,
            ph,
            cap["memory_id"],
            "要点A",
            study_ts=self.t0,
            quiz_ts=self.t0 + 48.0 * 3600.0,
        )
        self.assertTrue(q_exact["eligible_48h"])

    def test_salt_cache_and_write_stdout_utf8_fallback(self) -> None:
        import io
        from layered_memory.study_pilot import _write_stdout_utf8

        h1 = self.pilot.pseudonymize("CACHE-STU")
        h2 = self.pilot.pseudonymize("CACHE-STU")
        self.assertEqual(h1, h2)
        self.assertIsNotNone(self.pilot._salt_cache)

        raw_buf = io.BytesIO()

        class _AsciiTextStream:
            def __init__(self) -> None:
                self.buffer = raw_buf

            def write(self, s: str) -> int:
                return len(s.encode("ascii"))

        with mock.patch("sys.stdout", _AsciiTextStream()):
            _write_stdout_utf8("试点中文输出")
        self.assertEqual(raw_buf.getvalue().decode("utf-8").strip(), "试点中文输出")

    def test_pilot_quiz_scores_with_course_glossary_aliases(self) -> None:
        self.study.glossary.upsert_term(
            self.acc.owner,
            self.acc.project,
            "tlb-pilot",
            "TLB",
            ["快表", "页表缓存"],
            now=self.t0,
        )
        cap = self.study.capture_note(
            self.acc,
            question="TLB 作用？",
            raw_transcript="TLB 缓存页表映射",
            source_key="pilot-gl-1",
            summary="TLB 缓存最近页表映射",
            canonical_key="tlb-pilot-card",
            key_concepts=["TLB", "页表映射"],
            now=self.t0,
        )
        enr = self.pilot.enroll_participant(self.acc, "STU-GL", arm=PILOT_ARMS[1], now=self.t0)
        q_res = self.pilot.record_closed_book_quiz(
            self.acc,
            enr["participant_hash"],
            cap["memory_id"],
            "快表用来缓存页表映射",
            study_ts=self.t0,
            quiz_ts=self.t0 + 49 * 3600.0,
        )
        self.assertTrue(q_res["eligible_48h"])
        self.assertEqual(q_res["matched_count"], 2)
        self.assertEqual(q_res["score"], 1.0)

    def test_pilot_quiz_short_ascii_alias_avoids_substring_false_positive(self) -> None:
        self.study.glossary.upsert_term(
            self.acc.owner,
            self.acc.project,
            "os-pilot",
            "operating system",
            ["os"],
            now=self.t0,
        )
        self.study.glossary.upsert_term(
            self.acc.owner,
            self.acc.project,
            "io-pilot",
            "input/output",
            ["io"],
            now=self.t0,
        )
        cap = self.study.capture_note(
            self.acc,
            question="OS and I/O roles?",
            raw_transcript="The operating system kernel waits on input/output",
            source_key="pilot-os-io-1",
            summary="The operating system kernel waits on input/output",
            canonical_key="os-io-pilot-card",
            key_concepts=["operating system", "input/output"],
            now=self.t0,
        )
        enr = self.pilot.enroll_participant(self.acc, "STU-OSIO", arm=PILOT_ARMS[1], now=self.t0)
        false_hit = self.pilot.record_closed_book_quiz(
            self.acc,
            enr["participant_hash"],
            cap["memory_id"],
            "cost of a function call",
            study_ts=self.t0,
            quiz_ts=self.t0 + 49 * 3600.0,
        )
        self.assertEqual(false_hit["matched_count"], 0)
        self.assertEqual(false_hit["score"], 0.0)
        valid = self.pilot.record_closed_book_quiz(
            self.acc,
            enr["participant_hash"],
            cap["memory_id"],
            "OS kernel handles io bound work",
            study_ts=self.t0,
            quiz_ts=self.t0 + 50 * 3600.0,
        )
        self.assertEqual(valid["matched_count"], 2)
        self.assertEqual(valid["score"], 1.0)


if __name__ == "__main__":
    unittest.main()
