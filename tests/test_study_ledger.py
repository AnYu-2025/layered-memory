# SPDX-License-Identifier: MIT
"""Unit and contract tests for StudyLedger glossary and pedagogical guardrail modules."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from layered_memory import DAY, Access, Detail, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_glossary import COURSE_BUNDLE_FORMAT, StudyGlossary
from layered_memory.study_guardrail import StudyLedgerService


def _full_access(owner: str = "stu", session: str = "Lec08", project: str | None = "CS-OS") -> Access:
    return Access(owner, session, project, frozenset(DEFAULT_PERMS))


class StudyLedgerModulesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="lm-study-test-")
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "study.db"
        self.svc = MemoryService(str(self.db_path))
        self.study = StudyLedgerService(self.svc)
        self.t0 = 100.0 * DAY
        self.acc = _full_access()

    def test_sidecar_leaves_schema_v4_database_untouched(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Q",
            raw_transcript="Raw",
            source_key="k1",
            summary="Summary text",
            canonical_key="ck1",
            now=self.t0,
        )
        conn = sqlite3.connect(str(self.db_path))
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            user_ver = conn.execute("PRAGMA user_version").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(user_ver, 4)
        self.assertFalse(any(t.startswith("study_") or t.startswith("review_") or t == "correction_logs" for t in tables))
        self.assertTrue(self.study.sidecar_path.is_file())

    def test_course_isolation_between_projects(self) -> None:
        acc_os = _full_access(project="CS-OS", session="Lec01")
        acc_net = _full_access(project="CS-NET", session="Lec01")
        self.study.capture_note(
            acc_os,
            question="OS page fault",
            raw_transcript="OS raw",
            source_key="os-1",
            summary="操作系统缺页中断调页流程",
            canonical_key="pf",
            now=self.t0,
        )
        self.study.capture_note(
            acc_net,
            question="TCP handshake",
            raw_transcript="NET raw",
            source_key="net-1",
            summary="计算机网络 TCP 三次握手流程",
            canonical_key="tcp",
            now=self.t0,
        )
        snap_os = self.study.get_workspace_snapshot(acc_os, now=self.t0)
        snap_net = self.study.get_workspace_snapshot(acc_net, now=self.t0)
        self.assertEqual([c["canonical_key"] for c in snap_os["cards"]], ["pf"])
        self.assertEqual([c["canonical_key"] for c in snap_net["cards"]], ["tcp"])
        # Hybrid search in CS-OS must not leak CS-NET memories
        res = self.study.glossary.hybrid_search(self.svc, acc_os, "TCP 三次握手", now=self.t0)
        self.assertEqual(res.hits, ())

    def test_dual_column_correction_preserves_observed_and_logs_diff(self) -> None:
        orig_obs = self.t0 - 3600
        cap = self.study.capture_note(
            self.acc,
            question="什么是缺页中断？",
            raw_transcript="OCR：缺页中段触发调页",
            source_key="ocr-1",
            summary="缺页中段触发操作系统调页",
            canonical_key="page-fault",
            details=[Detail("example", "例题", "初稿例题")],
            observed_at=orig_obs,
            now=self.t0,
        )
        upd = self.study.correct_note(
            self.acc,
            cap["memory_id"],
            cap["version"],
            new_summary="缺页中断触发操作系统调页",
            detail_updates={"example": "修正后例题"},
            reason="OCR错字修正",
            now=self.t0 + 60,
        )
        self.assertTrue(upd["updated"])
        self.assertTrue(upd["observed_preserved"])
        self.assertEqual(upd["observed_at"], orig_obs)
        self.assertEqual(upd["logged_changes"], 2)
        snap = self.study.get_workspace_snapshot(self.acc, now=self.t0 + 60)
        self.assertEqual(len(snap["correction_logs"]), 2)
        fields = {log["field_name"] for log in snap["correction_logs"]}
        self.assertEqual(fields, {"summary", "field:example"})

    def test_errata_with_newer_evidence_overrides_confirmed_old_note(self) -> None:
        old = self.study.capture_note(
            self.acc,
            question="TLB 未命中怎么处理？",
            raw_transcript="旧笔记：TLB未命中直接报错",
            source_key="tlb-w3",
            summary="TLB未命中直接终止进程报错",
            canonical_key="tlb-lookup",
            now=self.t0,
        )
        v_conf = self.svc.confirm_memory(self.acc, old["memory_id"], old["version"], include_summary=True, now=self.t0)
        self.assertIsNotNone(v_conf)

        err = self.study.submit_errata(
            self.acc,
            canonical_key="tlb-lookup",
            question="TLB 未命中正确流程",
            raw_errata_text="第8周勘误：查多级页表并回填 TLB",
            source_key="tlb-w8",
            new_summary="TLB未命中先查内存多级页表再回填TLB",
            evidence_key="ppt-w8-p42",
            verified_at=self.t0 + 5 * DAY,
            now=self.t0 + 5 * DAY,
        )
        self.assertTrue(err["attested"])
        self.assertTrue(err["overrode_previous"])
        self.assertEqual(err["active_winner_id"], err["errata_card"]["memory_id"])

    def test_errata_attest_fails_honestly_without_evidence_permission(self) -> None:
        weak_perms = frozenset({"conversation:write", "conversation:read", "memory:write"})
        weak_acc = Access("stu", "Lec08", "CS-OS", weak_perms)
        res = self.study.submit_errata(
            weak_acc,
            canonical_key="tlb-weak",
            question="Q",
            raw_errata_text="Errata",
            source_key="w1",
            new_summary="TLB新结论",
            evidence_key="ev-1",
            now=self.t0,
        )
        self.assertFalse(res["attested"])

    def test_guardrail_quiz_hides_answer_and_gates_confirm_until_pass(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="缺页中断处理三步是什么？",
            raw_transcript="raw",
            source_key="pf-quiz",
            summary="绝密完整答案：磁盘调入并更新页表后恢复执行",
            canonical_key="pf-steps",
            key_concepts=["磁盘调入", "更新页表", "恢复执行"],
            now=self.t0,
        )
        quiz = self.study.get_recall_quiz(self.acc, cap["memory_id"], now=self.t0 + DAY)
        self.assertIsNotNone(quiz)
        assert quiz is not None
        self.assertTrue(quiz["guardrail_active"])
        self.assertTrue(quiz["answer_hidden"])
        self.assertNotIn("绝密完整答案", str(quiz))

        # Direct confirm before recall pass is blocked
        blocked = self.study.confirm_after_recall(self.acc, cap["memory_id"], cap["version"], now=self.t0 + DAY)
        self.assertFalse(blocked["confirmed"])
        self.assertEqual(blocked["confirm_blocked_reason"], "recall_check_not_passed")

        # Failing attempt keeps auto_confirm blocked and schedules +1d retry
        fail_res = self.study.submit_recall_attempt(
            self.acc,
            cap["memory_id"],
            "我只记得重启电脑",
            auto_confirm=True,
            now=self.t0 + DAY,
        )
        self.assertFalse(fail_res["passed"])
        self.assertFalse(fail_res["confirmed"])
        self.assertEqual(fail_res["confirm_blocked_reason"], "recall_check_not_passed")
        self.assertEqual(fail_res["schedule"]["next_interval_days"], 1)

        # Passing attempt advances to 3d interval and allows confirm
        pass_res = self.study.submit_recall_attempt(
            self.acc,
            cap["memory_id"],
            "先从磁盘调入目标页，再更新页表，最后恢复执行",
            auto_confirm=False,
            now=self.t0 + 2 * DAY,
        )
        self.assertTrue(pass_res["passed"])
        self.assertEqual(pass_res["schedule"]["next_interval_days"], 3)
        self.assertIn("绝密完整答案", pass_res["verified_summary"])

        conf = self.study.confirm_after_recall(self.acc, cap["memory_id"], cap["version"], now=self.t0 + 2 * DAY)
        self.assertTrue(conf["confirmed"])
        self.assertTrue(conf["recall_verified"])

    def test_sensitive_reflection_ticket_reveal_and_permission_denial(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="Q",
            raw_transcript="Raw",
            source_key="refl-1",
            summary="虚拟地址转换摘要内容",
            canonical_key="va-trans",
            reflection="考试容易漏掉多级页表访存次数",
            reflection_permission="memory:read_pinned",
            now=self.t0,
        )
        opened = self.study.reveal_reflection_ticket(
            self.acc, cap["memory_id"], cap["version"], now=self.t0
        )
        self.assertTrue(opened["issued"])
        self.assertTrue(opened["opened"])
        self.assertGreater(opened["expires_in_seconds"], 0.0)
        self.assertEqual(opened["values"]["reflection"], "考试容易漏掉多级页表访存次数")

        no_pin_acc = Access("stu", "Lec08", "CS-OS", frozenset({"memory:write"}))
        denied = self.study.reveal_reflection_ticket(
            no_pin_acc, cap["memory_id"], cap["version"], now=self.t0
        )
        self.assertFalse(denied["issued"])

        with self.subTest("F2 offline study analytics streak, weak concepts, and privacy"):
            c2 = self.study.capture_note(
                self.acc,
                question="缺页中断流程",
                raw_transcript="raw",
                source_key="ana-pf",
                summary="从磁盘调入页面并更新页表恢复执行",
                canonical_key="page-fault",
                key_concepts=["磁盘调入", "更新页表", "恢复执行"],
                now=self.t0,
            )
            secret_resp = "绝对不能泄漏的学生自由作答文本"
            self.study.submit_recall_attempt(
                self.acc, c2["memory_id"], secret_resp, now=self.t0 + DAY
            )
            self.study.submit_recall_attempt(
                self.acc, c2["memory_id"], "磁盘调入 更新页表 恢复执行", now=self.t0 + 2 * DAY
            )
            analytics = self.study.get_study_analytics(self.acc, now=self.t0 + 2 * DAY, days=7)
            self.assertEqual(analytics["course_id"], "CS-OS")
            self.assertEqual(analytics["days"], 7)
            self.assertEqual(len(analytics["daily_counts"]), 7)
            self.assertEqual(analytics["daily_counts"][-1]["day_offset"], 0)
            self.assertEqual(analytics["streak_days"], 2)
            self.assertEqual(analytics["total_attempts"], 2)
            self.assertEqual(analytics["passed_attempts"], 1)
            self.assertEqual(analytics["pass_rate"], 0.5)
            self.assertTrue(len(analytics["weak_concepts"]) >= 1)
            self.assertEqual(analytics["weak_concepts"][0]["sample_memory_id"], c2["memory_id"])
            self.assertEqual(analytics["weak_concepts"][0]["sample_canonical_key"], "page-fault")
            self.assertEqual(analytics["lecture_breakdown"], [
                {"lecture_id": "Lec08", "total": 2, "permanent": 0, "due": 1}
            ])
            import json

            blob = json.dumps(analytics, ensure_ascii=False)
            self.assertNotIn(secret_resp, blob)
            self.assertNotIn("考试容易漏掉多级页表访存次数", blob)
            # Standalone sidecar connection works too
            sidecar_conn = sqlite3.connect(str(self.study.sidecar_path))
            sidecar_conn.row_factory = sqlite3.Row
            try:
                from layered_memory.study_recall import get_study_analytics
                direct = get_study_analytics(sidecar_conn, "stu", "CS-OS", self.t0 + 2 * DAY, days=7)
                self.assertEqual(direct["streak_days"], 2)
                self.assertEqual(direct["total_attempts"], 2)
            finally:
                sidecar_conn.close()
            for bad_days in (6, 366, True, 14.0):
                with self.assertRaises(ValueError):
                    self.study.get_study_analytics(self.acc, now=self.t0, days=bad_days)  # type: ignore[arg-type]
        self.assertIn("permission_denied", denied["reason"])

    def test_forget_erase_text_scrubs_both_primary_and_sidecar_and_blocks_replay(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="私密问题文本",
            raw_transcript="私密录音转写内容",
            source_key="secret-study-1",
            summary="私密摘要内容",
            canonical_key="sec-1",
            key_concepts=["私密要点A", "私密要点B"],
            source_ref="私密来源页码",
            now=self.t0,
        )
        # Apply a dual-column correction before erasing to ensure correction_logs are scrubbed too.
        self.study.correct_note(
            self.acc,
            cap["memory_id"],
            cap["version"],
            new_summary="私密修订后摘要",
            reason="私密纠错原因",
            now=self.t0 + 60,
        )
        self.study.submit_recall_attempt(self.acc, cap["memory_id"], "私密作答文本 私密要点A", now=self.t0 + DAY)
        res = self.study.forget_note(self.acc, cap["memory_id"], erase_text=True, now=self.t0 + 2 * DAY)
        self.assertTrue(res["forgotten"])
        self.assertTrue(res["sidecar_erased"])

        # Verify primary DB point text is cleared
        pconn = sqlite3.connect(str(self.db_path))
        try:
            prow = pconn.execute("SELECT question, answer, hidden FROM points WHERE id = ?", (cap["point_id"],)).fetchone()
        finally:
            pconn.close()
        self.assertEqual(prow, ("", "", 1))

        # Verify sidecar raw text, concept arrays, correction_logs, and attempt text are cleared
        sconn = sqlite3.connect(str(self.study.sidecar_path))
        try:
            srow = sconn.execute(
                "SELECT raw_question, raw_answer, key_concepts_json, source_ref, forgotten, text_erased "
                "FROM study_cards WHERE memory_id = ?",
                (cap["memory_id"],),
            ).fetchone()
            crow = sconn.execute(
                "SELECT old_value, new_value, reason FROM correction_logs WHERE memory_id = ?",
                (cap["memory_id"],),
            ).fetchone()
            arow = sconn.execute(
                "SELECT response_text, matched_concepts_json, missing_concepts_json "
                "FROM review_attempts WHERE memory_id = ?",
                (cap["memory_id"],),
            ).fetchone()
        finally:
            sconn.close()
        self.assertEqual(srow, ("", "", "[]", "", 1, 1))
        self.assertEqual(crow, ("", "", ""))
        self.assertEqual(arow, ("", "[]", "[]"))

        # Workspace snapshot must not surface erased card's correction logs
        snap = self.study.get_workspace_snapshot(self.acc, now=self.t0 + 2 * DAY)
        self.assertEqual([l for l in snap["correction_logs"] if l["memory_id"] == cap["memory_id"]], [])

        # Verify tombstone blocks replay
        with self.assertRaises(ValueError):
            self.svc.record_point(self.acc, "replay", "replay", source_key="secret-study-1", now=self.t0 + 3 * DAY)

    def test_capture_note_reflection_fails_closed_without_permission(self) -> None:
        no_pin_acc = Access("stu", "Lec08", "CS-OS", frozenset({"conversation:write", "memory:write"}))
        with self.assertRaises(PermissionError):
            self.study.capture_note(
                no_pin_acc,
                question="敏感反思题",
                raw_transcript="原文",
                source_key="fail-closed-refl",
                summary="摘要",
                canonical_key="fc-refl",
                reflection="绝不应静默降级为无权限明文",
                reflection_permission="memory:read_pinned",
                now=self.t0,
            )
        # Fail-closed before record_point so no orphan point is persisted
        pconn = sqlite3.connect(str(self.db_path))
        try:
            cnt = pconn.execute("SELECT COUNT(*) FROM points").fetchone()[0]
        finally:
            pconn.close()
        self.assertEqual(cnt, 0)

    def test_correct_note_redacts_protected_field_in_correction_logs(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="Q",
            raw_transcript="Raw",
            source_key="redact-log-1",
            summary="公开课程摘要",
            canonical_key="redact-ck",
            reflection="旧版敏感反思",
            reflection_permission="memory:read_pinned",
            now=self.t0,
        )
        upd = self.study.correct_note(
            self.acc,
            cap["memory_id"],
            cap["version"],
            detail_updates={"reflection": "新版敏感反思"},
            reason="更新反思",
            now=self.t0 + 60,
        )
        self.assertTrue(upd["updated"])
        snap = self.study.get_workspace_snapshot(self.acc, now=self.t0 + 60)
        refl_logs = [l for l in snap["correction_logs"] if l["field_name"] == "field:reflection"]
        self.assertEqual(len(refl_logs), 1)
        self.assertEqual(refl_logs[0]["old_value"], "[redacted]")
        self.assertEqual(refl_logs[0]["new_value"], "[redacted]")
        self.assertNotIn("敏感反思", str(snap["correction_logs"]))

    def test_export_course_bundle_excludes_user_scope_and_import_enforces_allowlist(self) -> None:
        # Personal user-scope memory must NOT leak into a CS-OS project bundle
        user_acc = _full_access(project=None, session="Personal")
        user_pid = self.svc.record_point(user_acc, "个人秘密", "私事", source_key="personal-secret", now=self.t0)
        from layered_memory import Draft

        self.svc.consolidate(user_acc, user_pid, Draft("个人私密偏好不应随课程导出", "personal"), admission_score=1.0, now=self.t0)

        # Empty course exports cleanly without raising ValueError
        empty_acc = _full_access(project="CS-EMPTY", session="Lec01")
        empty_bundle = self.study.glossary.export_course_bundle(self.svc, empty_acc, now=self.t0)
        self.assertEqual(empty_bundle["memories"], [])
        self.assertEqual(empty_bundle["import_ops"], [])

        # Project bundle contains only CS-OS project memories
        self.study.capture_note(
            self.acc,
            question="OS",
            raw_transcript="OS raw",
            source_key="os-only",
            summary="操作系统课程专属记忆",
            canonical_key="os-only",
            now=self.t0,
        )
        bundle = self.study.glossary.export_course_bundle(self.svc, self.acc, now=self.t0)
        self.assertEqual(len(bundle["memories"]), 1)
        self.assertNotIn("个人私密偏好", str(bundle))

        # Malicious bundle ops (forget / confirm / scope escalation / erase_text) are rejected
        bad_bundles = [
            {**bundle, "import_ops": [{"op": "forget", "memory_id": "abc", "erase_text": True}]},
            {**bundle, "import_ops": [{"op": "confirm", "memory_id": "abc", "version": 1}]},
            {**bundle, "import_ops": [{"op": "record", "question": "q", "answer": "a", "source_key": "k", "scope": "user"}]},
            {**bundle, "glossary_terms": [{"canonical_key": "k", "term": "t", "aliases": "not-a-list"}]},
            {**bundle, "glossary_terms": [{"canonical_key": "k"}]},
        ]
        for bad in bad_bundles:
            with self.assertRaises(ValueError):
                self.study.glossary.import_course_bundle(self.svc, self.acc, bad, now=self.t0)

    def test_glossary_hybrid_search_bilingual_expansion_and_l1_redaction(self) -> None:
        self.study.glossary.upsert_term(
            "stu",
            "CS-OS",
            "tlb-lookup",
            "TLB",
            ["快表", "Translation Lookaside Buffer"],
            now=self.t0,
        )
        self.study.capture_note(
            self.acc,
            question="TLB 原理",
            raw_transcript="TLB 原理原文",
            source_key="tlb-bilingual",
            summary="TLB 缓存最近访问的页表项以加速地址转换",
            canonical_key="tlb-lookup",
            now=self.t0,
        )
        # Direct lexical search for Chinese alias "快表" misses English "TLB"
        direct = self.svc.search(self.acc, "快表", now=self.t0)
        self.assertEqual(len(direct.hits), 0)
        hybrid = self.study.glossary.hybrid_search(self.svc, self.acc, "快表", now=self.t0)
        self.assertGreaterEqual(hybrid.expanded_only_count, 1)
        self.assertEqual(hybrid.hits[0].matched_via, "glossary_expansion")
        self.assertIn("TLB", hybrid.expanded_queries)

        # Verify L1 summary redaction (Hit.summary is None) is preserved strictly
        # Age an unconfirmed memory to ~80d with partial token overlap so score lands in L1.
        self.study.capture_note(
            self.acc,
            question="L1 test",
            raw_transcript="raw",
            source_key="l1-check",
            summary="alpha beta gamma delta",
            canonical_key="l1-ck",
            now=self.t0,
        )
        aged_res = self.study.glossary.hybrid_search(self.svc, self.acc, "alpha beta", now=self.t0 + 80 * DAY)
        l1_hits = [h for h in aged_res.hits if h.hit.level == "L1"]
        self.assertTrue(all(h.hit.summary is None for h in l1_hits))

    def test_decay_forecast_reports_milestones_read_only(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Aging Q",
            raw_transcript="Aging raw",
            source_key="aging-1",
            summary="临时细节摘要",
            canonical_key="aging-ck",
            details=[Detail("d1", "D1", "v1", depth=4)],
            now=self.t0,
        )
        fc = self.study.forecast_decay(self.acc, now=self.t0 + 27 * DAY)
        self.assertEqual(len(fc), 1)
        self.assertEqual(fc[0]["next_milestone_day"], 30)
        self.assertAlmostEqual(fc[0]["days_until_next"], 3.0, places=1)
        self.assertEqual(fc[0]["non_permanent_fields"], 1)
        self.assertTrue(fc[0]["forecast_only"])

    def test_course_bundle_export_import_relay_roundtrip(self) -> None:
        self.study.glossary.upsert_term("stu", "CS-OS", "vm", "虚拟内存", ["Virtual Memory"], now=self.t0)
        self.study.capture_note(
            self.acc,
            question="VM",
            raw_transcript="VM raw",
            source_key="vm-1",
            summary="虚拟内存提供进程地址空间隔离",
            canonical_key="vm",
            now=self.t0,
        )
        bundle = self.study.glossary.export_course_bundle(self.svc, self.acc, now=self.t0)
        self.assertEqual(bundle["format"], COURSE_BUNDLE_FORMAT)
        self.assertEqual(len(bundle["glossary_terms"]), 1)
        self.assertEqual(len(bundle["memories"]), 1)

        # Import into a fresh tablet DB/sidecar
        tablet_db = Path(self.tmp.name) / "tablet.db"
        tablet_svc = MemoryService(str(tablet_db))
        tablet_glossary = StudyGlossary(tablet_db.with_name("tablet.study.db"))
        imp = tablet_glossary.import_course_bundle(tablet_svc, self.acc, bundle, now=self.t0)
        self.assertEqual(imp["imported_terms"], 1)
        self.assertEqual(imp["replayed_ops"], 1)
        self.assertEqual(imp["errors"], [])
        found = tablet_glossary.hybrid_search(tablet_svc, self.acc, "Virtual Memory", now=self.t0)
        self.assertEqual(len(found.hits), 1)

    def test_batched_snapshot_forecast_indexes_and_glossary_cache_coherency(self) -> None:
        import sqlite3
        from layered_memory.study_glossary import StudyGlossary

        for i in range(6):
            self.study.capture_note(
                self.acc,
                question=f"Q{i}",
                raw_transcript=f"R{i}",
                source_key=f"batch-{i}",
                summary=f"批量快照测试笔记 {i}",
                canonical_key=f"bck-{i}",
                details=[Detail("ext", "扩展", f"val-{i}", depth=3)],
                now=self.t0 + i,
            )
        snap = self.study.get_workspace_snapshot(self.acc, now=self.t0 + 10)
        self.assertEqual(len(snap["cards"]), 6)
        forecasts = self.study.forecast_decay(self.acc, now=self.t0 + 10)
        self.assertEqual(len(forecasts), 6)
        self.assertTrue(all(f["non_permanent_fields"] == 1 for f in forecasts))

        conn = sqlite3.connect(str(self.study.sidecar_path))
        try:
            idx_names = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
            }
        finally:
            conn.close()
        for expected in (
            "idx_study_cards_owner_course_created",
            "idx_review_schedule_owner_course",
            "idx_review_attempts_owner_mem_passed",
            "idx_review_attempts_owner_mem_id",
        ):
            self.assertIn(expected, idx_names)

        # Two separate StudyGlossary instances sharing one sidecar DB must stay coherent
        g1 = self.study.glossary
        g2 = StudyGlossary(self.study.sidecar_path)
        g1.upsert_term("stu", "CS-OS", "cache-k", "缓存术语", ["Cache Term"], now=self.t0)
        self.assertEqual([e.canonical_key for e in g2.list_terms("stu", "CS-OS")], ["cache-k"])
        g2.upsert_term("stu", "CS-OS", "cache-k2", "第二个术语", [], now=self.t0 + 5)
        self.assertEqual(
            {e.canonical_key for e in g1.list_terms("stu", "CS-OS")},
            {"cache-k", "cache-k2"},
        )

    def test_capture_note_deduplicated_retry_is_idempotent(self) -> None:
        r1 = self.study.capture_note(
            self.acc,
            question="Dedup Q",
            raw_transcript="Dedup raw",
            source_key="dedup-k1",
            summary="幂等重试测试摘要",
            canonical_key="dedup-ck",
            now=self.t0,
        )
        self.assertFalse(r1["deduplicated"])
        r2 = self.study.capture_note(
            self.acc,
            question="Dedup Q",
            raw_transcript="Dedup raw",
            source_key="dedup-k1",
            summary="幂等重试测试摘要",
            canonical_key="dedup-ck",
            now=self.t0 + 60,
        )
        self.assertEqual(r2["memory_id"], r1["memory_id"])
        self.assertTrue(r2["deduplicated"])

    def test_bundle_strips_protected_fields_and_checks_course_id(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Sec Q",
            raw_transcript="Sec raw",
            source_key="sec-bundle-1",
            summary="安全导出测试摘要",
            canonical_key="sec-ck",
            details=[
                Detail("pub_tip", "公开提示", "public-ok-val", depth=1),
                Detail("locked_tip", "受限提示", "locked-secret-val", depth=1, permission="memory:confirm"),
            ],
            reflection="sensitive-reflection-secret",
            now=self.t0,
        )
        bundle = self.study.glossary.export_course_bundle(
            self.svc,
            self.acc,
            now=self.t0,
            field_keys=("pub_tip", "locked_tip", "reflection"),
        )
        blob = str(bundle)
        self.assertIn("public-ok-val", blob)
        self.assertNotIn("locked-secret-val", blob)
        self.assertNotIn("sensitive-reflection-secret", blob)

        other_acc = _full_access(project="CS-NET", session="Lec01")
        with self.assertRaises(ValueError):
            self.study.glossary.import_course_bundle(self.svc, other_acc, bundle, now=self.t0)

    def test_correct_note_partial_failure_keeps_summary_log(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="Partial Q",
            raw_transcript="Partial raw",
            source_key="part-k1",
            summary="初始错误摘要",
            canonical_key="part-ck",
            now=self.t0,
        )
        res = self.study.correct_note(
            self.acc,
            cap["memory_id"],
            cap["version"],
            new_summary="已修正摘要内容",
            detail_updates={"missing_nonexistent_field": "oops"},
            reason="fix summary only",
            now=self.t0 + 10,
        )
        self.assertTrue(res["updated"])
        self.assertEqual(res["logged_changes"], 1)
        self.assertIn("partial_error", res)
        snap = self.study.get_workspace_snapshot(self.acc, now=self.t0 + 10)
        summary_logs = [l for l in snap["correction_logs"] if l["memory_id"] == cap["memory_id"]]
        self.assertEqual(len(summary_logs), 1)
        self.assertEqual(summary_logs[0]["new_value"], "已修正摘要内容")

    def test_submit_recall_rejects_invalid_pass_threshold(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="Thr Q",
            raw_transcript="Thr raw",
            source_key="thr-k1",
            summary="阈值校验测试摘要",
            canonical_key="thr-ck",
            key_concepts=["要点A"],
            now=self.t0,
        )
        for bad_thr in (-0.1, 1.5, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError, msg=str(bad_thr)):
                self.study.submit_recall_attempt(
                    self.acc,
                    cap["memory_id"],
                    "要点A",
                    now=self.t0,
                    pass_threshold=bad_thr,  # type: ignore[arg-type]
                )

    def test_glossary_cache_invalidation_on_wal_and_inplace_change(self) -> None:
        import sqlite3
        from layered_memory.study_glossary import StudyGlossary

        wal_db = Path(self.tmp.name) / "wal_glossary.study.db"
        g1 = StudyGlossary(wal_db)
        g2 = StudyGlossary(wal_db)
        conn = sqlite3.connect(str(wal_db))
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.commit()
        finally:
            conn.close()
        g1.upsert_term("stu", "CS-OS", "k1", "AAAA", [], now=self.t0)
        self.assertEqual([e.term for e in g2.list_terms("stu", "CS-OS")], ["AAAA"])
        # Same-length in-place update inside WAL mode must invalidate g2's cache
        g1.upsert_term("stu", "CS-OS", "k1", "BBBB", [], now=self.t0 + 1)
        self.assertEqual([e.term for e in g2.list_terms("stu", "CS-OS")], ["BBBB"])

    def test_user_preferences_persistence_validation_and_reset(self) -> None:
        from layered_memory.study_guardrail import DEFAULT_USER_PREFS

        defaults = self.study.get_preferences(self.acc.owner)
        self.assertEqual(defaults, DEFAULT_USER_PREFS)

        updated = self.study.update_preferences(
            self.acc.owner,
            {
                "theme": "dark",
                "font_scale": "large",
                "density": "compact",
                "pass_threshold": 0.75,
                "search_limit": 20,
                "device_name": "pixel-9-qa",
                "show_fab": False,
                "compact_banner": True,
            },
            now=self.t0,
        )
        self.assertEqual(updated["theme"], "dark")
        self.assertEqual(updated["pass_threshold"], 0.75)
        self.assertEqual(updated["device_name"], "pixel-9-qa")
        self.assertFalse(updated["show_fab"])

        # Re-open StudyLedgerService against the same DB to confirm SQLite persistence
        reopened = StudyLedgerService(self.svc)
        persisted = reopened.get_preferences(self.acc.owner)
        self.assertEqual(persisted["theme"], "dark")
        self.assertEqual(persisted["font_scale"], "large")
        self.assertEqual(persisted["search_limit"], 20)
        self.assertTrue(persisted["compact_banner"])

        for bad_patch in (
            {"unknown_key": 1},
            {"theme": "neon"},
            {"pass_threshold": True},
            {"pass_threshold": 0.2},
            {"pass_threshold": float("nan")},
            {"search_limit": True},
            {"search_limit": 0},
            {"search_limit": 100},
            {"show_fab": "yes"},
            {"device_name": "   "},
            {"device_name": "bad\nname"},
            {"default_lecture": "x" * 80},
        ):
            with self.assertRaises(ValueError, msg=str(bad_patch)):
                self.study.update_preferences(self.acc.owner, bad_patch, now=self.t0)

        reset = reopened.reset_preferences(self.acc.owner, now=self.t0 + 10)
        self.assertEqual(reset, DEFAULT_USER_PREFS)
        self.assertEqual(reopened.get_preferences(self.acc.owner), DEFAULT_USER_PREFS)

    def test_bundle_import_registers_study_cards_and_fallback_concepts(self) -> None:
        self.study.capture_note(
            self.acc,
            question="什么是死锁？",
            raw_transcript="死锁是多个进程相互等待资源导致永久阻塞",
            source_key="bnd-dl-1",
            summary="死锁 多个进程 相互等待 资源 永久阻塞",
            canonical_key="deadlock-ck",
            now=self.t0,
        )
        bundle = self.study.glossary.export_course_bundle(self.svc, self.acc, now=self.t0 + 5)
        self.assertEqual(bundle["import_ops"][0]["canonical_key"], "deadlock-ck")

        target_db = Path(self.tmp.name) / "bundle_target.db"
        target_svc = MemoryService(str(target_db))
        target_study = StudyLedgerService(target_svc)
        imp = target_study.glossary.import_course_bundle(target_svc, self.acc, bundle, now=self.t0 + 10)
        self.assertEqual(imp["replayed_ops"], 1)
        self.assertEqual(imp["registered_cards"], 1)

        snap = target_study.get_workspace_snapshot(self.acc, now=self.t0 + 10)
        self.assertEqual(len(snap["cards"]), 1)
        card = snap["cards"][0]
        self.assertEqual(card["canonical_key"], "deadlock-ck")
        self.assertEqual(card["source_type"], "bundle_import")
        self.assertGreaterEqual(len(card["key_concepts"]), 2)

    def test_card_forgotten_syncs_when_primary_forgotten_directly(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="Direct forget sync Q",
            raw_transcript="Direct forget sync raw",
            source_key="df-sync-1",
            summary="主库直接遗忘后旁路视图应同步标记",
            canonical_key="df-sync-ck",
            now=self.t0,
        )
        self.assertTrue(self.svc.forget_memory(self.acc, cap["memory_id"], now=self.t0 + 5))
        snap = self.study.get_workspace_snapshot(self.acc, now=self.t0 + 5)
        matched = [c for c in snap["cards"] if c["memory_id"] == cap["memory_id"]]
        self.assertEqual(len(matched), 1)
        self.assertTrue(matched[0]["forgotten"])
        self.assertTrue(matched[0]["memory_forgotten"])

    def test_submit_errata_rejects_non_finite_and_bool_verified_at(self) -> None:
        import math

        for bad in (math.nan, math.inf, -math.inf, True, False):
            with self.assertRaises(ValueError):
                self.study.submit_errata(
                    self.acc,
                    canonical_key="bad-verified-ck",
                    question="Q",
                    raw_errata_text="raw",
                    source_key="bad-src",
                    new_summary="summary",
                    evidence_key="bad-ev",
                    verified_at=bad,  # type: ignore[arg-type]
                    now=self.t0,
                )

    def test_guardrail_reexports_match_modular_submodules(self) -> None:
        import layered_memory.study_guardrail as sg
        import layered_memory.study_prefs as sp
        import layered_memory.study_schema as ss

        self.assertIs(sg.DEFAULT_USER_PREFS, sp.DEFAULT_USER_PREFS)
        self.assertIs(sg.validate_user_prefs, sp.validate_user_prefs)
        self.assertIs(sg.VALID_THEMES, sp.VALID_THEMES)
        self.assertIs(sg._STUDY_SCHEMA, ss._STUDY_SCHEMA)
        self.assertIs(sg.REVIEW_INTERVAL_DAYS, ss.REVIEW_INTERVAL_DAYS)
        self.assertIs(sg.DECAY_MILESTONE_DAYS, ss.DECAY_MILESTONE_DAYS)
        self.assertIs(sg.DEFAULT_PASS_THRESHOLD, ss.DEFAULT_PASS_THRESHOLD)
        self.assertIs(sg._course_key, ss._course_key)

    def test_recall_grading_matches_course_glossary_synonyms_and_isolates_courses(self) -> None:
        self.study.glossary.upsert_term(
            self.acc.owner,
            self.acc.project,
            "tlb-term",
            "TLB",
            ["快表", "Translation Lookaside Buffer"],
            now=self.t0,
        )
        # Other course synonym must NOT leak into CS-OS grading
        self.study.glossary.upsert_term(
            self.acc.owner,
            "CS-NET",
            "syn-net",
            "SYN",
            ["三次握手暗号"],
            now=self.t0,
        )
        cap = self.study.capture_note(
            self.acc,
            question="TLB 命中后如何加速地址转换？",
            raw_transcript="TLB 命中直接得到物理页框号",
            source_key="gl-recall-1",
            summary="TLB 命中免查多级页表，SYN 仅作隔离对照",
            canonical_key="tlb-syn-test",
            key_concepts=["TLB", "SYN"],
            now=self.t0,
        )
        res = self.study.submit_recall_attempt(
            self.acc,
            cap["memory_id"],
            "快表命中且触发了三次握手暗号",
            now=self.t0 + DAY,
            pass_threshold=0.5,
        )
        self.assertTrue(res["passed"])
        self.assertEqual(res["matched_concepts"], ["TLB"])
        self.assertEqual(res["missing_concepts"], ["SYN"])
        self.assertEqual(res["glossary_matches"], [{"concept": "TLB", "matched_alias": "快表"}])
        self.assertEqual(res["score"], 0.5)

    def test_glossary_short_ascii_alias_uses_word_boundary_matching(self) -> None:
        from layered_memory.study_recall import match_concept_with_glossary
        from layered_memory.study_schema import _normalize_match_text

        groups = [
            [
                (_normalize_match_text("operating system"), "operating system"),
                (_normalize_match_text("os"), "os"),
            ],
            [
                (_normalize_match_text("input/output"), "input/output"),
                (_normalize_match_text("io"), "io"),
                (_normalize_match_text("i/o"), "i/o"),
            ],
            [
                (_normalize_match_text("快表"), "快表"),
                (_normalize_match_text("TLB"), "TLB"),
            ],
        ]

        def _match(concept: str, response: str) -> tuple[bool, str | None]:
            return match_concept_with_glossary(
                concept,
                _normalize_match_text(response),
                groups,
                response_text=response,
            )

        hit, alias = _match("operating system", "cost of a page walk")
        self.assertFalse(hit)
        self.assertIsNone(alias)
        hit, alias = _match("input/output", "function of the scheduler")
        self.assertFalse(hit)
        self.assertIsNone(alias)

        hit, alias = _match("operating system", "OS kernel")
        self.assertTrue(hit)
        self.assertEqual(alias, "os")
        hit, alias = _match("input/output", "io bound wait")
        self.assertTrue(hit)
        self.assertEqual(alias, "io")
        hit, alias = _match("input/output", "I/O bound")
        self.assertTrue(hit)
        self.assertEqual(alias, "i/o")

        hit, alias = _match("TLB", "本题考查快表命中")
        self.assertTrue(hit)
        self.assertEqual(alias, "快表")

        self.study.glossary.upsert_term(
            self.acc.owner,
            self.acc.project,
            "os-term",
            "operating system",
            ["os"],
            now=self.t0,
        )
        cap = self.study.capture_note(
            self.acc,
            question="What does the OS kernel schedule?",
            raw_transcript="The operating system kernel schedules threads",
            source_key="gl-os-boundary-1",
            summary="The operating system kernel schedules threads",
            canonical_key="os-boundary-card",
            key_concepts=["operating system"],
            now=self.t0,
        )
        missed = self.study.submit_recall_attempt(
            self.acc,
            cap["memory_id"],
            "the cost of a page walk",
            now=self.t0 + DAY,
            pass_threshold=1.0,
        )
        self.assertFalse(missed["passed"])
        self.assertEqual(missed["matched_concepts"], [])
        graded = self.study.submit_recall_attempt(
            self.acc,
            cap["memory_id"],
            "OS kernel",
            now=self.t0 + 2 * DAY,
            pass_threshold=1.0,
        )
        self.assertTrue(graded["passed"])
        self.assertEqual(graded["glossary_matches"], [{"concept": "operating system", "matched_alias": "os"}])

    def test_ocr_thumbnail_validation_scrub_migration_and_bundle_exclusion(self) -> None:
        import json

        from layered_memory.study_guardrail import MAX_THUMBNAIL_DATA_URL_LEN, validate_thumbnail_data_url

        valid_jpeg = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/"
        self.assertEqual(validate_thumbnail_data_url(valid_jpeg), valid_jpeg)
        self.assertEqual(validate_thumbnail_data_url(None), "")
        self.assertEqual(validate_thumbnail_data_url("   "), "")
        for bad in (
            "data:image/svg+xml;base64,PHN2Zy8+",
            "https://evil.example/a.jpg",
            "javascript:alert(1)",
            "data:image/jpeg;base64," + ("A" * (MAX_THUMBNAIL_DATA_URL_LEN + 10)),
        ):
            with self.assertRaises(ValueError, msg=bad[:48]):
                validate_thumbnail_data_url(bad)

        cap = self.study.capture_note(
            self.acc,
            question="板书公式",
            raw_transcript="OCR 原文",
            source_key="thumb-card-1",
            summary="板书公式摘要",
            canonical_key="thumb-ck",
            thumbnail_data_url=valid_jpeg,
            now=self.t0,
        )
        self.assertTrue(cap["has_thumbnail"])
        snap = self.study.get_workspace_snapshot(self.acc, now=self.t0 + 1)
        card = next(c for c in snap["cards"] if c["memory_id"] == cap["memory_id"])
        self.assertEqual(card["thumbnail_data_url"], valid_jpeg)
        self.assertTrue(card["has_thumbnail"])

        # Course bundle export must NOT leak local board thumbnails
        bundle = self.study.glossary.export_course_bundle(self.svc, self.acc, now=self.t0 + 2)
        self.assertNotIn("thumbnail_data_url", json.dumps(bundle, ensure_ascii=False))
        self.assertNotIn("/9j/4AAQ", json.dumps(bundle, ensure_ascii=False))

        # Physical erase must scrub thumbnail_data_url in sidecar SQLite
        self.study.forget_note(self.acc, cap["memory_id"], erase_text=True, now=self.t0 + 5)
        conn = sqlite3.connect(str(self.study.sidecar_path))
        try:
            stored = conn.execute(
                "SELECT thumbnail_data_url, text_erased FROM study_cards WHERE memory_id = ?",
                (cap["memory_id"],),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(stored, ("", 1))

        # Legacy sidecar migration adds thumbnail_data_url cleanly
        legacy_db = Path(self.tmp.name) / "legacy_thumb.db"
        legacy_svc = MemoryService(str(legacy_db))
        legacy_study = StudyLedgerService(legacy_svc)
        conn_l = sqlite3.connect(str(legacy_study.sidecar_path))
        try:
            cols = [r[1] for r in conn_l.execute("PRAGMA table_info(study_cards)") if r[1] != "thumbnail_data_url"]
            conn_l.execute("ALTER TABLE study_cards RENAME TO old_study_cards")
            conn_l.execute(f"CREATE TABLE study_cards AS SELECT {','.join(cols)} FROM old_study_cards")
            conn_l.execute("DROP TABLE old_study_cards")
            conn_l.commit()
        finally:
            conn_l.close()
        reopened = StudyLedgerService(legacy_svc)
        conn_l2 = sqlite3.connect(str(reopened.sidecar_path))
        try:
            reopened_cols = {r[1] for r in conn_l2.execute("PRAGMA table_info(study_cards)")}
        finally:
            conn_l2.close()
        self.assertIn("thumbnail_data_url", reopened_cols)


if __name__ == "__main__":
    unittest.main()
