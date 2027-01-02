# SPDX-License-Identifier: MIT
"""Unit and security tests for StudyLedger delta relay, transport, and Markdown export."""

from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_relay import (
    DELTA_PACKET_FORMAT,
    FileRelayTransport,
    StudyRelayService,
    compute_packet_sha256,
)


def _acc(owner: str = "stu", session: str = "Lec08", project: str | None = "CS-OS") -> Access:
    return Access(owner, session, project, frozenset(DEFAULT_PERMS))


class StudyRelayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="lm-study-relay-test-")
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "phone.db"
        self.svc = MemoryService(str(self.db_path))
        self.study = StudyLedgerService(self.svc)
        self.relay = StudyRelayService(self.study)
        self.t0 = 100.0 * DAY
        self.acc = _acc()

    def test_delta_export_excludes_user_scope_and_sensitive_fields(self) -> None:
        # Personal user-scope memory must never appear in a CS-OS delta packet
        user_acc = _acc(project=None, session="Personal")
        up = self.svc.record_point(user_acc, "个人私事", "秘密", source_key="u-secret", now=self.t0)
        self.svc.consolidate(user_acc, up, Draft("个人私密习惯不应导出", "u-secret"), admission_score=1.0, now=self.t0)

        self.study.glossary.upsert_term("stu", "CS-OS", "tlb", "TLB", ["快表"], now=self.t0)
        self.study.capture_note(
            self.acc,
            question="TLB 作用",
            raw_transcript="TLB 加速地址转换",
            source_key="os-tlb",
            summary="TLB 高速缓存页表项加速地址转换",
            canonical_key="tlb",
            details=[
                Detail("public_tip", "提示", "硬件相联存储器", depth=2),
                Detail("locked_note", "锁定备注", "不应导出给队友", depth=3, permission="memory:confirm"),
            ],
            reflection="绝不应导出的个人敏感反思",
            now=self.t0,
        )

        packet = self.relay.export_delta_packet(self.acc, source_device="phone-1", now=self.t0 + 10)
        self.assertEqual(packet["format"], DELTA_PACKET_FORMAT)
        self.assertEqual(packet["sha256"], compute_packet_sha256(packet))
        blob = str(packet)
        self.assertNotIn("个人私密习惯", blob)
        self.assertNotIn("绝不应导出", blob)
        self.assertNotIn("不应导出给队友", blob)
        self.assertIn("硬件相联存储器", blob)
        self.assertEqual(len(packet["import_ops"]), 1)
        self.assertEqual(len(packet["glossary_terms"]), 1)

    def test_delta_export_respects_since_ts_increment(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Old",
            raw_transcript="Old raw",
            source_key="old-1",
            summary="旧笔记摘要内容",
            canonical_key="old-ck",
            now=self.t0,
        )
        self.study.capture_note(
            self.acc,
            question="New",
            raw_transcript="New raw",
            source_key="new-1",
            summary="新增笔记摘要内容",
            canonical_key="new-ck",
            now=self.t0 + 2 * DAY,
        )
        inc = self.relay.export_delta_packet(self.acc, since_ts=self.t0 + DAY, now=self.t0 + 3 * DAY)
        self.assertEqual(len(inc["import_ops"]), 1)
        self.assertIn("新增笔记摘要内容", inc["import_ops"][0]["summary"])

    def test_apply_delta_rejects_tampered_sha256_and_disallowed_ops(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Q",
            raw_transcript="R",
            source_key="k1",
            summary="正常课程摘要",
            canonical_key="ck1",
            now=self.t0,
        )
        packet = self.relay.export_delta_packet(self.acc, now=self.t0 + 10)

        tampered = copy.deepcopy(packet)
        tampered["import_ops"][0]["summary"] = "被篡改的恶意摘要"
        with self.assertRaises(ValueError):
            self.relay.apply_delta_packet(self.acc, tampered, now=self.t0 + 20)

        # Re-sign a malicious packet carrying a destructive op -> allowlist must still reject it
        malicious = copy.deepcopy(packet)
        malicious["packet_id"] = "mal-001"
        malicious["import_ops"] = [{"op": "forget", "memory_id": "abc", "erase_text": True}]
        malicious["sha256"] = compute_packet_sha256(malicious)
        with self.assertRaises(ValueError):
            self.relay.apply_delta_packet(self.acc, malicious, now=self.t0 + 20)

        for bad_ts in (True, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                self.relay.export_delta_packet(self.acc, since_ts=bad_ts, now=self.t0 + 20)
            bad_pkt = copy.deepcopy(packet)
            bad_pkt["packet_id"] = "bad-ts-001"
            bad_pkt["since_ts"] = bad_ts
            if isinstance(bad_ts, bool):
                bad_pkt["sha256"] = compute_packet_sha256(bad_pkt)
            with self.assertRaises(ValueError):
                self.relay.apply_delta_packet(self.acc, bad_pkt, now=self.t0 + 20)

    def test_apply_delta_is_idempotent_on_duplicate_packet_id(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Q",
            raw_transcript="R",
            source_key="idem-1",
            summary="虚拟内存提供进程地址空间隔离",
            canonical_key="vm",
            now=self.t0,
        )
        packet = self.relay.export_delta_packet(self.acc, packet_id="pkt-idem-1", now=self.t0 + 5)

        tablet_db = Path(self.tmp.name) / "tablet.db"
        tablet_svc = MemoryService(str(tablet_db))
        tablet_study = StudyLedgerService(tablet_svc)
        tablet_relay = StudyRelayService(tablet_study)

        r1 = tablet_relay.apply_delta_packet(self.acc, packet, now=self.t0 + 10)
        self.assertFalse(r1["already_applied"])
        self.assertEqual(r1["replayed_ops"], 1)
        self.assertEqual(r1["errors"], [])

        r2 = tablet_relay.apply_delta_packet(self.acc, packet, now=self.t0 + 20)
        self.assertTrue(r2["already_applied"])
        self.assertEqual(r2["replayed_ops"], 0)
        hist = tablet_relay.list_relay_history(self.acc)
        self.assertEqual(len(hist), 1)

    def test_apply_delta_counts_tombstoned_items_as_skipped(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Q",
            raw_transcript="R",
            source_key="tomb-1",
            summary="待墓碑化测试摘要",
            canonical_key="tomb-ck",
            now=self.t0,
        )
        packet = self.relay.export_delta_packet(self.acc, packet_id="pkt-tomb-1", now=self.t0 + 5)

        tablet_db = Path(self.tmp.name) / "tablet_tomb.db"
        tablet_svc = MemoryService(str(tablet_db))
        tablet_study = StudyLedgerService(tablet_svc)
        tablet_relay = StudyRelayService(tablet_study)

        # Pre-forget the exact source_key on tablet so tombstone blocks replay
        source_key = packet["import_ops"][0]["source_key"]
        tp = tablet_svc.record_point(self.acc, "old", "old", source_key=source_key, now=self.t0)
        adm = tablet_svc.consolidate(self.acc, tp, Draft("old", "old"), admission_score=1.0, now=self.t0)
        assert adm.memory_id is not None
        tablet_svc.forget_memory(self.acc, adm.memory_id, erase_text=True, now=self.t0 + 1)

        res = tablet_relay.apply_delta_packet(self.acc, packet, now=self.t0 + 10)
        self.assertFalse(res["already_applied"])
        self.assertEqual(res["skipped_tombstoned"], 1)
        self.assertEqual(res["replayed_ops"], 0)
        self.assertEqual(res["errors"], [])

    def test_file_relay_transport_roundtrip_and_path_traversal_block(self) -> None:
        relay_dir = Path(self.tmp.name) / "relay_box"
        transport = FileRelayTransport(relay_dir)
        packet = self.relay.export_delta_packet(self.acc, packet_id="sync-001", now=self.t0)
        pid = transport.publish(packet)
        self.assertEqual(pid, "sync-001")
        self.assertEqual(transport.list_packets(), ["sync-001"])
        loaded = transport.load("sync-001")
        self.assertEqual(loaded["sha256"], packet["sha256"])

        for bad_id in ("../evil", "a/b", "a\\b", "bad..id", "has space", ""):
            with self.assertRaises(ValueError):
                transport.load(bad_id)

    def test_export_course_markdown_permanent_only_and_no_reflection_leak(self) -> None:
        self.study.glossary.upsert_term("stu", "CS-OS", "vm", "虚拟内存", ["Virtual Memory"], now=self.t0)
        c_perm = self.study.capture_note(
            self.acc,
            question="VM",
            raw_transcript="VM raw",
            source_key="md-perm",
            summary="虚拟内存核心定理摘要",
            canonical_key="vm",
            details=[Detail("formula", "公式", "VA = VPN + Offset", depth=2)],
            reflection="绝不应出现在 Markdown 中的敏感反思",
            now=self.t0,
            is_demo=True,
        )
        self.svc.confirm_memory(
            self.acc,
            c_perm["memory_id"],
            c_perm["version"],
            include_summary=True,
            field_keys=("formula",),
            now=self.t0,
        )
        self.study.capture_note(
            self.acc,
            question="Temp",
            raw_transcript="Temp raw",
            source_key="md-temp",
            summary="临时未确认课堂随记",
            canonical_key="temp",
            now=self.t0,
        )

        md_perm = self.relay.export_course_markdown(self.acc, permanent_only=True, now=self.t0)
        self.assertEqual(md_perm["note_count"], 1)
        self.assertIn("虚拟内存核心定理摘要", md_perm["markdown"])
        self.assertIn("[演示数据]", md_perm["markdown"])
        self.assertIn("VA = VPN + Offset", md_perm["markdown"])
        self.assertNotIn("临时未确认课堂随记", md_perm["markdown"])
        self.assertNotIn("绝不应出现在 Markdown", md_perm["markdown"])

        with self.subTest("F3 anki-tsv escaping, formula neutralization, tags, and redaction"):
            tsv_perm = self.relay.export_anki_tsv(self.acc, permanent_only=True, now=self.t0)
            self.assertEqual(tsv_perm["format"], "studyledger.anki_tsv.v1")
            self.assertEqual(tsv_perm["card_count"], 1)
            self.assertIn("VA = VPN + Offset", tsv_perm["tsv"])
            self.assertIn("permanent", tsv_perm["tsv"])
            self.assertIn("demo", tsv_perm["tsv"])
            self.assertNotIn("临时未确认课堂随记", tsv_perm["tsv"])
            self.assertNotIn("绝不应出现在 Markdown", tsv_perm["tsv"])

            inj_acc = Access("stu", "Lec 09 VM", "CS-OS", frozenset(DEFAULT_PERMS))
            self.study.capture_note(
                inj_acc,
                question="=CMD|' /C calc'!A0\nline2\ttab",
                raw_transcript="raw",
                source_key="tsv-inj",
                summary="+1+1\r\nsecond",
                canonical_key="inj-ck",
                reflection="绝密反思不能进入TSV",
                now=self.t0,
            )
            tsv_all = self.relay.export_anki_tsv(inj_acc, permanent_only=False, now=self.t0)
            self.assertEqual(tsv_all["card_count"], 3)
            self.assertNotIn("绝密反思不能进入TSV", tsv_all["tsv"])
            lines = tsv_all["tsv"].splitlines()
            self.assertEqual(len(lines), 3)
            for line in lines:
                cols = line.split("\t")
                self.assertEqual(len(cols), 3)
            inj_row = [line.split("\t") for line in lines if "inj" in line or "CMD" in line][0]
            self.assertTrue(inj_row[0].startswith("'=CMD"))
            self.assertIn("\\n", inj_row[0])
            self.assertIn("\\t", inj_row[0])
            self.assertTrue(inj_row[1].startswith("'+1+1"))
            self.assertIn("course::CS-OS", inj_row[2])
            self.assertIn("lecture::Lec_09_VM", inj_row[2])
            with self.assertRaises(ValueError):
                self.relay.export_anki_tsv(self.acc, permanent_only="false")  # type: ignore[arg-type]

    def test_export_course_markdown_excludes_erased_notes(self) -> None:
        cap = self.study.capture_note(
            self.acc,
            question="Erase",
            raw_transcript="Erase raw",
            source_key="md-erase",
            summary="已擦除敏感课程笔记",
            canonical_key="erase-ck",
            now=self.t0,
        )
        self.study.forget_note(self.acc, cap["memory_id"], erase_text=True, now=self.t0 + 1)
        md = self.relay.export_course_markdown(self.acc, permanent_only=False, now=self.t0 + 2)
        self.assertEqual(md["note_count"], 0)
        self.assertNotIn("已擦除敏感课程笔记", md["markdown"])
        with self.subTest("F3 anki-tsv excludes erased notes"):
            tsv = self.relay.export_anki_tsv(self.acc, permanent_only=False, now=self.t0 + 2)
            self.assertEqual(tsv["card_count"], 0)
            self.assertEqual(tsv["tsv"], "")

    def test_sha256_covers_packet_id_and_source_device(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Q",
            raw_transcript="R",
            source_key="sha-meta-1",
            summary="校验元数据完整性",
            canonical_key="sha-meta",
            now=self.t0,
        )
        packet = self.relay.export_delta_packet(
            self.acc, packet_id="pkt-sha-1", source_device="phone-a", now=self.t0 + 5
        )
        tampered_id = copy.deepcopy(packet)
        tampered_id["packet_id"] = "pkt-sha-2"
        with self.assertRaises(ValueError):
            self.relay.apply_delta_packet(self.acc, tampered_id, now=self.t0 + 10)

        tampered_dev = copy.deepcopy(packet)
        tampered_dev["source_device"] = "attacker-dev"
        with self.assertRaises(ValueError):
            self.relay.apply_delta_packet(self.acc, tampered_dev, now=self.t0 + 10)

    def test_apply_delta_rejects_course_id_mismatch(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Q",
            raw_transcript="R",
            source_key="course-1",
            summary="OS 专属内容",
            canonical_key="os-only",
            now=self.t0,
        )
        packet = self.relay.export_delta_packet(self.acc, packet_id="pkt-os-1", now=self.t0 + 5)

        other_acc = _acc(project="CS-NET")
        with self.assertRaises(ValueError):
            self.relay.apply_delta_packet(other_acc, packet, now=self.t0 + 10)
        self.assertEqual(self.relay.list_relay_history(other_acc), [])

        user_acc = _acc(project=None)
        with self.assertRaises(ValueError):
            self.relay.apply_delta_packet(user_acc, packet, now=self.t0 + 10)

    def test_apply_delta_partial_error_skips_history_and_is_retryable(self) -> None:
        self.study.capture_note(
            self.acc,
            question="Q",
            raw_transcript="R",
            source_key="retry-1",
            summary="可重试增量包",
            canonical_key="retry-ck",
            now=self.t0,
        )
        packet = self.relay.export_delta_packet(self.acc, packet_id="pkt-retry-1", now=self.t0 + 5)

        tablet_db = Path(self.tmp.name) / "tablet_retry.db"
        tablet_svc = MemoryService(str(tablet_db))
        tablet_study = StudyLedgerService(tablet_svc)
        tablet_relay = StudyRelayService(tablet_study)

        with mock.patch(
            "layered_memory.study_relay.import_jsonl",
            return_value=[{"ok": True}, {"error": "transient sqlite lock"}],
        ):
            r1 = tablet_relay.apply_delta_packet(self.acc, packet, now=self.t0 + 10)
        self.assertFalse(r1["already_applied"])
        self.assertFalse(r1["history_recorded"])
        self.assertEqual(len(r1["errors"]), 1)
        self.assertEqual(tablet_relay.list_relay_history(self.acc), [])

        r2 = tablet_relay.apply_delta_packet(self.acc, packet, now=self.t0 + 20)
        self.assertFalse(r2["already_applied"])
        self.assertTrue(r2["history_recorded"])
        self.assertEqual(r2["errors"], [])
        self.assertEqual(r2["replayed_ops"], 1)
        self.assertEqual(len(tablet_relay.list_relay_history(self.acc)), 1)

    def test_file_relay_transport_atomic_publish_and_symlink_rejection(self) -> None:
        relay_dir = Path(self.tmp.name) / "relay_atomic"
        transport = FileRelayTransport(relay_dir)
        packet = self.relay.export_delta_packet(self.acc, packet_id="atomic-001", now=self.t0)
        transport.publish(packet)
        transport.publish(packet)
        self.assertEqual(list(relay_dir.glob(".tmp-relay-*")), [])
        self.assertEqual(transport.list_packets(), ["atomic-001"])

        outside = Path(self.tmp.name) / "secret.json"
        outside.write_text('{"format":"evil"}', encoding="utf-8")
        link_path = relay_dir / "link-001.json"
        try:
            link_path.symlink_to(outside)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable in this environment: {exc}")
        self.assertNotIn("link-001", transport.list_packets())
        with self.assertRaises(ValueError):
            transport.load("link-001")

    def test_export_course_markdown_escapes_table_pipes_and_newlines(self) -> None:
        self.study.glossary.upsert_term(
            "stu",
            "CS-OS",
            "pipe|key",
            "A|B\nLine2",
            ["alias|1", "alias\r\n2"],
            definition_hint="hint|with\nnewline",
            now=self.t0,
        )
        md = self.relay.export_course_markdown(self.acc, permanent_only=False, now=self.t0)["markdown"]
        self.assertIn(r"| `pipe\|key` | A\|B Line2 | alias\|1、alias 2 | hint\|with newline |", md)

    def test_get_last_export_cursor_tracks_latest_until_ts(self) -> None:
        self.assertEqual(self.relay.get_last_export_cursor(self.acc), 0.0)
        self.relay.export_delta_packet(self.acc, packet_id="cur-1", now=self.t0 + 100)
        self.assertEqual(self.relay.get_last_export_cursor(self.acc), self.t0 + 100)
        self.relay.export_delta_packet(self.acc, packet_id="cur-2", now=self.t0 + 250)
        self.assertEqual(self.relay.get_last_export_cursor(self.acc), self.t0 + 250)

    def test_batched_delta_and_markdown_export_preserve_unrestricted_fields(self) -> None:
        mids: list[str] = []
        for i in range(4):
            cap = self.study.capture_note(
                self.acc,
                question=f"Q{i}",
                raw_transcript=f"R{i}",
                source_key=f"bf-{i}",
                summary=f"批量字段导出笔记 {i}",
                canonical_key=f"bfk-{i}",
                details=[
                    Detail("pub_field", "公开字段", f"pub-val-{i}", depth=2),
                    Detail("secret_field", "锁字段", f"sec-val-{i}", depth=3, permission="memory:confirm"),
                ],
                reflection=f"私有反思-{i}",
                now=self.t0 + i,
            )
            mids.append(cap["memory_id"])
            if i % 2 == 0:
                self.svc.confirm_memory(
                    self.acc, cap["memory_id"], cap["version"], include_summary=True, field_keys=("pub_field",), now=self.t0 + i
                )

        pkt = self.relay.export_delta_packet(self.acc, packet_id="batch-pkt-1", now=self.t0 + 10)
        self.assertEqual(len(pkt["import_ops"]), 4)
        blob = str(pkt)
        for i in range(4):
            self.assertIn(f"pub-val-{i}", blob)
            self.assertNotIn(f"sec-val-{i}", blob)
            self.assertNotIn(f"私有反思-{i}", blob)

        md = self.relay.export_course_markdown(self.acc, permanent_only=True, now=self.t0 + 10)["markdown"]
        self.assertIn("pub-val-0", md)
        self.assertIn("pub-val-2", md)
        self.assertNotIn("pub-val-1", md)
        self.assertNotIn("sec-val-", md)
        self.assertNotIn("私有反思-", md)

    def test_apply_delta_registers_cards_into_target_sidecar_ui(self) -> None:
        self.study.capture_note(
            self.acc,
            question="跨端接力可见性测试？",
            raw_transcript="跨端接力原文",
            source_key="ui-vis-1",
            summary="导入后应立即出现在平板端工作台",
            canonical_key="relay-ui-ck",
            now=self.t0,
        )
        pkt = self.relay.export_delta_packet(self.acc, packet_id="ui-vis-pkt-1", now=self.t0 + 5)

        tablet_db = Path(self.tmp.name) / "tablet_ui_vis.db"
        tablet_svc = MemoryService(str(tablet_db))
        tablet_study = StudyLedgerService(tablet_svc)
        tablet_relay = StudyRelayService(tablet_study)

        res = tablet_relay.apply_delta_packet(self.acc, pkt, now=self.t0 + 10)
        self.assertEqual(res["replayed_ops"], 1)
        self.assertEqual(res["registered_cards"], 1)

        snap = tablet_study.get_workspace_snapshot(self.acc, now=self.t0 + 10)
        self.assertEqual(len(snap["cards"]), 1)
        self.assertEqual(snap["cards"][0]["canonical_key"], "relay-ui-ck")
        self.assertEqual(snap["cards"][0]["source_type"], "relay_import")

    def test_delta_import_derives_fallback_concepts_for_quiz(self) -> None:
        self.study.capture_note(
            self.acc,
            question="分页地址转换步骤",
            raw_transcript="查询快表 访问页表 拼接物理地址",
            source_key="delta-fb-1",
            summary="查询快表 访问页表 拼接物理地址",
            canonical_key="paging-steps-ck",
            now=self.t0,
        )
        pkt = self.relay.export_delta_packet(self.acc, packet_id="fb-pkt-1", now=self.t0 + 5)

        tablet_db = Path(self.tmp.name) / "tablet_fb.db"
        tablet_svc = MemoryService(str(tablet_db))
        tablet_study = StudyLedgerService(tablet_svc)
        tablet_relay = StudyRelayService(tablet_study)
        res = tablet_relay.apply_delta_packet(self.acc, pkt, now=self.t0 + 10)
        self.assertEqual(res["registered_cards"], 1)

        snap = tablet_study.get_workspace_snapshot(self.acc, now=self.t0 + 10)
        mid = snap["cards"][0]["memory_id"]
        self.assertGreaterEqual(len(snap["cards"][0]["key_concepts"]), 2)
        # Unrelated 1-char answer must NOT pass a relayed card's recall check
        attempt = tablet_study.submit_recall_attempt(self.acc, mid, "x", now=self.t0 + 12)
        self.assertFalse(attempt["passed"])
        self.assertEqual(attempt["score"], 0.0)


if __name__ == "__main__":
    unittest.main()
