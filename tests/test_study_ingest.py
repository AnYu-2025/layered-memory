# SPDX-License-Identifier: MIT
"""Unit and security tests for StudyLedger stateless ingest, desensitization, and Socratic hints."""

from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from layered_memory import DAY, Access, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_ingest import (
    OpenAICompatibleStatelessProvider,
    StudyIngestService,
    _validate_stateless_endpoint,
    detect_suspect_ocr_spans,
    sanitize_for_stateless_api,
)


def _acc(owner: str = "stu", session: str = "Lec08", project: str | None = "CS-OS") -> Access:
    return Access(owner, session, project, frozenset(DEFAULT_PERMS))


class _LeakyMockProvider:
    origin = "leaky_mock"

    def __init__(self, leak_text: str) -> None:
        self.leak_text = leak_text

    def extract_draft(
        self,
        sanitized_text: str,
        *,
        source_type: str,
        course_terms: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return {
            "canonical_key": "mock-ck",
            "question": "Mock?",
            "summary": sanitized_text,
            "key_concepts": ["c1"],
            "suspect_ocr_spans": [],
            "matched_glossary_keys": [],
            "draft_origin": self.origin,
            "source_type": source_type,
        }

    def generate_hint(self, prompt_context: dict[str, Any]) -> str:
        return self.leak_text


class _StubMediaProvider:
    def extract_text(self, image_bytes: bytes, *, mime_type: str = "image/png") -> str:
        return "缺页中段发生时从磁盘调入页面并更新页表"

    def transcribe(self, audio_bytes: bytes, *, mime_type: str = "audio/wav") -> str:
        return "信豪量 P 操作使计数值减一"


class StudyIngestTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="lm-study-ingest-test-")
        self.addCleanup(self.tmp.cleanup)
        self.svc = MemoryService(str(Path(self.tmp.name) / "ingest.db"))
        self.study = StudyLedgerService(self.svc)
        self.ingest = StudyIngestService(self.study)
        self.t0 = 100.0 * DAY
        self.acc = _acc()

    def test_desensitization_redacts_secrets_pii_and_reflections_without_echoing(self) -> None:
        raw = (
            "课堂笔记：联系 13812345678 或 alice@example.edu，学号：2023001234\n"
            "身份证 11010119990101123X，临时密钥 sk-1234567890abcdef1234\n"
            "个人反思：上次考试我把 trap 和 page fault 弄混了\n"
            "缺页中断触发时需从磁盘调入页面"
        )
        res = sanitize_for_stateless_api(raw)
        for secret in (
            "13812345678",
            "alice@example.edu",
            "2023001234",
            "11010119990101123X",
            "sk-1234567890abcdef1234",
            "trap 和 page fault",
        ):
            self.assertNotIn(secret, res.sanitized_text)
            self.assertNotIn(secret, str(res.to_dict()))
        self.assertIn("缺页中断触发时需从磁盘调入页面", res.sanitized_text)
        self.assertGreaterEqual(res.redaction_count, 6)
        cats = {item["category"] for item in res.redactions}
        self.assertTrue({"phone", "email", "student_id", "id_card", "secret", "reflection"}.issubset(cats))

    def test_extract_note_draft_matches_glossary_and_detects_ocr_typos(self) -> None:
        self.study.glossary.upsert_term(
            "stu", "CS-OS", "page-fault", "缺页中断", ["Page Fault", "缺页异常"], now=self.t0
        )
        draft = self.ingest.extract_note_draft(
            self.acc,
            raw_text="板书识别：缺页中段发生时操作系统从磁盘调入页面；电话 13900001111",
            source_type="ocr_board",
            source_ref="Lec08 P12",
            now=self.t0,
        )
        self.assertEqual(draft["draft_origin"], "local_heuristic")
        self.assertEqual(draft["canonical_key"], "page-fault")
        self.assertIn("page-fault", draft["matched_glossary_keys"])
        self.assertNotIn("13900001111", draft["summary"])
        self.assertEqual(draft["desensitization"]["redaction_count"], 1)
        spans = {s["span"]: s["suggested"] for s in draft["suspect_ocr_spans"]}
        self.assertEqual(spans.get("缺页中段"), "缺页中断")
        self.assertTrue(draft["stateless_only"])
        self.assertTrue(detect_suspect_ocr_spans("信豪量\ufffd异常"))

    def test_ingest_media_draft_requires_configured_provider(self) -> None:
        with self.assertRaises(RuntimeError):
            self.ingest.ingest_media_draft(self.acc, payload_bytes=b"png", source_type="ocr_board")
        stub = _StubMediaProvider()
        svc_with_media = StudyIngestService(self.study, ocr_provider=stub, asr_provider=stub)
        r_ocr = svc_with_media.ingest_media_draft(self.acc, payload_bytes=b"png", source_type="ocr_board")
        self.assertEqual(r_ocr["source_type"], "ocr_board")
        self.assertTrue(any(s["span"] == "缺页中段" for s in r_ocr["suspect_ocr_spans"]))
        r_asr = svc_with_media.ingest_media_draft(self.acc, payload_bytes=b"wav", source_type="asr_voice")
        self.assertEqual(r_asr["source_type"], "asr_voice")
        self.assertTrue(any(s["span"] == "信豪量" for s in r_asr["suspect_ocr_spans"]))

    def test_socratic_hints_levels_visibility_and_spoiler_fallback(self) -> None:
        secret_summary = "缺页中断发生时系统从磁盘交换区调入目标页并更新页表恢复执行"
        cap = self.study.capture_note(
            self.acc,
            question="缺页中断如何处理？",
            raw_transcript=secret_summary,
            source_key="hint-pf",
            summary=secret_summary,
            canonical_key="page-fault",
            key_concepts=["磁盘交换区", "更新页表", "恢复执行"],
            reflection="私人反思绝对不能出现在提示中",
            now=self.t0,
        )
        mid = cap["memory_id"]
        for lvl in (1, 2, 3):
            res = self.ingest.generate_socratic_hint(self.acc, mid, hint_level=lvl, now=self.t0)
            self.assertEqual(res["hint_level"], lvl)
            self.assertTrue(res["guardrail_active"])
            self.assertTrue(res["answer_hidden"])
            self.assertNotIn(secret_summary, res["hint_text"])
            self.assertNotIn("私人反思", res["hint_text"])

        with self.assertRaises(ValueError):
            self.ingest.generate_socratic_hint(self.acc, mid, hint_level=4, now=self.t0)

        # Wrong course cannot generate hint
        with self.assertRaises(ValueError):
            self.ingest.generate_socratic_hint(_acc(project="CS-OTHER"), mid, hint_level=1, now=self.t0)

        # Leaky mock provider must trigger deterministic spoiler-free fallback
        leaky = StudyIngestService(self.study, draft_provider=_LeakyMockProvider(f"答案就是：{secret_summary}"))
        fb = leaky.generate_socratic_hint(self.acc, mid, hint_level=2, now=self.t0)
        self.assertTrue(fb["guardrail_fallback"])
        self.assertEqual(fb["provider_origin"], "local_heuristic")
        self.assertNotIn(secret_summary, fb["hint_text"])

        # Core correct_summary on auto-concept card refreshes hints and skips stale pre-correction attempt
        cap_auto = self.study.capture_note(
            self.acc,
            question="银行家算法用途是什么？",
            raw_transcript="银行家算法旧文本",
            source_key="hint-banker",
            summary="旧概念α 旧概念β",
            canonical_key="banker-auto",
            now=self.t0,
        )
        self.study.submit_recall_attempt(self.acc, cap_auto["memory_id"], "完全不对", now=self.t0 + 1)
        new_ver = self.svc.correct_summary(
            self.acc, cap_auto["memory_id"], cap_auto["version"], "安全序列 死锁避免", now=self.t0 + 2
        )
        assert new_ver is not None
        auto_hint = self.ingest.generate_socratic_hint(self.acc, cap_auto["memory_id"], hint_level=2, now=self.t0 + 3)
        self.assertNotIn("旧概念", auto_hint["hint_text"])
        self.assertNotIn("上次作答遗漏方向", auto_hint["hint_text"])
        self.assertIn("安全…", auto_hint["hint_text"])
        self.assertIn("死锁…", auto_hint["hint_text"])

        # Forgotten memory cannot generate hint
        self.study.forget_note(self.acc, mid, erase_text=False, now=self.t0 + 1)
        with self.assertRaises(ValueError):
            self.ingest.generate_socratic_hint(self.acc, mid, hint_level=1, now=self.t0 + 2)

    def test_socratic_hint_sanitizes_lecture_id_and_source_ref(self) -> None:
        captured: dict[str, Any] = {}

        class _CaptureProvider:
            origin = "capture_mock"

            def extract_draft(
                self,
                sanitized_text: str,
                *,
                source_type: str,
                course_terms: list[dict[str, Any]],
            ) -> dict[str, Any]:
                return {}

            def generate_hint(self, prompt_context: dict[str, Any]) -> str:
                captured.update(prompt_context)
                return "请先回顾课堂上的核心概念定位。"

        pii_acc = _acc(session="Lec08-13800138000")
        cap = self.study.capture_note(
            pii_acc,
            question="什么是页表？",
            raw_transcript="页表记录虚拟页到物理页框的映射",
            source_key="pii-hint-1",
            summary="页表记录虚拟页到物理页框的映射关系",
            canonical_key="page-table",
            source_ref="PPT联系 alice@example.edu",
            now=self.t0,
        )
        svc_cap = StudyIngestService(self.study, draft_provider=_CaptureProvider())
        res = svc_cap.generate_socratic_hint(pii_acc, cap["memory_id"], hint_level=1, now=self.t0)
        self.assertTrue(res["guardrail_active"])
        self.assertNotIn("13800138000", str(captured.get("lecture_id", "")))
        self.assertNotIn("alice@example.edu", str(captured.get("source_ref", "")))
        self.assertIn("[REDACTED_PHONE]", str(captured.get("lecture_id", "")))
        self.assertIn("[REDACTED_EMAIL]", str(captured.get("source_ref", "")))

    def test_stateless_https_provider_ssrf_redirect_and_secret_hygiene(self) -> None:
        bad_urls = (
            "http://api.example.com/v1/chat/completions",
            "file:///etc/passwd",
            "https://user:pass@api.example.com/v1/chat/completions",
            "https://127.0.0.1/v1/chat/completions",
            "https://localhost/v1/chat/completions",
            "https://192.168.1.10/v1/chat/completions",
            "https://10.0.0.1/v1/chat/completions",
            "https://169.254.169.254/latest/meta-data/",
        )
        for bad in bad_urls:
            with self.assertRaises(ValueError, msg=bad):
                _validate_stateless_endpoint(bad)
        for bad_mapped in (
            "https://[::ffff:127.0.0.1]/v1/chat/completions",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[::ffff:10.0.0.1]/v1/chat/completions",
        ):
            with self.assertRaises(ValueError, msg=bad_mapped):
                _validate_stateless_endpoint(bad_mapped)

        api_secret = "sk-super-secret-value-99999"
        prov = OpenAICompatibleStatelessProvider(
            "https://93.184.216.34/v1/chat/completions",
            api_secret,
            "gpt-test",
            max_response_bytes=1024,
        )
        self.assertNotIn(api_secret, repr(prov))

        class _OversizedResp(io.BytesIO):
            def __enter__(self) -> _OversizedResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        class _FakeOpener:
            def open(self, req: Any, timeout: float = 15.0) -> _OversizedResp:
                return _OversizedResp(b"x" * 2048)

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            with self.assertRaises(ValueError):
                prov.generate_hint({"hint_level": 1})

        class _LeakErrorOpener:
            def open(self, req: Any, timeout: float = 15.0) -> Any:
                raise RuntimeError(f"upstream echoed {api_secret}")

        with mock.patch("urllib.request.build_opener", return_value=_LeakErrorOpener()):
            with self.assertRaises(RuntimeError) as ctx:
                prov.generate_hint({"hint_level": 1})
        self.assertNotIn(api_secret, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
