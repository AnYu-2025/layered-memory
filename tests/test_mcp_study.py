# SPDX-License-Identifier: MIT
"""StudyLedger MCP bridge, privacy, and client-config generator tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from typing import Any

from layered_memory import DAY, Access, Draft, MemoryService
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.mcp_stdio import (
    CLIENT_CONFIG_CHOICES,
    McpMemoryServer,
    ServerConfig,
    bind_access,
    build_parser,
    config_from_args,
    portable_db_path,
    render_client_config,
)
from layered_memory.mcp_study import sanitize_study_payload
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_glossary import StudyGlossary


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
NOW = 100 * DAY
DUE_NOW = NOW + DAY
SECRET = "MCP_REFLECTION_SECRET_DO_NOT_LEAK_7f3a"
ALL_PERMS = DEFAULT_PERMS
STUDY_TOOLS = (
    "study_record",
    "study_due",
    "study_quiz",
    "study_hint",
    "study_review",
    "study_export_markdown",
    "study_glossary",
    "study_courses",
    "study_verify_claim",
)
STUDY_RESOURCES = ("study://courses", "study://due", "study://glossary")


def _env() -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC}{os.pathsep}{existing}" if existing else str(SRC)
    env["PYTHONUTF8"] = "1"
    return env


def _ndjson(messages: list[dict[str, Any]]) -> bytes:
    return b"".join(
        json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        for item in messages
    )


def _parse_ndjson(raw: bytes) -> list[dict[str, Any]]:
    lines = [line for line in raw.decode("utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def _tool_payload(response: dict[str, Any]) -> dict[str, Any]:
    result = response["result"]
    if "structuredContent" in result:
        payload = result["structuredContent"]
        if isinstance(payload, dict):
            return payload
    text = result["content"][0]["text"]
    loaded = json.loads(text)
    if not isinstance(loaded, dict):
        raise AssertionError(f"tool payload is not an object: {loaded!r}")
    return loaded


def _contains_secret(payload: Any, secret: str = SECRET) -> bool:
    blob = json.dumps(payload, ensure_ascii=False)
    return secret in blob or '"reflection"' in blob


def _parse_codex_toml(text: str) -> dict[str, Any]:
    try:
        import tomllib
    except ImportError:  # pragma: no cover - Python 3.10
        tomllib = None  # type: ignore[assignment]
    if tomllib is not None:
        loaded = tomllib.loads(text)
        if not isinstance(loaded, dict):
            raise AssertionError("TOML root must be a table")
        return loaded
    command = None
    args: list[str] = []
    in_args = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("command"):
            command = json.loads(line.split("=", 1)[1].strip())
        elif line.startswith("args"):
            in_args = True
        elif in_args:
            if line.startswith("]"):
                in_args = False
                continue
            item = line.rstrip(",")
            if item:
                args.append(json.loads(item))
    if command is None:
        raise AssertionError(f"missing command in TOML: {text!r}")
    return {"mcp_servers": {"layered-memory": {"command": command, "args": args}}}


class McpStudyUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-mcp-study-")
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / "memory.db")
        self.svc = MemoryService(self.db)
        self.acc = Access("u", "s", "CS-OS", frozenset(ALL_PERMS))

    def _study(self) -> StudyLedgerService:
        return StudyLedgerService(self.svc)

    def _config(self, **overrides: Any) -> ServerConfig:
        values: dict[str, Any] = {
            "owner": "u",
            "session": "s",
            "project": "CS-OS",
            "permissions": ALL_PERMS,
            "read_only": False,
            "now": NOW,
            "enable_study": False,
            "course": None,
        }
        values.update(overrides)
        access = bind_access(
            owner=values["owner"],
            session=values["session"],
            project=values["project"],
            permissions=tuple(values["permissions"]),
            read_only=bool(values["read_only"]),
        )
        return ServerConfig(
            db=self.db,
            access=access,
            read_only=bool(values["read_only"]),
            max_message_bytes=1024 * 1024,
            now=float(values["now"]) if values["now"] is not None else None,
            enable_study=bool(values["enable_study"]),
            course=values["course"],
        )

    def _serve(self, stdin_bytes: bytes, **overrides: Any) -> tuple[int, bytes, McpMemoryServer]:
        server = McpMemoryServer(self._config(**overrides))
        stdout = BytesIO()
        code = server.serve(BytesIO(stdin_bytes), stdout)
        return code, stdout.getvalue(), server

    def _handshake(self) -> list[dict[str, Any]]:
        return [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ]

    def _call(self, tool: str, arguments: dict[str, Any] | None = None, **overrides: Any) -> dict[str, Any]:
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments or {}},
            }
        ]
        code, raw, _server = self._serve(_ndjson(messages), **overrides)
        self.assertEqual(code, 0)
        responses = _parse_ndjson(raw)
        return responses[1]

    def _seed_secret_card(self) -> str:
        study = self._study()
        captured = study.capture_note(
            self.acc,
            question="What is a page fault?",
            raw_transcript="page fault transcript",
            source_key="pf-1",
            summary="操作系统缺页中断后按页表调页",
            canonical_key="page-fault",
            reflection=SECRET,
            now=NOW,
        )
        glossary = StudyGlossary(study.sidecar_path)
        glossary.upsert_term(
            "u",
            "CS-OS",
            "page-fault",
            "缺页中断",
            aliases=["page fault"],
            definition_hint="先查页表再决定是否调页",
            now=NOW,
        )
        return str(captured["memory_id"])

    def _make_confirmed(
        self,
        access: Access,
        key: str,
        summary: str,
        *,
        now: float = NOW,
    ) -> str:
        point = self.svc.record_point(access, key, summary, source_key=key, now=now)
        admission = self.svc.consolidate(
            access,
            point,
            Draft(summary, key, scope="project"),
            admission_score=1,
            now=now,
        )
        self.assertEqual(admission.status, "created", admission)
        assert admission.memory_id is not None
        hit = self.svc.get_memory(access, admission.memory_id, now=now)
        assert hit is not None
        self.svc.confirm_memory(
            access,
            admission.memory_id,
            hit.version,
            include_summary=True,
            now=now,
        )
        return admission.memory_id

    def test_sanitize_strips_reflection_and_locked_values(self) -> None:
        dirty = {
            "summary": "visible",
            "reflection": SECRET,
            "nested": {"reflection_permission": "memory:read_pinned", "ok": 1},
            "correction_logs": [
                {
                    "field_name": "field:reflection",
                    "old_value": SECRET,
                    "new_value": SECRET,
                    "reason": "edit",
                },
                {
                    "key": "address",
                    "permission": "memory:confirm",
                    "value": "locked-address",
                },
            ],
        }
        clean = sanitize_study_payload(dirty)
        blob = json.dumps(clean, ensure_ascii=False)
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("locked-address", blob)
        self.assertNotIn('"reflection":', blob)
        self.assertEqual(clean["summary"], "visible")
        self.assertEqual(clean["nested"], {"ok": 1})
        self.assertEqual(clean["correction_logs"][0]["old_value"], "[redacted]")
        self.assertEqual(clean["correction_logs"][1]["value"], "[redacted]")

    def test_study_disabled_hides_tools_and_resources(self) -> None:
        messages = self._handshake() + [
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "study_record", "arguments": {"question": "q"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "resources/read",
                "params": {"uri": "study://due"},
            },
        ]
        code, raw, _server = self._serve(_ndjson(messages), enable_study=False)
        self.assertEqual(code, 0)
        responses = _parse_ndjson(raw)
        names = [tool["name"] for tool in responses[1]["result"]["tools"]]
        self.assertIn("memory_record", names)
        self.assertTrue(all(not name.startswith("study_") for name in names))
        uris = [item["uri"] for item in responses[2]["result"]["resources"]]
        self.assertIn("memory://stats", uris)
        self.assertTrue(all(not uri.startswith("study://") for uri in uris))
        self.assertEqual(responses[3]["error"]["code"], -32602)
        self.assertEqual(responses[4]["error"]["code"], -32602)
        sidecar = Path(self.db).with_name("memory.study.db")
        self.assertFalse(sidecar.exists())

    def test_study_enabled_lists_tools_and_resources(self) -> None:
        messages = self._handshake() + [
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
        ]
        code, raw, _server = self._serve(
            _ndjson(messages),
            enable_study=True,
            course="CS-OS",
        )
        self.assertEqual(code, 0)
        responses = _parse_ndjson(raw)
        names = [tool["name"] for tool in responses[1]["result"]["tools"]]
        for required in STUDY_TOOLS:
            self.assertIn(required, names)
        self.assertIn("memory_record", names)
        uris = [item["uri"] for item in responses[2]["result"]["resources"]]
        for uri in STUDY_RESOURCES:
            self.assertIn(uri, uris)

    def test_end_to_end_record_due_hint_review_export_resources(self) -> None:
        recorded = self._call(
            "study_record",
            {
                "question": "What is a page fault?",
                "raw_transcript": "MMU raises page fault",
                "source_key": "pf-e2e",
                "summary": "缺页中断后内核按页表装入页面",
                "canonical_key": "page-fault",
                "key_concepts": ["缺页中断", "页表"],
            },
            enable_study=True,
            course="CS-OS",
            now=NOW,
        )
        self.assertFalse(recorded["result"]["isError"], recorded)
        payload = _tool_payload(recorded)
        memory_id = payload["memory_id"]
        version = payload["version"]
        self.assertEqual(payload["course_id"], "CS-OS")
        self.assertFalse(_contains_secret(payload))

        due_now = self._call("study_due", enable_study=True, course="CS-OS", now=NOW)
        self.assertEqual(_tool_payload(due_now)["count"], 0)

        due_later = self._call("study_due", enable_study=True, course="CS-OS", now=DUE_NOW)
        due_payload = _tool_payload(due_later)
        self.assertGreaterEqual(due_payload["count"], 1)
        self.assertTrue(any(item["memory_id"] == memory_id for item in due_payload["due_reviews"]))
        self.assertFalse(_contains_secret(due_payload))

        quiz = _tool_payload(
            self._call(
                "study_quiz",
                {"memory_id": memory_id},
                enable_study=True,
                course="CS-OS",
                now=DUE_NOW,
            )
        )
        self.assertTrue(quiz["found"])
        self.assertEqual(quiz["version"], version)
        self.assertTrue(quiz["answer_hidden"])
        self.assertNotIn("缺页中断后内核按页表装入页面", json.dumps(quiz, ensure_ascii=False))

        hint = _tool_payload(
            self._call(
                "study_hint",
                {"memory_id": memory_id, "hint_level": 2},
                enable_study=True,
                course="CS-OS",
                now=DUE_NOW,
            )
        )
        self.assertEqual(hint["hint_level"], 2)
        self.assertTrue(hint["hint_text"])
        self.assertTrue(hint["answer_hidden"])

        messages = self._handshake() + [
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "study://courses"}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "study://due"}},
            {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "study://glossary"}},
        ]
        code, raw, _server = self._serve(
            _ndjson(messages),
            enable_study=True,
            course="CS-OS",
            now=DUE_NOW,
        )
        self.assertEqual(code, 0)
        responses = _parse_ndjson(raw)
        courses = json.loads(responses[1]["result"]["contents"][0]["text"])
        due = json.loads(responses[2]["result"]["contents"][0]["text"])
        glossary = json.loads(responses[3]["result"]["contents"][0]["text"])
        self.assertIn("CS-OS", courses["courses"])
        self.assertGreaterEqual(due["count"], 1)
        self.assertIn("terms", glossary)
        for payload in (courses, due, glossary):
            self.assertFalse(_contains_secret(payload))

        stale = self._call(
            "study_review",
            {
                "memory_id": memory_id,
                "response_text": "缺页中断 页表",
                "version": version + 1,
            },
            enable_study=True,
            course="CS-OS",
            now=DUE_NOW,
        )
        self.assertTrue(stale["result"]["isError"])
        self.assertIn("version", _tool_payload(stale)["error"].lower())

        review = _tool_payload(
            self._call(
                "study_review",
                {
                    "memory_id": memory_id,
                    "response_text": "缺页中断 页表",
                    "version": version,
                },
                enable_study=True,
                course="CS-OS",
                now=DUE_NOW,
            )
        )
        self.assertTrue(review["passed"])
        self.assertEqual(review["version"], version)

        exported = _tool_payload(
            self._call(
                "study_export_markdown",
                {"permanent_only": False},
                enable_study=True,
                course="CS-OS",
                now=DUE_NOW,
            )
        )
        self.assertIn("缺页中断后内核按页表装入页面", exported["markdown"])
        self.assertNotIn(SECRET, exported["markdown"])
        self.assertFalse(_contains_secret(exported))

    def test_adversarial_privacy_never_returns_reflection(self) -> None:
        memory_id = self._seed_secret_card()
        calls = [
            ("study_due", {}),
            ("study_quiz", {"memory_id": memory_id}),
            ("study_hint", {"memory_id": memory_id, "hint_level": 3}),
            ("study_export_markdown", {}),
            ("study_glossary", {}),
            ("study_courses", {}),
            ("study_verify_claim", {"claim": "操作系统缺页中断后按页表调页"}),
            (
                "study_review",
                {
                    "memory_id": memory_id,
                    "response_text": "操作系统缺页中断后按页表调页",
                    "version": 1,
                },
            ),
        ]
        for name, arguments in calls:
            response = self._call(
                name,
                arguments,
                enable_study=True,
                course="CS-OS",
                now=DUE_NOW,
            )
            blob = json.dumps(response, ensure_ascii=False)
            self.assertNotIn(SECRET, blob, name)
            self.assertNotIn('"reflection"', blob, name)

        messages = self._handshake() + [
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": uri}}
            for uri in STUDY_RESOURCES
        ]
        # handshake uses id 1; rewrite resource ids after handshake
        messages = self._handshake() + [
            {"jsonrpc": "2.0", "id": index + 2, "method": "resources/read", "params": {"uri": uri}}
            for index, uri in enumerate(STUDY_RESOURCES)
        ]
        code, raw, _server = self._serve(
            _ndjson(messages),
            enable_study=True,
            course="CS-OS",
            now=DUE_NOW,
        )
        self.assertEqual(code, 0)
        text = raw.decode("utf-8")
        self.assertNotIn(SECRET, text)
        self.assertNotIn('"reflection"', text)

        rejected = self._call(
            "study_record",
            {
                "question": "q",
                "answer": "a",
                "source_key": "priv",
                "summary": "s",
                "canonical_key": "ck",
                "reflection": SECRET,
            },
            enable_study=True,
            course="CS-OS",
        )
        self.assertTrue(rejected["result"]["isError"])
        self.assertEqual(_tool_payload(rejected)["type"], "PermissionError")
        self.assertNotIn(SECRET, json.dumps(rejected, ensure_ascii=False))

        locked_field = self._call(
            "study_record",
            {
                "question": "q2",
                "answer": "a2",
                "source_key": "priv2",
                "summary": "s2",
                "canonical_key": "ck2",
                "fields": {"reflection": SECRET},
            },
            enable_study=True,
            course="CS-OS",
        )
        self.assertTrue(locked_field["result"]["isError"])
        self.assertNotIn(SECRET, json.dumps(locked_field, ensure_ascii=False))

    def test_access_course_and_clock_escalation_rejected(self) -> None:
        memory_id = self._seed_secret_card()
        for arguments in (
            {"owner": "other"},
            {"permissions": ["memory:confirm"]},
            {"now": 1},
            {"course": "CS-NET"},
            {"course_id": "CS-NET"},
            {"project": "CS-NET"},
        ):
            response = self._call(
                "study_due",
                arguments,
                enable_study=True,
                course="CS-OS",
                now=DUE_NOW,
            )
            self.assertTrue(response["result"]["isError"], arguments)
            self.assertEqual(_tool_payload(response)["type"], "PermissionError")

        other = self._call(
            "study_quiz",
            {"memory_id": memory_id, "owner": "intruder"},
            enable_study=True,
            course="CS-OS",
            now=DUE_NOW,
        )
        self.assertTrue(other["result"]["isError"])

        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "study://due", "owner": "other", "now": 1},
            }
        ]
        code, raw, _server = self._serve(
            _ndjson(messages),
            enable_study=True,
            course="CS-OS",
            now=DUE_NOW,
        )
        self.assertEqual(code, 0)
        error = _parse_ndjson(raw)[1]["error"]
        self.assertEqual(error["code"], -32602)

        hidden = self._call(
            "study_quiz",
            {"memory_id": memory_id},
            enable_study=True,
            course="CS-NET",
            project="CS-NET",
            now=DUE_NOW,
        )
        self.assertFalse(_tool_payload(hidden).get("found", True))

    def test_read_only_rejects_study_writes(self) -> None:
        response = self._call(
            "study_record",
            {
                "question": "q",
                "answer": "a",
                "source_key": "ro",
                "summary": "s",
                "canonical_key": "ck",
            },
            enable_study=True,
            course="CS-OS",
            read_only=True,
        )
        self.assertTrue(response["result"]["isError"])
        self.assertEqual(_tool_payload(response)["type"], "PermissionError")

    def test_study_details_reject_non_finite_expires_at(self) -> None:
        import math
        from layered_memory.mcp_study import _details_from_fields

        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                _details_from_fields([{"key": "k", "value": "v", "expires_at": bad}])

    def test_course_requires_enable_study_and_matches_project(self) -> None:
        parser = build_parser()
        ns = parser.parse_args(
            ["--db", self.db, "--owner", "u", "--session", "s", "--course", "CS-OS"]
        )
        with self.assertRaises(ValueError):
            config_from_args(ns)
        ns = parser.parse_args(
            [
                "--db",
                self.db,
                "--owner",
                "u",
                "--session",
                "s",
                "--project",
                "CS-NET",
                "--enable-study",
                "--course",
                "CS-OS",
            ]
        )
        with self.assertRaises(ValueError):
            config_from_args(ns)
        ns = parser.parse_args(
            [
                "--db",
                self.db,
                "--owner",
                "u",
                "--session",
                "s",
                "--enable-study",
                "--course",
                "CS-OS",
            ]
        )
        config = config_from_args(ns)
        self.assertTrue(config.enable_study)
        self.assertEqual(config.course, "CS-OS")
        self.assertEqual(config.access.project, "CS-OS")

    def test_study_verify_claim_verdicts_for_claim_and_text(self) -> None:
        course_access = Access("u", "s", "CS-OS", frozenset(ALL_PERMS))
        self._make_confirmed(course_access, "meal", "lunch special is pork rice")
        self._make_confirmed(course_access, "flag", "feature flag is enabled")
        self._make_confirmed(course_access, "feat", "该功能已经启用")

        supported = _tool_payload(
            self._call(
                "study_verify_claim",
                {"claim": "lunch special is pork rice", "limit": 5},
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
        )
        self.assertEqual(supported["verdict"], "supported")
        self.assertEqual(supported["course_id"], "CS-OS")
        self.assertTrue(supported["read_only"])
        self.assertTrue(supported["citations"])

        contradicted = _tool_payload(
            self._call(
                "study_verify_claim",
                {"claim": "feature flag is disabled"},
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
        )
        self.assertEqual(contradicted["verdict"], "contradicted")

        unverified = _tool_payload(
            self._call(
                "study_verify_claim",
                {"claim": "quantum bananas orbit pluto"},
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
        )
        self.assertEqual(unverified["verdict"], "ungrounded")
        self.assertEqual(unverified["citations"], [])

        english_text = _tool_payload(
            self._call(
                "study_verify_claim",
                {"text": "lunch special is pork rice. quantum bananas orbit pluto."},
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
        )
        self.assertEqual(english_text["summary"]["total"], 2)
        self.assertEqual(english_text["claims"][0]["verdict"], "supported")
        self.assertEqual(english_text["claims"][1]["verdict"], "ungrounded")

        cjk_text = _tool_payload(
            self._call(
                "study_verify_claim",
                {"text": "该功能已经启用。该功能已经禁止。"},
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
        )
        self.assertEqual(cjk_text["summary"]["total"], 2)
        self.assertEqual(cjk_text["claims"][0]["verdict"], "supported")
        self.assertEqual(cjk_text["claims"][1]["verdict"], "contradicted")

        read_only = self._call(
            "study_verify_claim",
            {"claim": "lunch special is pork rice"},
            enable_study=True,
            course="CS-OS",
            now=NOW,
            read_only=True,
        )
        self.assertFalse(read_only["result"]["isError"], read_only)
        self.assertEqual(_tool_payload(read_only)["verdict"], "supported")

    def test_study_verify_claim_course_isolation(self) -> None:
        os_access = Access("u", "s", "CS-OS", frozenset(ALL_PERMS))
        net_access = Access("u", "s", "CS-NET", frozenset(ALL_PERMS))
        os_id = self._make_confirmed(os_access, "os-meal", "lunch special is pork rice")
        net_id = self._make_confirmed(
            net_access,
            "net-mask",
            "subnet mask isolates the CS-NET lab network",
        )

        isolated = _tool_payload(
            self._call(
                "study_verify_claim",
                {"claim": "subnet mask isolates the CS-NET lab network"},
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
        )
        blob = json.dumps(isolated, ensure_ascii=False)
        self.assertEqual(isolated["verdict"], "ungrounded")
        self.assertEqual(isolated["citations"], [])
        self.assertNotIn(net_id, blob)

        visible = _tool_payload(
            self._call(
                "study_verify_claim",
                {"claim": "lunch special is pork rice"},
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
        )
        self.assertEqual(visible["verdict"], "supported")
        self.assertEqual(visible["citations"][0]["memory_id"], os_id)

        other_course = _tool_payload(
            self._call(
                "study_verify_claim",
                {"claim": "subnet mask isolates the CS-NET lab network"},
                enable_study=True,
                course="CS-NET",
                project="CS-NET",
                now=NOW,
            )
        )
        self.assertEqual(other_course["verdict"], "supported")
        self.assertEqual(other_course["citations"][0]["memory_id"], net_id)

    def test_study_verify_claim_redacts_reflection(self) -> None:
        memory_id = self._seed_secret_card()
        hit = self.svc.get_memory(self.acc, memory_id, now=NOW)
        assert hit is not None
        self.svc.confirm_memory(
            self.acc,
            memory_id,
            hit.version,
            include_summary=True,
            now=NOW,
        )
        payload = _tool_payload(
            self._call(
                "study_verify_claim",
                {"claim": "操作系统缺页中断后按页表调页"},
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
        )
        blob = json.dumps(payload, ensure_ascii=False)
        self.assertEqual(payload["verdict"], "supported")
        self.assertNotIn(SECRET, blob)
        self.assertNotIn('"reflection"', blob)
        self.assertFalse(_contains_secret(payload))

        text_payload = _tool_payload(
            self._call(
                "study_verify_claim",
                {"text": "操作系统缺页中断后按页表调页。"},
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
        )
        self.assertFalse(_contains_secret(text_payload))
        self.assertNotIn(SECRET, json.dumps(text_payload, ensure_ascii=False))

    def test_study_verify_claim_validation_errors(self) -> None:
        cases = (
            {},
            {"claim": "lunch special is pork rice", "text": "lunch special is pork rice"},
            {"claim": "lunch special is pork rice", "unknown_flag": True},
            {"claim": "lunch special is pork rice", "reflection": SECRET},
            {"claim": "lunch special is pork rice", "owner": "intruder"},
            {"claim": "lunch special is pork rice", "course": "CS-NET"},
            {"claim": "lunch special is pork rice", "limit": 0},
            {"claim": "lunch special is pork rice", "limit": 21},
            {"claim": "lunch special is pork rice", "limit": True},
            {"claim": "lunch special is pork rice", "limit": 1.5},
            {"claim": "   "},
            {"text": ""},
        )
        for arguments in cases:
            response = self._call(
                "study_verify_claim",
                arguments,
                enable_study=True,
                course="CS-OS",
                now=NOW,
            )
            self.assertTrue(response["result"]["isError"], arguments)
            payload = _tool_payload(response)
            self.assertIn(payload["type"], {"ValueError", "PermissionError"}, arguments)
            self.assertNotIn(SECRET, json.dumps(response, ensure_ascii=False))


class McpClientConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-mcp-cfg-")
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / "memory.db")

    def _ns(self, *extra: str) -> Any:
        parser = build_parser()
        return parser.parse_args(
            [
                "--db",
                self.db,
                "--owner",
                "student",
                "--session",
                "Lec08",
                "--project",
                "CS-OS",
                "--enable-study",
                "--course",
                "CS-OS",
                "--read-only",
                "--now",
                str(NOW),
                *extra,
            ]
        )

    def test_render_every_supported_client(self) -> None:
        ns = self._ns()
        resolved = portable_db_path(self.db)
        self.assertTrue(os.path.isabs(resolved))
        for client in CLIENT_CONFIG_CHOICES:
            text = render_client_config(client, ns)
            if client == "codex":
                parsed = _parse_codex_toml(text)
                entry = parsed["mcp_servers"]["layered-memory"]
            elif client == "generic":
                parsed = json.loads(text)
                self.assertEqual(parsed["name"], "layered-memory")
                entry = parsed
            else:
                parsed = json.loads(text)
                entry = parsed["mcpServers"]["layered-memory"]
            self.assertEqual(entry["command"], "layered-memory-mcp")
            args = entry["args"]
            self.assertEqual(args[args.index("--db") + 1], resolved)
            self.assertIn("--owner", args)
            self.assertIn("student", args)
            self.assertIn("--enable-study", args)
            self.assertIn("--course", args)
            self.assertIn("CS-OS", args)
            self.assertIn("--read-only", args)
            self.assertIn("--now", args)

    def test_windows_path_toml_and_json_escape(self) -> None:
        windows = r"C:\Users\me\layered memory\memory.db"
        from layered_memory.mcp_stdio import _toml_string

        encoded = _toml_string(windows)
        self.assertTrue(encoded.startswith('"') and encoded.endswith('"'))
        self.assertIn("\\\\", encoded)
        json_blob = json.dumps({"db": windows})
        self.assertEqual(json.loads(json_blob)["db"], windows)

    def test_print_client_config_subprocess_exits_zero(self) -> None:
        for client in CLIENT_CONFIG_CHOICES:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "layered_memory.mcp_stdio",
                    "--db",
                    self.db,
                    "--owner",
                    "u",
                    "--session",
                    "s",
                    "--enable-study",
                    "--course",
                    "CS-OS",
                    "--print-client-config",
                    client,
                ],
                capture_output=True,
                cwd=str(ROOT),
                env=_env(),
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            self.assertEqual(proc.stderr, b"")
            stdout = proc.stdout.decode("utf-8")
            self.assertNotIn("Traceback", stdout)
            if client == "codex":
                parsed = _parse_codex_toml(stdout)
                args = parsed["mcp_servers"]["layered-memory"]["args"]
            elif client == "generic":
                parsed = json.loads(stdout)
                args = parsed["args"]
            else:
                parsed = json.loads(stdout)
                args = parsed["mcpServers"]["layered-memory"]["args"]
            self.assertIn("--enable-study", args)
            self.assertIn("--course", args)
            self.assertFalse(Path(self.db).exists())


class McpStudySubprocessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-mcp-study-proc-")
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / "memory.db")

    def _run(self, stdin_bytes: bytes, *extra: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "layered_memory.mcp_stdio",
                "--db",
                self.db,
                "--owner",
                "u",
                "--session",
                "s",
                "--now",
                str(NOW),
                *extra,
            ],
            input=stdin_bytes,
            capture_output=True,
            cwd=str(ROOT),
            env=_env(),
            timeout=30,
            check=False,
        )

    def test_subprocess_study_off_and_on(self) -> None:
        handshake = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "t", "version": "0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
        ]
        off = self._run(_ndjson(handshake), "--project", "CS-OS")
        self.assertEqual(off.returncode, 0, off.stderr.decode("utf-8", "replace"))
        off_responses = _parse_ndjson(off.stdout)
        off_tools = [tool["name"] for tool in off_responses[1]["result"]["tools"]]
        self.assertTrue(all(not name.startswith("study_") for name in off_tools))

        on = self._run(
            _ndjson(
                handshake
                + [
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "study_record",
                            "arguments": {
                                "question": "What is DNS?",
                                "answer": "DNS maps names",
                                "source_key": "dns-1",
                                "summary": "DNS 把域名解析为地址",
                                "canonical_key": "dns",
                                "key_concepts": ["DNS", "域名"],
                            },
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "resources/read",
                        "params": {"uri": "study://courses"},
                    },
                ]
            ),
            "--enable-study",
            "--course",
            "CS-NET",
        )
        self.assertEqual(on.returncode, 0, on.stderr.decode("utf-8", "replace"))
        self.assertNotIn(b"Traceback", on.stdout + on.stderr)
        responses = _parse_ndjson(on.stdout)
        names = [tool["name"] for tool in responses[1]["result"]["tools"]]
        self.assertIn("study_record", names)
        recorded = _tool_payload(responses[3])
        self.assertEqual(recorded["course_id"], "CS-NET")
        courses = json.loads(responses[4]["result"]["contents"][0]["text"])
        self.assertIn("CS-NET", courses["courses"])
        self.assertNotIn(SECRET, on.stdout.decode("utf-8"))

    def test_help_lists_study_and_client_config_flags(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "layered_memory.mcp_stdio", "--help"],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
            env=_env(),
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--enable-study", proc.stdout)
        self.assertIn("--course", proc.stdout)
        self.assertIn("--print-client-config", proc.stdout)


if __name__ == "__main__":
    unittest.main()
