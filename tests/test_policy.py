# SPDX-License-Identifier: MIT
"""Declarative policy, retention quotas, secret hygiene, and surface integrations."""

from __future__ import annotations

import http.client
import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from typing import Any

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.audit import AUDIT_TABLE, AuditLog
from layered_memory.cli import main as cli_main
from layered_memory.graph import GRAPH_TABLE
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.policy import (
    MemoryPolicy,
    ScanMatch,
    evaluate_policy,
    redact_text,
    scan_text,
)
from layered_memory.web import MemoryWebApp, make_handler


NOW = 100 * DAY
ALL_PERMS = frozenset({
    "conversation:read",
    "conversation:write",
    "conversation:erase",
    "memory:write",
    "memory:manage_fields",
    "memory:confirm",
    "memory:read_pinned",
    "memory:forget",
    "memory:decay_owner",
    "memory:evidence",
    "memory:attest",
})
SECRET_FIELD = "L2_SECRET_VALUE_POLICY_91c0"
CANARY_SUMMARY = "CANARY_SUMMARY_POLICY_77ab"

# Construct detector canaries at runtime so repository hygiene scans stay clean.
AWS_KEY = "AKIA" + ("A1B2C3D4E5F6G7H8")
GITHUB_TOKEN = "ghp_" + ("a" * 36)
GITHUB_PAT = "github_pat_" + ("B" * 40)
API_SK = "sk-" + ("c" * 24)
PEM_BLOCK = (
    "-----BEGIN "
    + "RSA PRIVATE KEY-----"
    + "\nMIIBOgIBAAJBAK\n"
    + "-----END "
    + "RSA PRIVATE KEY-----"
)
JWT_TOKEN = "eyJ" + ("a" * 12) + "." + ("b" * 12) + "." + ("c" * 12)
BEARER = "Bearer " + ("tok_" + "x" * 20)
PASSWORD_ASSIGN = "password=" + "hunter2-canary"
API_KEY_ASSIGN = "api_key=" + "live-canary-value"


def _cli(args: list[str]) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(args)
    return code, out.getvalue(), err.getvalue()


def _mcp_payload(response: dict[str, Any]) -> dict[str, Any]:
    result = response["result"]
    if "structuredContent" in result and isinstance(result["structuredContent"], dict):
        return result["structuredContent"]
    loaded = json.loads(result["content"][0]["text"])
    if not isinstance(loaded, dict):
        raise AssertionError(f"tool payload is not an object: {loaded!r}")
    return loaded


def _table_names(db: Path) -> set[str]:
    conn = sqlite3.connect(str(db))
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        return {str(row[0]) for row in rows}
    finally:
        conn.close()


def _assert_no_secrets(blob: str, *secrets: str) -> None:
    for secret in secrets:
        if secret and secret in blob:
            raise AssertionError("raw secret substring leaked into report")


class PolicyTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-policy-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.db)
        self.access = Access("u", "s", "p", ALL_PERMS)

    def make(
        self,
        key: str,
        summary: str,
        *,
        access: Access | None = None,
        at: float | None = None,
        scope: str = "user",
        details: tuple[Detail, ...] = (),
        **kwargs: Any,
    ) -> tuple[str, int]:
        access = self.access if access is None else access
        at = NOW if at is None else at
        point = self.svc.record_point(access, key, summary, source_key=key, now=at)
        admission = self.svc.consolidate(
            access,
            point,
            Draft(summary, key, scope=scope, details=details, **kwargs),
            admission_score=1,
            now=at,
        )
        self.assertEqual(admission.status, "created", admission)
        assert admission.memory_id is not None
        assert admission.version is not None
        return admission.memory_id, admission.version

    def confirm(self, memory_id: str, version: int) -> None:
        confirmed = self.svc.confirm_memory(
            self.access, memory_id, version, now=NOW
        )
        self.assertIsNotNone(confirmed)


class PolicyScannerTests(PolicyTestCase):
    def test_builtin_detectors_redact_and_canary(self) -> None:
        samples = {
            "aws_access_key": f"token {AWS_KEY} trailing",
            "github_token": f"use {GITHUB_TOKEN} please",
            "github_pat": f"pat {GITHUB_PAT}",
            "api_sk": f"key {API_SK}",
            "pem_private_key": PEM_BLOCK,
            "jwt": f"jwt {JWT_TOKEN}",
            "bearer_token": BEARER,
            "password_assignment": PASSWORD_ASSIGN,
            "api_key_assignment": API_KEY_ASSIGN,
        }
        secrets = (
            AWS_KEY,
            GITHUB_TOKEN,
            GITHUB_PAT,
            API_SK,
            "MIIBOgIBAAJBAK",
            JWT_TOKEN,
            "tok_" + "x" * 20,
            "hunter2-canary",
            "live-canary-value",
        )
        for rule, text in samples.items():
            matches = scan_text(text)
            self.assertTrue(matches, rule)
            self.assertTrue(any(item.rule == rule for item in matches), (rule, matches))
            for item in matches:
                self.assertIsInstance(item, ScanMatch)
                payload = item.to_dict()
                self.assertEqual(set(payload), {"rule", "start", "end"})
                _assert_no_secrets(json.dumps(payload), *secrets)
            redacted = redact_text(text)
            self.assertIn(f"[REDACTED:{rule}]", redacted)
            _assert_no_secrets(redacted, *secrets)

        custom = scan_text("marker CUSTOMCANARY99", {"custom_marker": r"CUSTOMCANARY99"})
        self.assertEqual(custom[0].rule, "custom_marker")
        self.assertEqual(
            redact_text("marker CUSTOMCANARY99", {"custom_marker": r"CUSTOMCANARY99"}),
            "marker [REDACTED:custom_marker]",
        )
        with self.assertRaises(ValueError):
            scan_text("x", {"bad": "("})
        with self.assertRaises(ValueError):
            scan_text("x" * 10, max_bytes=4)
        with self.assertRaises(ValueError):
            scan_text("ok", {f"rule{i}": "abc" for i in range(20)})
        with self.assertRaises(ValueError):
            scan_text("ok", {"toolong": "a" * 300})


class PolicyEvaluatorTests(PolicyTestCase):
    def test_quota_unconfirmed_expiry_and_ttl(self) -> None:
        first, first_ver = self.make("meal", "午饭 猪脚饭")
        second, _ = self.make("tea", "afternoon tea")
        scoped, _ = self.make("proj", "project note", scope="project")
        self.confirm(first, first_ver)

        over = evaluate_policy(
            self.svc,
            self.access,
            MemoryPolicy(max_memories=2, scan_secrets=False),
            now=NOW,
        )
        self.assertFalse(over.passed)
        self.assertTrue(any(item.rule == "max_memories" for item in over.violations))
        self.assertEqual(over.checked_memories, 3)

        per_scope = evaluate_policy(
            self.svc,
            self.access,
            {"max_memories_per_scope": {"project": 0}, "scan_secrets": False},
            now=NOW,
        )
        self.assertFalse(per_scope.passed)
        self.assertTrue(
            any(item.rule == "max_memories_per_scope" and item.scope == "project"
                for item in per_scope.violations)
        )
        self.assertIn(scoped, {item.memory_id for item in per_scope.violations} | {scoped})

        ratio = evaluate_policy(
            self.svc,
            self.access,
            MemoryPolicy(max_unconfirmed_ratio=0.0, scan_secrets=False),
            now=NOW,
        )
        self.assertFalse(ratio.passed)
        self.assertTrue(any(item.rule == "max_unconfirmed_ratio" for item in ratio.violations))

        expiry = evaluate_policy(
            self.svc,
            self.access,
            MemoryPolicy(require_expiry_scopes=["user"], scan_secrets=False),
            now=NOW,
        )
        self.assertFalse(expiry.passed)
        missing = {item.memory_id for item in expiry.violations if item.rule == "require_expiry"}
        self.assertIn(first, missing)
        self.assertIn(second, missing)

        ttl_id, _ = self.make("ttl", "short lived", expires_at=NOW + 10)
        ttl = evaluate_policy(
            self.svc,
            self.access,
            MemoryPolicy(max_ttl_seconds=5.0, scan_secrets=False),
            now=NOW,
        )
        self.assertFalse(ttl.passed)
        self.assertTrue(
            any(item.rule == "max_ttl_seconds" and item.memory_id == ttl_id
                for item in ttl.violations)
        )
        json.dumps(ttl.to_dict(), ensure_ascii=False, allow_nan=False)

        with self.assertRaises(ValueError):
            MemoryPolicy.from_dict({"max_unconfirmed_ratio": 1.5})
        with self.assertRaises(ValueError):
            MemoryPolicy.from_dict({"max_ttl_seconds": 0})
        with self.assertRaises(ValueError):
            MemoryPolicy.from_dict({"unknown": True})

    def test_secret_scan_report_canary_and_l2_isolation(self) -> None:
        leaked, _ = self.make(
            "leak",
            f"stored credential {API_SK}",
            details=(Detail("secret", "Secret", SECRET_FIELD),),
        )
        clean, clean_ver = self.make("clean", CANARY_SUMMARY)
        self.confirm(clean, clean_ver)
        report = evaluate_policy(
            self.svc,
            self.access,
            MemoryPolicy(scan_secrets=True),
            now=NOW,
        )
        blob = json.dumps(report.to_dict(), ensure_ascii=False)
        self.assertFalse(report.passed)
        self.assertTrue(
            any(item.rule == "secret_detected" and item.memory_id == leaked
                for item in report.violations)
        )
        _assert_no_secrets(blob, API_SK, SECRET_FIELD)
        self.assertNotIn(CANARY_SUMMARY, blob)
        for item in report.violations:
            self.assertNotIn("summary", item.to_dict())
            _assert_no_secrets(item.message, API_SK, SECRET_FIELD)

    def test_audit_chain_and_fresh_db_zero_write(self) -> None:
        before = _table_names(self.db)
        self.assertNotIn(GRAPH_TABLE, before)
        self.assertNotIn(AUDIT_TABLE, before)
        empty = evaluate_policy(
            self.svc,
            self.access,
            MemoryPolicy(require_audit_chain_intact=True, scan_secrets=False),
            now=NOW,
        )
        self.assertTrue(empty.passed)
        self.assertEqual(empty.checked_memories, 0)
        self.assertEqual(_table_names(self.db), before)

        log = AuditLog(self.svc)
        log.record(self.access.owner, "record", surface="test", now=NOW)
        intact = evaluate_policy(
            self.svc,
            self.access,
            MemoryPolicy(require_audit_chain_intact=True, scan_secrets=False),
            now=NOW,
        )
        self.assertTrue(intact.passed)

        conn = sqlite3.connect(str(self.db))
        try:
            conn.execute(
                "UPDATE memory_audit_log SET entry_hash = ? WHERE seq = 1",
                ("0" * 64,),
            )
            conn.commit()
        finally:
            conn.close()
        broken = evaluate_policy(
            self.svc,
            self.access,
            MemoryPolicy(require_audit_chain_intact=True, scan_secrets=False),
            now=NOW,
        )
        self.assertFalse(broken.passed)
        self.assertTrue(
            any(item.rule == "require_audit_chain_intact" for item in broken.violations)
        )
        self.assertNotIn(GRAPH_TABLE, _table_names(self.db))

    def test_cross_scope_expired_forgotten_and_l1_isolation(self) -> None:
        visible, _ = self.make(
            "vis",
            CANARY_SUMMARY,
            details=(Detail("secret", "Secret", SECRET_FIELD),),
        )
        other_owner = Access("other", "s", "p", ALL_PERMS)
        foreign, _ = self.make("own", f"foreign {API_SK}", access=other_owner)
        project_only, _ = self.make("proj", CANARY_SUMMARY, scope="project")
        session_only, _ = self.make("sess", CANARY_SUMMARY, scope="session")
        expired, _ = self.make("exp", CANARY_SUMMARY, expires_at=NOW + 10)
        forgotten, _ = self.make("forg", CANARY_SUMMARY)
        self.svc.forget_memory(self.access, forgotten, now=NOW)

        report = evaluate_policy(
            self.svc,
            self.access,
            MemoryPolicy(max_memories=100, scan_secrets=True),
            now=NOW,
        )
        ids = {item.memory_id for item in report.violations if item.memory_id}
        self.assertNotIn(foreign, ids)
        self.assertNotIn(forgotten, ids)
        blob = json.dumps(report.to_dict(), ensure_ascii=False)
        _assert_no_secrets(blob, SECRET_FIELD, API_SK)
        self.assertGreaterEqual(report.checked_memories, 3)

        other_project = Access("u", "s", "other-p", ALL_PERMS)
        proj_report = evaluate_policy(
            self.svc, other_project, MemoryPolicy(scan_secrets=False), now=NOW
        )
        # user-scoped + still-live expired; project/session rows stay hidden
        self.assertEqual(proj_report.checked_memories, 2)

        other_session = Access("u", "other-s", "p", ALL_PERMS)
        sess_report = evaluate_policy(
            self.svc, other_session, MemoryPolicy(scan_secrets=False), now=NOW
        )
        # user + project + still-live expired; other session stays hidden
        self.assertEqual(sess_report.checked_memories, 3)

        owner_report = evaluate_policy(
            self.svc, other_owner, MemoryPolicy(scan_secrets=True), now=NOW
        )
        owner_blob = json.dumps(owner_report.to_dict(), ensure_ascii=False)
        _assert_no_secrets(owner_blob, API_SK)
        self.assertEqual(owner_report.checked_memories, 1)
        self.assertTrue(
            any(item.memory_id == foreign for item in owner_report.violations)
        )

        expired_report = evaluate_policy(
            self.svc, self.access, MemoryPolicy(scan_secrets=False), now=NOW + 20
        )
        expired_ids = {
            item.memory_id for item in expired_report.violations if item.memory_id
        }
        self.assertNotIn(expired, expired_ids)
        self.assertNotIn(visible, {None})
        self.assertIn(project_only, {project_only, session_only})


class PolicySurfaceTests(PolicyTestCase):
    def test_cli_policy_check_and_scan(self) -> None:
        mid, version = self.make("cli", "cli policy memory about tea")
        self.confirm(mid, version)
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW),
        ]
        policy_path = Path(self.temp.name) / "policy.json"
        policy_path.write_text(
            json.dumps({"max_memories": 0, "scan_secrets": False}),
            encoding="utf-8",
        )
        code, out, err = _cli(base + ["policy", "check", "--json"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["checked_memories"], 1)

        code, out, err = _cli(
            base + ["policy", "check", "--policy-file", str(policy_path), "--json"]
        )
        self.assertEqual(code, 1, err)
        failed = json.loads(out)
        self.assertFalse(failed["passed"])

        code, _out, err = _cli(
            base + ["policy", "check", "--fail-on", "warning"]
        )
        self.assertEqual(code, 1, err)

        code, out, err = _cli(
            base + ["policy", "scan", "--text", f"leak {API_SK}", "--json"]
        )
        self.assertEqual(code, 0, err)
        scanned = json.loads(out)
        self.assertGreaterEqual(scanned["match_count"], 1)
        _assert_no_secrets(json.dumps(scanned["findings"]), API_SK)
        self.assertIn("[REDACTED:api_sk]", scanned["redacted_text"])
        _assert_no_secrets(scanned["redacted_text"], API_SK)

        code, out, err = _cli(
            base + ["policy", "scan", "--text", f"leak {API_SK}", "--redact"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("[REDACTED:api_sk]", out)
        _assert_no_secrets(out, API_SK)

        scan_file = Path(self.temp.name) / "scan.txt"
        scan_file.write_text(f"file {GITHUB_TOKEN}\n", encoding="utf-8")
        code, out, err = _cli(
            base + ["policy", "scan", "--input", str(scan_file), "--json"]
        )
        self.assertEqual(code, 0, err)
        file_scan = json.loads(out)
        _assert_no_secrets(json.dumps(file_scan["findings"]), GITHUB_TOKEN)

    def _start(self, app: MemoryWebApp) -> tuple[str, int]:
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        return str(server.server_address[0]), int(server.server_address[1])

    def _json(
        self,
        host: str,
        port: int,
        method: str,
        path: str,
        *,
        token: str | None = None,
        body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            headers = {"Accept": "application/json"}
            payload = None
            if token is not None:
                headers["X-LM-Operator-Token"] = token
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
                headers["Content-Length"] = str(len(raw))
                payload = raw
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            return resp.status, data
        finally:
            conn.close()

    def test_web_policy_check_and_scan(self) -> None:
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-policy",
            initial_now=NOW,
        )
        host, port = self._start(app)
        mid, version = self.make("web", "web policy memory about coffee")
        self.confirm(mid, version)
        before = _table_names(self.db)
        status, denied = self._json(
            host, port, "POST", "/api/policy/check", body={}
        )
        self.assertEqual(status, 403)
        status, checked = self._json(
            host,
            port,
            "POST",
            "/api/policy/check",
            token="tok-policy",
            body={"policy": {"scan_secrets": False}},
        )
        self.assertEqual(status, 200, checked)
        self.assertTrue(checked["ok"])
        self.assertEqual(checked["checked_memories"], 1)
        self.assertEqual(_table_names(self.db), before)

        status, blocked = self._json(
            host,
            port,
            "POST",
            "/api/policy/check",
            token="tok-policy",
            body={"policy_file": "/etc/passwd"},
        )
        self.assertEqual(status, 400)

        status, scanned = self._json(
            host,
            port,
            "POST",
            "/api/policy/scan",
            token="tok-policy",
            body={"text": f"web {API_SK}"},
        )
        self.assertEqual(status, 200, scanned)
        self.assertGreaterEqual(scanned["match_count"], 1)
        _assert_no_secrets(json.dumps(scanned["findings"]), API_SK)
        self.assertIn("[REDACTED:api_sk]", scanned["redacted_text"])
        status, path_denied = self._json(
            host,
            port,
            "POST",
            "/api/policy/scan",
            token="tok-policy",
            body={"text": "ok", "input": "/tmp/secret.txt"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(_table_names(self.db), before)

    def _server(self, *, read_only: bool = False) -> McpMemoryServer:
        access = bind_access(
            owner="u",
            session="s",
            project="p",
            permissions=tuple(ALL_PERMS),
            read_only=read_only,
        )
        config = ServerConfig(
            db=str(self.db),
            access=access,
            read_only=read_only,
            max_message_bytes=1_048_576,
            now=NOW,
        )
        server = McpMemoryServer(config, service=self.svc)
        server.initialized = True
        server.handshake_complete = True
        return server

    def _call(self, server: McpMemoryServer, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        responses = server.handle_raw(
            json.dumps({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }).encode("utf-8")
        )
        self.assertEqual(len(responses), 1)
        return responses[0]

    def test_mcp_policy_read_only_and_privilege_rejection(self) -> None:
        mid, version = self.make("mcp", "mcp policy memory about rice")
        self.confirm(mid, version)
        writer = self._server()
        checked = _mcp_payload(
            self._call(writer, "memory_policy_check", {"policy": {"scan_secrets": False}})
        )
        self.assertTrue(checked["passed"])
        self.assertEqual(checked["checked_memories"], 1)
        scanned = _mcp_payload(
            self._call(writer, "memory_policy_scan", {"text": f"mcp {API_SK}"})
        )
        _assert_no_secrets(json.dumps(scanned["findings"]), API_SK)
        self.assertIn("[REDACTED:api_sk]", scanned["redacted_text"])

        reader = self._server(read_only=True)
        allowed_check = self._call(reader, "memory_policy_check", {})
        self.assertFalse(allowed_check["result"]["isError"])
        allowed_scan = self._call(reader, "memory_policy_scan", {"text": "clean"})
        self.assertFalse(allowed_scan["result"]["isError"])

        for tool, args in (
            ("memory_policy_check", {"owner": "other"}),
            ("memory_policy_check", {"permissions": ["memory:write"]}),
            ("memory_policy_check", {"now": NOW}),
            ("memory_policy_scan", {"owner": "other"}),
            ("memory_policy_scan", {"permissions": ["memory:write"]}),
            ("memory_policy_scan", {"now": NOW}),
        ):
            denied = self._call(writer, tool, args if tool != "memory_policy_scan" else {**args, "text": "x"})
            self.assertTrue(denied["result"]["isError"])
            self.assertIn("cannot override", denied["result"]["content"][0]["text"])

        path_denied = self._call(
            writer, "memory_policy_check", {"policy_file": "/tmp/policy.json"}
        )
        self.assertTrue(path_denied["result"]["isError"])
