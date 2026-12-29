# SPDX-License-Identifier: MIT
"""Privacy-safe database doctor diagnostics: unit, CLI, Web, and MCP."""

from __future__ import annotations

import http.client
import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from io import BytesIO, StringIO
from pathlib import Path

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.cli import main as cli_main
from layered_memory.doctor import doctor_exit_code, run_doctor
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.web import MemoryWebApp, make_handler


NOW = 100 * DAY
CANARY_SUMMARY = "CANARY_SUMMARY_9f3a7c21"
CANARY_FIELD = "CANARY_FIELD_7c21b81e"
CANARY_BODY = "CANARY_BODY_POINT_44aa"
CANARY_REFLECT = "CANARY_REFLECT_b81e90dd"
CANARY_LOCKED = "CANARY_LOCKED_FIELD_11ee"
ALL_PERMS = (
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
)


def _dump(payload: object) -> str:
    return json.dumps(payload, ensure_ascii=False)


class DoctorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-doctor-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"

    def _seed(self, *, study: bool = False) -> MemoryService:
        svc = MemoryService(self.db)
        access = Access("u", "s", "p", frozenset(ALL_PERMS))
        point = svc.record_point(
            access, "meal", CANARY_BODY, source_key="meal", now=NOW
        )
        admission = svc.consolidate(
            access,
            point,
            Draft(
                CANARY_SUMMARY,
                "meal",
                details=(
                    Detail("address", "address", CANARY_FIELD),
                    Detail(
                        "secret",
                        "secret",
                        CANARY_LOCKED,
                        permission="memory:confirm",
                    ),
                ),
            ),
            admission_score=1,
            now=NOW,
        )
        self.assertIsNotNone(admission.memory_id)
        if study:
            ledger = StudyLedgerService(svc)
            ledger.capture_note(
                access,
                question="q-study",
                raw_transcript=CANARY_BODY,
                source_key="study-1",
                summary=CANARY_SUMMARY,
                canonical_key="study-1",
                reflection=CANARY_REFLECT,
                now=NOW,
            )
        return svc

    def _cli(self, args: list[str]) -> tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(args)
        return code, out.getvalue(), err.getvalue()

    def _assert_no_canaries(self, blob: str) -> None:
        for canary in (
            CANARY_SUMMARY,
            CANARY_FIELD,
            CANARY_BODY,
            CANARY_REFLECT,
            CANARY_LOCKED,
        ):
            self.assertNotIn(canary, blob)

    def test_healthy_db_ok(self) -> None:
        self._seed()
        before = self.db.read_bytes()
        report = run_doctor(self.db, now=NOW, owner="u", session="s", project="p")
        self.assertEqual(report.status, "ok")
        self.assertFalse(report.deep)
        self.assertEqual(report.sqlite["user_version"], 4)
        self.assertIn("memories", report.schema["tables"])
        self.assertEqual(report.schema["missing_indexes"], [])
        self.assertGreaterEqual(report.backlog["memories"]["live"], 1)
        self.assertEqual(self.db.read_bytes(), before)
        self._assert_no_canaries(_dump(report.to_dict()))

    def test_deep_check_uses_integrity_check(self) -> None:
        self._seed()
        report = run_doctor(self.db, deep=True, now=NOW, owner="u")
        self.assertEqual(report.status, "ok")
        self.assertTrue(report.deep)
        integrity = next(check for check in report.checks if check.name == "sqlite.integrity")
        self.assertEqual(integrity.details.get("pragma"), "integrity_check")

    def test_cli_human_json_deep_and_strict(self) -> None:
        self._seed()
        code, out, err = self._cli(["doctor", "--db", str(self.db), "--owner", "u"])
        self.assertEqual(code, 0, err)
        self.assertIn("status: ok", out)
        self.assertNotIn("Traceback", out + err)
        self._assert_no_canaries(out)

        code, out, err = self._cli(
            ["--db", str(self.db), "doctor", "--json", "--deep", "--owner", "u"]
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["deep"])
        self._assert_no_canaries(out)

        conn = sqlite3.connect(self.db)
        conn.execute("DROP INDEX memory_scope")
        conn.commit()
        conn.close()
        code, out, err = self._cli(["doctor", "--db", str(self.db), "--json"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["status"], "warn")
        self.assertIn("memory_scope", payload["schema"]["missing_indexes"])

        code, out, err = self._cli(["doctor", "--db", str(self.db), "--strict"])
        self.assertEqual(code, 1, err)
        self.assertIn("status: warn", out)

    def test_missing_db_and_corrupt_db(self) -> None:
        missing = Path(self.temp.name) / "no-such.db"
        report = run_doctor(missing, now=NOW)
        self.assertEqual(report.status, "error")
        self.assertEqual(doctor_exit_code(report), 2)
        self.assertFalse(missing.exists())

        code, out, err = self._cli(["doctor", "--db", str(missing), "--json"])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", out + err)
        payload = json.loads(out)
        self.assertEqual(payload["status"], "error")

        corrupt = Path(self.temp.name) / "corrupt.db"
        corrupt.write_bytes(b"this is not a sqlite database\n" * 40)
        report = run_doctor(corrupt, now=NOW)
        self.assertEqual(report.status, "error")
        code, out, err = self._cli(["doctor", "--db", str(corrupt)])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", out + err)
        self.assertIn("status: error", out)

    def test_missing_index_and_oversized_wal(self) -> None:
        self._seed()
        conn = sqlite3.connect(self.db)
        conn.execute("DROP INDEX memory_group")
        conn.commit()
        conn.close()
        report = run_doctor(self.db, now=NOW)
        self.assertEqual(report.status, "warn")
        self.assertIn("memory_group", report.schema["missing_indexes"])

        wal_db = Path(self.temp.name) / "wal.db"
        MemoryService(wal_db)
        keeper = sqlite3.connect(wal_db)
        keeper.execute("PRAGMA journal_mode=WAL")
        keeper.execute("INSERT INTO tombstones(source_hash, forgotten_at) VALUES ('wal-seed', 1.0)")
        keeper.commit()
        try:
            report = run_doctor(wal_db, now=NOW, wal_warn_bytes=1)
            wal_check = next(check for check in report.checks if check.name == "files.wal_size")
            self.assertEqual(wal_check.status, "warn")
            self.assertEqual(report.status, "warn")
        finally:
            keeper.close()

    def test_privacy_invariant_cli_web_mcp(self) -> None:
        svc = self._seed(study=True)
        report = run_doctor(
            self.db, now=NOW, owner="u", session="s", project="p", service=svc
        )
        self._assert_no_canaries(_dump(report.to_dict()))

        code, out, err = self._cli(
            ["doctor", "--db", str(self.db), "--owner", "u", "--json"]
        )
        self.assertEqual(code, 0, err)
        self._assert_no_canaries(out + err)

        app = MemoryWebApp(self.db, owner="u", default_session="s", default_project="p", initial_now=NOW)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        host, port = str(server.server_address[0]), int(server.server_address[1])

        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request("GET", "/api/health/doctor")
            denied = conn.getresponse()
            denied_body = denied.read().decode("utf-8")
            self.assertEqual(denied.status, 403)
            self._assert_no_canaries(denied_body)
        finally:
            conn.close()

        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request(
                "GET",
                "/api/health/doctor?deep=1",
                headers={"X-LM-Operator-Token": app.operator_token},
            )
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200, body)
            payload = json.loads(body)
            self.assertEqual(payload["report"]["status"], "ok")
            self.assertTrue(payload["report"]["deep"])
            self._assert_no_canaries(body)
        finally:
            conn.close()

        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request(
                "GET",
                "/api/health/doctor?owner=attacker&now=1",
                headers={"X-LM-Operator-Token": app.operator_token},
            )
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 400)
            self._assert_no_canaries(body)
        finally:
            conn.close()

        access = bind_access(
            owner="u",
            session="s",
            project="p",
            permissions=ALL_PERMS,
            read_only=True,
        )
        server_mcp = McpMemoryServer(
            ServerConfig(
                db=str(self.db),
                access=access,
                read_only=True,
                max_message_bytes=1_048_576,
                now=NOW,
            )
        )
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "doctor", "version": "0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": "memory://health"},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "memory://health", "owner": "attacker", "now": 1},
            },
        ]
        stdin = b"".join(
            json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
            for item in messages
        )
        stdout = BytesIO()
        self.assertEqual(server_mcp.serve(BytesIO(stdin), stdout), 0)
        raw = stdout.getvalue().decode("utf-8")
        self._assert_no_canaries(raw)
        responses = [json.loads(line) for line in raw.splitlines() if line.strip()]
        listed = responses[1]["result"]["resources"]
        self.assertIn("memory://health", [item["uri"] for item in listed])
        health = json.loads(responses[2]["result"]["contents"][0]["text"])
        self.assertEqual(health["status"], "ok")
        self.assertEqual(responses[3]["error"]["code"], -32602)

    def test_read_only_does_not_create_missing_db(self) -> None:
        missing = Path(self.temp.name) / "absent.db"
        run_doctor(missing)
        self.assertFalse(missing.exists())
        self.assertFalse(Path(str(missing) + "-wal").exists())

    def test_nonfinite_now_is_rejected_and_json_stays_strict(self) -> None:
        self._seed()
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                run_doctor(self.db, now=bad)
        code, out, err = self._cli(["doctor", "--db", str(self.db), "--json", "--now", "nan"])
        self.assertEqual(code, 2)
        self.assertNotIn("NaN", out)
        self.assertNotIn("Traceback", out + err)
        self.assertIn("finite", err)
        code, out, err = self._cli(["doctor", "--db", str(self.db), "--json", "--now", "inf"])
        self.assertEqual(code, 2)
        self.assertNotIn("Infinity", out)
        self.assertNotIn("Traceback", out + err)
