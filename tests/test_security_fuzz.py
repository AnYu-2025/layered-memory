# SPDX-License-Identifier: MIT
"""Deterministic adversarial fuzzing for search, MCP stdio, doctor, and Web APIs."""

from __future__ import annotations

import json
import os
import random
import sqlite3
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from typing import Any
from urllib.parse import quote

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.doctor import run_doctor
from layered_memory.mcp_stdio import (
    McpMemoryServer,
    ServerConfig,
    StdioFramer,
    bind_access,
    build_parser,
    config_from_args,
)
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.web import MemoryWebApp, make_handler


SEED = 20261225
NOW = 100 * DAY
CANARY_SUMMARY = "CANARY_SUMMARY_FUZZ_91aa"
CANARY_FIELD = "CANARY_FIELD_FUZZ_22bb"
CANARY_BODY = "CANARY_BODY_FUZZ_33cc"
CANARY_REFLECT = "CANARY_REFLECT_FUZZ_44dd"
CANARY_LOCKED = "CANARY_LOCKED_FUZZ_55ee"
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
CANARIES = (
    CANARY_SUMMARY,
    CANARY_FIELD,
    CANARY_BODY,
    CANARY_REFLECT,
    CANARY_LOCKED,
)


def _rng() -> random.Random:
    return random.Random(SEED)


def _assert_no_canaries(test: unittest.TestCase, blob: str) -> None:
    for canary in CANARIES:
        test.assertNotIn(canary, blob)


def _search_payloads(rng: random.Random) -> list[str]:
    curated = [
        "",
        "   ",
        '"unclosed',
        "'unclosed",
        "(paren",
        "((((",
        "NEAR(a b)",
        "NEAR/3 foo",
        "NOT foo",
        "foo OR bar",
        "foo AND NOT bar",
        "*",
        "**",
        "'; DROP TABLE memories;--",
        '" OR 1=1 --',
        "foo\x00bar",
        "\x00",
        "\x01\x02\x03",
        "\n\t\r",
        "猪脚饭 SQLite",
        "😀🎉🔥",
        "MemoryService",
        "memory_search",
        "%_%",
        "\\",
        '"""',
        "a" * 4096,
        "测" * 200,
        "WAL NEAR 崩溃 *",
    ]
    alphabet = list("\"'()*:%;-+/\\") + ["NEAR", "NOT", "OR", "AND", "\x00", "测", "😀"]
    generated = []
    for _ in range(40):
        length = rng.randint(1, 24)
        generated.append("".join(rng.choice(alphabet) for _ in range(length)))
    return curated + generated


class SearchFuzzTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-fuzz-search-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.db)
        self.access = Access("u", "s", "p", frozenset(ALL_PERMS))
        point = self.svc.record_point(
            self.access, "q", CANARY_BODY, source_key="fuzz-1", now=NOW
        )
        admission = self.svc.consolidate(
            self.access,
            point,
            Draft(
                CANARY_SUMMARY,
                "fuzz-1",
                details=(Detail("note", "note", CANARY_FIELD),),
            ),
            admission_score=1,
            now=NOW,
        )
        self.memory_id = admission.memory_id

    def test_adversarial_queries_do_not_crash_or_raise_sql(self) -> None:
        rng = _rng()
        for query in _search_payloads(rng):
            try:
                result = self.svc.search(self.access, query, limit=10, now=NOW)
            except ValueError:
                self.assertGreater(len(query.encode("utf-8")), 4096)
                continue
            except sqlite3.Error as exc:
                self.fail(f"SQL/FTS crash for {query!r}: {exc}")
            self.assertIsInstance(result.hits, tuple)
        overlong = "x" * 4097
        with self.assertRaises(ValueError):
            self.svc.search(self.access, overlong, now=NOW)
        hits = self.svc.search(self.access, CANARY_SUMMARY, now=NOW).hits
        self.assertTrue(any(hit.memory_id == self.memory_id for hit in hits))


class McpFuzzTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-fuzz-mcp-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"
        svc = MemoryService(self.db)
        access = Access("u", "s", "CS-OS", frozenset(ALL_PERMS))
        point = svc.record_point(access, "q", CANARY_BODY, source_key="mcp-1", now=NOW)
        svc.consolidate(
            access,
            point,
            Draft(
                "visible mcp summary token",
                "mcp-1",
                details=(
                    Detail("note", "note", CANARY_FIELD),
                    Detail("secret", "secret", CANARY_LOCKED, permission="memory:confirm"),
                ),
            ),
            admission_score=1,
            now=NOW,
        )
        ledger = StudyLedgerService(svc)
        ledger.capture_note(
            access,
            question="study-q",
            raw_transcript=CANARY_BODY,
            source_key="study-fuzz",
            summary=CANARY_SUMMARY,
            canonical_key="study-fuzz",
            reflection=CANARY_REFLECT,
            now=NOW,
        )

    def _server(self, *, enable_study: bool = False) -> McpMemoryServer:
        config = ServerConfig(
            db=str(self.db),
            access=bind_access(
                owner="u",
                session="s",
                project="CS-OS",
                permissions=ALL_PERMS,
                read_only=False,
            ),
            read_only=False,
            max_message_bytes=64 * 1024,
            now=NOW,
            enable_study=enable_study,
            course="CS-OS" if enable_study else None,
        )
        server = McpMemoryServer(config)
        server.handle_raw(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "fuzz", "version": "0"},
                    },
                }
            ).encode("utf-8")
        )
        server.handle_raw(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
        return server

    def test_handle_raw_malformed_utf8_batches_and_search_payloads(self) -> None:
        server = self._server()
        rng = _rng()
        payloads: list[bytes] = [
            b"\xff\xfe not utf-8",
            b"{",
            b"[]",
            b"null",
            b'"string"',
            b'{"jsonrpc":"1.0","id":1,"method":"ping"}',
            json.dumps([{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(20)]).encode(),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled"}).encode(),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "memory_search",
                        "arguments": {"query": '"unclosed NEAR( * OR NOT \x00 测😀'},
                    },
                }
            ).encode("utf-8"),
        ]
        nested = "1"
        for _ in range(80):
            nested = "[" + nested + "]"
        payloads.append(
            ('{"jsonrpc":"2.0","id":3,"method":"ping","params":{"x":' + nested + "}}").encode()
        )
        for query in _search_payloads(rng)[:20]:
            payloads.append(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {"name": "memory_search", "arguments": {"query": query}},
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
            )
        for raw in payloads:
            try:
                outgoing = server.handle_raw(raw)
            except Exception as exc:
                self.fail(f"MCP handle_raw crashed on {raw[:80]!r}: {exc}")
            blob = json.dumps(outgoing, ensure_ascii=False)
            self.assertNotIn("Traceback", blob)
            _assert_no_canaries(self, blob)

    def test_stdio_framing_truncated_oversized_and_header_edges(self) -> None:
        frames = [
            b"Content-Length: 20\r\n\r\nshort",
            b"Content-Length: abc\r\n\r\n{}",
            b"Content-Length: -1\r\n\r\n{}",
            b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            b"Content-Length: 999999999\r\n\r\n",
            b"X-Foo: 1\r\n\r\n{}",
            b"Content-Length: 2\n\n{}",
            b"\xffContent-Length: 2\r\n\r\n{}",
            b"{" + b"x" * 9000 + b"\n",
            b"Content-Length: 5\r\n\r\nhello",
        ]
        for frame in frames:
            stdin = BytesIO(frame)
            stdout = BytesIO()
            framer = StdioFramer(stdin, stdout, 1024)
            try:
                framer.read_message()
            except Exception as exc:
                self.assertNotIsInstance(exc, sqlite3.Error)
                self.assertNotIn("Traceback", str(exc))

        server = self._server()
        blob = (
            b"\xff\xfe\n"
            b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
            b"Content-Length: 12\r\n\r\ntruncated"
        )
        stdout = BytesIO()
        try:
            code = server.serve(BytesIO(blob), stdout)
        except Exception as exc:
            self.fail(f"serve crashed: {exc}")
        self.assertIn(code, (0, 1))
        self.assertNotIn(b"Traceback", stdout.getvalue())

    def test_escalation_attempts_and_study_canaries(self) -> None:
        server = self._server(enable_study=True)
        calls: list[dict[str, Any]] = [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "memory_search",
                    "arguments": {"query": "visible mcp summary token", "owner": "attacker"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "memory_search",
                    "arguments": {"query": "visible", "now": 1, "permissions": ["memory:write"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "study_record",
                    "arguments": {
                        "question": "q",
                        "answer": "a",
                        "source_key": "esc-1",
                        "summary": "s",
                        "canonical_key": "esc-1",
                        "reflection": CANARY_REFLECT,
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "study_due", "arguments": {"course": "OTHER", "owner": "x"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "resources/read",
                "params": {"uri": "memory://item/../../etc/passwd"},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "resources/read",
                "params": {"uri": "file:///etc/passwd"},
            },
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "resources/read",
                "params": {"uri": "study://due"},
            },
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "resources/read",
                "params": {"uri": "memory://health", "now": 1},
            },
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "study_glossary", "arguments": {}},
            },
        ]
        for call in calls:
            outgoing = server.handle_raw(json.dumps(call, ensure_ascii=False).encode("utf-8"))
            blob = json.dumps(outgoing, ensure_ascii=False)
            _assert_no_canaries(self, blob)
            self.assertNotIn(CANARY_LOCKED, blob)
            self.assertNotIn("Traceback", blob)

    def test_nonfinite_now_flag_is_rejected(self) -> None:
        parser = build_parser()
        ns = parser.parse_args(
            ["--db", str(self.db), "--owner", "u", "--session", "s", "--now", "nan"]
        )
        with self.assertRaises(ValueError):
            config_from_args(ns)


class DoctorAndWebFuzzTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-fuzz-web-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "memory.db"
        svc = MemoryService(self.db)
        access = Access("u", "s", "p", frozenset(ALL_PERMS))
        point = svc.record_point(access, "q", CANARY_BODY, source_key="web-1", now=NOW)
        svc.consolidate(
            access,
            point,
            Draft(
                CANARY_SUMMARY,
                "web-1",
                details=(Detail("note", "note", CANARY_FIELD),),
            ),
            admission_score=1,
            now=NOW,
        )

    def test_doctor_rejects_nonfinite_now_and_survives_bad_paths(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                run_doctor(self.db, now=bad)
        cases = {
            "missing": self.root / "nope.db",
            "empty": self.root / "empty.db",
            "garbage": self.root / "garbage.db",
            "dir": self.root / "as-dir.db",
            "truncated": self.root / "trunc.db",
            "traversal": self.root / ".." / self.root.name / "memory.db",
        }
        cases["empty"].write_bytes(b"")
        cases["garbage"].write_bytes(b"not a sqlite database!!!!")
        cases["dir"].mkdir()
        cases["truncated"].write_bytes(b"SQLite format 3\x00" + b"\x00" * 32)
        unreadable = self.root / "unreadable.db"
        unreadable.write_bytes(self.db.read_bytes())
        try:
            os.chmod(unreadable, 0)
            # Windows chmod does not drop read access; only assert error when
            # the file is actually unreadable on this platform.
            if not os.access(unreadable, os.R_OK):
                cases["unreadable"] = unreadable
        except OSError:
            pass
        try:
            for name, path in cases.items():
                try:
                    report = run_doctor(path, now=NOW, owner="u")
                except Exception as exc:
                    self.fail(f"doctor crashed on {name}: {exc}")
                blob = json.dumps(report.to_dict(), ensure_ascii=False)
                _assert_no_canaries(self, blob)
                self.assertIn(report.status, {"ok", "warn", "error"})
                if name != "traversal":
                    self.assertEqual(report.status, "error", name)
        finally:
            if unreadable.exists():
                os.chmod(unreadable, 0o644)

        healthy = run_doctor(self.db, deep=True, now=NOW, owner="u")
        self.assertEqual(healthy.status, "ok")
        _assert_no_canaries(self, json.dumps(healthy.to_dict(), ensure_ascii=False))

    def test_web_path_traversal_bogus_params_and_search_fuzz(self) -> None:
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            allowed_permissions=frozenset(ALL_PERMS),
            initial_now=NOW,
            allow_reset=False,
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        host, port = "127.0.0.1", int(server.server_address[1])

        import http.client

        def request(method: str, path: str, body: bytes | None = None, token: bool = True):
            conn = http.client.HTTPConnection(host, port, timeout=10)
            try:
                headers = {
                    "Host": f"{host}:{port}",
                    "Origin": f"http://{host}:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Accept": "application/json",
                }
                if token:
                    headers["X-LM-Operator-Token"] = app.operator_token
                if body is not None:
                    headers["Content-Type"] = "application/json"
                    headers["Content-Length"] = str(len(body))
                conn.request(method, path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, data
            finally:
                conn.close()

        traversal_paths = [
            "/../../etc/passwd",
            "/api/health/doctor?path=" + quote(str(self.root / ".." / "etc" / "passwd")),
            "/api/health/doctor?owner=attacker",
            "/api/health/doctor?now=nan",
            "/api/health/doctor?deep=maybe",
            "/api/state?now=nan",
            "/api/state?now=inf",
            "/static/../../etc/passwd",
        ]
        for path in traversal_paths:
            try:
                status, data = request("GET", path)
            except Exception as exc:
                self.fail(f"web GET crashed on {path}: {exc}")
            self.assertLess(status, 500, data)
            text = data.decode("utf-8", "replace")
            self.assertNotIn("Traceback", text)
            _assert_no_canaries(self, text)
            self.assertNotIn("root:", text)

        rng = _rng()
        for query in _search_payloads(rng)[:25]:
            payload = json.dumps({"query": query, "limit": 10}, ensure_ascii=False).encode("utf-8")
            try:
                status, data = request("POST", "/api/search", payload)
            except Exception as exc:
                self.fail(f"web search crashed on {query!r}: {exc}")
            self.assertLess(status, 500, data)
            text = data.decode("utf-8", "replace")
            self.assertNotIn("Traceback", text)
            if CANARY_SUMMARY not in query:
                # Search may return the canary summary for a matching query; other
                # adversarial queries must not dump field/body/reflection canaries.
                self.assertNotIn(CANARY_FIELD, text)
                self.assertNotIn(CANARY_BODY, text)
                self.assertNotIn(CANARY_REFLECT, text)

        for payload in (
            {"query": "x", "limit": "nope"},
            {"query": "x" * 5000},
            {"query": ["list"]},
            {"limit": 10},
        ):
            status, data = request(
                "POST", "/api/search", json.dumps(payload).encode("utf-8")
            )
            self.assertLess(status, 500, data)
            self.assertNotIn(b"Traceback", data)
