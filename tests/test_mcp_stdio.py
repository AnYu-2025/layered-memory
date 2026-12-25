# SPDX-License-Identifier: MIT
"""Protocol, security, and stdio integration tests for the MCP sidecar."""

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

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.mcp_stdio import (
    DEFAULT_MAX_MESSAGE_BYTES,
    McpMemoryServer,
    ServerConfig,
    bind_access,
    build_parser,
    config_from_args,
    parse_permission_flags,
)


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
NOW = 100 * DAY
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


def _content_length(message: dict[str, Any]) -> bytes:
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _parse_ndjson(raw: bytes) -> list[dict[str, Any]]:
    lines = [line for line in raw.decode("utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def _parse_content_length(raw: bytes) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    buf = raw
    while buf:
        header, sep, rest = buf.partition(b"\r\n\r\n")
        if not sep:
            raise AssertionError(f"missing Content-Length separator in {buf!r}")
        length = None
        for line in header.decode("ascii").split("\r\n"):
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1].strip())
        if length is None:
            raise AssertionError(f"missing Content-Length in {header!r}")
        body, buf = rest[:length], rest[length:]
        messages.append(json.loads(body.decode("utf-8")))
    return messages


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


class McpStdioUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-mcp-unit-")
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / "memory.db")
        MemoryService(self.db)

    def _config(self, **overrides: Any) -> ServerConfig:
        values: dict[str, Any] = {
            "db": self.db,
            "owner": "u",
            "session": "s",
            "project": "p",
            "permissions": ALL_PERMS,
            "read_only": False,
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
            max_message_bytes=int(values.get("max_message_bytes", DEFAULT_MAX_MESSAGE_BYTES)),
            now=float(values.get("now", NOW)),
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

    def test_parse_permission_flags_and_read_only_bind(self) -> None:
        self.assertEqual(
            parse_permission_flags("conversation:read, memory:write", ["memory:write"]),
            ("conversation:read", "memory:write"),
        )
        access = bind_access(
            owner="u",
            session="s",
            project="p",
            permissions=ALL_PERMS,
            read_only=True,
        )
        self.assertEqual(access.permissions, frozenset({"conversation:read", "memory:read_pinned"}))

    def test_initialize_ping_tools_list_ndjson(self) -> None:
        messages = self._handshake() + [
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        responses = _parse_ndjson(raw)
        self.assertEqual(len(responses), 3)
        init = responses[0]["result"]
        self.assertEqual(init["protocolVersion"], "2025-03-26")
        self.assertEqual(init["serverInfo"]["name"], "layered-memory")
        self.assertIn("tools", init["capabilities"])
        self.assertIn("resources", init["capabilities"])
        self.assertIn("prompts", init["capabilities"])
        self.assertEqual(responses[1]["result"], {})
        names = [tool["name"] for tool in responses[2]["result"]["tools"]]
        for required in (
            "memory_record",
            "memory_search",
            "memory_get",
            "memory_confirm",
            "memory_forget",
            "memory_decay_preview",
            "memory_stats",
        ):
            self.assertIn(required, names)

    def test_content_length_framing_roundtrip(self) -> None:
        blob = _content_length(self._handshake()[0]) + _content_length(
            {"jsonrpc": "2.0", "id": 2, "method": "ping"}
        )
        code, raw, _server = self._serve(blob)
        self.assertEqual(code, 0)
        responses = _parse_content_length(raw)
        self.assertEqual(responses[0]["id"], 1)
        self.assertEqual(responses[1]["result"], {})

    def test_record_search_get_roundtrip(self) -> None:
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "memory_record",
                    "arguments": {
                        "question": "meal",
                        "answer": "猪脚饭",
                        "source_key": "meal",
                        "summary": "猪脚饭",
                        "fields": {"address": "新港西路"},
                    },
                },
            },
        ]
        code, raw, server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        recorded = _tool_payload(_parse_ndjson(raw)[-1])
        memory_id = recorded["admission"]["memory_id"]
        follow = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "memory_search", "arguments": {"query": "猪脚饭"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "memory_get", "arguments": {"memory_id": memory_id}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "memory_read_point",
                    "arguments": {"point_id": recorded["point_id"]},
                },
            },
        ]
        # Reuse the same process-equivalent service by calling tools on a fresh
        # server pointed at the same db (search/get do not need tickets).
        code, raw, _server = self._serve(_ndjson(follow))
        self.assertEqual(code, 0)
        search, got, point = _parse_ndjson(raw)[-3:]
        hits = _tool_payload(search)["hits"]
        self.assertTrue(any(hit["memory_id"] == memory_id for hit in hits))
        self.assertEqual(_tool_payload(got)["hit"]["summary"], "猪脚饭")
        self.assertEqual(_tool_payload(point)["answer"], "猪脚饭")
        self.assertEqual(server.access.owner, "u")

    def test_l1_search_redacts_summary(self) -> None:
        svc = MemoryService(self.db)
        access = Access("u", "s", "p", frozenset(ALL_PERMS))
        point = svc.record_point(access, "q", "a", source_key="l1sum", now=NOW)
        adm = svc.consolidate(
            access, point, Draft("apple banana cherry date", "l1sum"), admission_score=1, now=NOW
        )
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "memory_search", "arguments": {"query": "banana fig"}},
            }
        ]
        code, raw, _server = self._serve(_ndjson(messages), now=NOW + 50 * DAY)
        self.assertEqual(code, 0)
        hits = _tool_payload(_parse_ndjson(raw)[-1])["hits"]
        matched = [hit for hit in hits if hit["memory_id"] == adm.memory_id]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["level"], "L1")
        self.assertIsNone(matched[0]["summary"])

    def test_read_only_blocks_record_and_forget(self) -> None:
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "memory_record",
                    "arguments": {
                        "question": "q",
                        "answer": "a",
                        "source_key": "k",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "memory_stats", "arguments": {}},
            },
        ]
        code, raw, _server = self._serve(_ndjson(messages), read_only=True)
        self.assertEqual(code, 0)
        record, stats = _parse_ndjson(raw)[-2:]
        self.assertTrue(record["result"]["isError"])
        self.assertEqual(_tool_payload(record)["type"], "PermissionError")
        self.assertTrue(_tool_payload(stats)["read_only"])
        self.assertNotIn("memory:write", _tool_payload(stats)["permissions"])

    def test_tool_args_cannot_override_owner_or_permissions(self) -> None:
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "memory_search",
                    "arguments": {"query": "x", "owner": "attacker", "permissions": ["memory:forget"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "memory_record",
                    "arguments": {
                        "question": "q",
                        "answer": "a",
                        "source_key": "esc",
                        "now": 1,
                    },
                },
            },
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        search, record = _parse_ndjson(raw)[-2:]
        self.assertTrue(search["result"]["isError"])
        self.assertEqual(_tool_payload(search)["type"], "PermissionError")
        self.assertTrue(record["result"]["isError"])
        self.assertIn("now", _tool_payload(record)["error"])

    def test_scope_isolation_other_project(self) -> None:
        svc = MemoryService(self.db)
        writer = Access("u", "s", "p", frozenset(ALL_PERMS))
        point = svc.record_point(writer, "q", "secret-scope", source_key="scope", now=NOW)
        adm = svc.consolidate(
            writer,
            point,
            Draft("secret-scope", "scope", scope="project"),
            admission_score=1,
            now=NOW,
        )
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "memory_get", "arguments": {"memory_id": adm.memory_id}},
            }
        ]
        code, raw, _server = self._serve(_ndjson(messages), project="other")
        self.assertEqual(code, 0)
        payload = _tool_payload(_parse_ndjson(raw)[-1])
        self.assertFalse(payload["found"])
        self.assertIsNone(payload["hit"])

    def test_permission_denied_without_write(self) -> None:
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "memory_record",
                    "arguments": {"question": "q", "answer": "a", "source_key": "noperm"},
                },
            }
        ]
        code, raw, _server = self._serve(
            _ndjson(messages),
            permissions=("conversation:read", "memory:read_pinned"),
        )
        self.assertEqual(code, 0)
        payload = _tool_payload(_parse_ndjson(raw)[-1])
        self.assertEqual(payload["type"], "PermissionError")

    def test_forget_default_leaves_text_erase_text_scrubs(self) -> None:
        svc = MemoryService(self.db)
        access = Access("u", "s", "p", frozenset(ALL_PERMS))
        point = svc.record_point(access, "keep-q", "keep-a", source_key="keep", now=NOW)
        adm = svc.consolidate(access, point, Draft("keep-sum", "keep"), admission_score=1, now=NOW)
        point2 = svc.record_point(access, "erase-q", "erase-a", source_key="erase", now=NOW)
        adm2 = svc.consolidate(access, point2, Draft("erase-sum", "erase"), admission_score=1, now=NOW)

        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "memory_forget", "arguments": {"memory_id": adm.memory_id}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "memory_forget",
                    "arguments": {"memory_id": adm2.memory_id, "erase_text": True},
                },
            },
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        forgotten, erased = _parse_ndjson(raw)[-2:]
        self.assertTrue(_tool_payload(forgotten)["forgotten"])
        self.assertFalse(_tool_payload(forgotten)["erase_text"])
        self.assertTrue(_tool_payload(erased)["forgotten"])
        self.assertTrue(_tool_payload(erased)["erase_text"])

        leftover = svc.read_point(access, point, now=NOW)
        self.assertIsNone(leftover)
        # Default forget hides the point but leaves stored text for audit.
        import sqlite3

        db = sqlite3.connect(self.db)
        try:
            kept = db.execute("SELECT question, answer, hidden FROM points WHERE id = ?", (point,)).fetchone()
            scrubbed = db.execute(
                "SELECT question, answer, hidden FROM points WHERE id = ?", (point2,)
            ).fetchone()
        finally:
            db.close()
        self.assertEqual(kept, ("keep-q", "keep-a", 1))
        self.assertEqual(scrubbed, ("", "", 1))

    def test_malformed_json_returns_parse_error(self) -> None:
        code, raw, _server = self._serve(b"{not-json\n")
        self.assertEqual(code, 0)
        response = _parse_ndjson(raw)[0]
        self.assertEqual(response["error"]["code"], -32700)
        self.assertNotIn("Traceback", raw.decode("utf-8"))

    def test_oversized_message_rejected(self) -> None:
        huge = {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"pad": "x" * 400}}
        code, raw, _server = self._serve(_ndjson([huge]), max_message_bytes=256)
        self.assertEqual(code, 0)
        response = _parse_ndjson(raw)[0]
        self.assertEqual(response["error"]["code"], -32600)
        self.assertIn("max_message_bytes", response["error"]["message"])

    def test_clean_eof_shutdown(self) -> None:
        code, raw, _server = self._serve(b"")
        self.assertEqual(code, 0)
        self.assertEqual(raw, b"")

    def test_unknown_method(self) -> None:
        messages = self._handshake() + [
            {"jsonrpc": "2.0", "id": 9, "method": "workspace/unknown"},
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        self.assertEqual(_parse_ndjson(raw)[-1]["error"]["code"], -32601)

    def test_tools_call_before_initialize_rejected(self) -> None:
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "memory_stats", "arguments": {}},
            }
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        self.assertEqual(_parse_ndjson(raw)[0]["error"]["code"], -32002)

    def test_confirm_catalog_and_open_details(self) -> None:
        setup = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "memory_record",
                    "arguments": {
                        "question": "q",
                        "answer": "a",
                        "source_key": "ticket",
                        "summary": "ticket-sum",
                        "fields": {"addr": "road"},
                    },
                },
            }
        ]
        server = McpMemoryServer(self._config())
        stdout = BytesIO()
        self.assertEqual(server.serve(BytesIO(_ndjson(setup)), stdout), 0)
        recorded = _tool_payload(_parse_ndjson(stdout.getvalue())[-1])
        memory_id = recorded["admission"]["memory_id"]
        version = recorded["admission"]["version"]

        follow = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "memory_catalog",
                    "arguments": {
                        "query": "ticket-sum",
                        "memory_id": memory_id,
                        "version": version,
                    },
                },
            }
        ]
        stdout = BytesIO()
        self.assertEqual(server.serve(BytesIO(_ndjson(follow)), stdout), 0)
        catalog = _tool_payload(_parse_ndjson(stdout.getvalue())[-1])
        token = catalog["token"]
        self.assertTrue(token)

        redeem = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "memory_open_details",
                    "arguments": {"token": token, "field_keys": ["addr"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "memory_confirm",
                    "arguments": {
                        "memory_id": memory_id,
                        "version": version,
                        "field_keys": ["addr"],
                    },
                },
            },
        ]
        stdout = BytesIO()
        self.assertEqual(server.serve(BytesIO(_ndjson(redeem)), stdout), 0)
        opened, confirmed = _parse_ndjson(stdout.getvalue())[-2:]
        self.assertEqual(_tool_payload(opened)["values"]["addr"], "road")
        new_version = _tool_payload(confirmed)["version"]
        self.assertEqual(new_version, version + 1)

        permanent = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "memory_read_fields",
                    "arguments": {
                        "memory_id": memory_id,
                        "version": new_version,
                        "field_keys": ["addr"],
                    },
                },
            }
        ]
        stdout = BytesIO()
        self.assertEqual(server.serve(BytesIO(_ndjson(permanent)), stdout), 0)
        self.assertEqual(_tool_payload(_parse_ndjson(stdout.getvalue())[-1])["values"]["addr"], "road")

    def test_decay_preview_does_not_mutate(self) -> None:
        svc = MemoryService(self.db)
        access = Access("u", "s", "p", frozenset(ALL_PERMS))
        point = svc.record_point(access, "q", "a", source_key="decay", now=NOW)
        adm = svc.consolidate(
            access,
            point,
            Draft("decay-sum", "decay", details=(Detail("addr", "地址", "road"),)),
            admission_score=1,
            now=NOW,
        )
        later = NOW + 40 * DAY
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "memory_decay_preview", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "memory_get", "arguments": {"memory_id": adm.memory_id}},
            },
        ]
        code, raw, _server = self._serve(_ndjson(messages), now=later)
        self.assertEqual(code, 0)
        preview, got = _parse_ndjson(raw)[-2:]
        preview_payload = _tool_payload(preview)
        self.assertTrue(preview_payload["preview"])
        self.assertFalse(preview_payload["mutated"])
        self.assertTrue(preview_payload["actions"])
        self.assertTrue(_tool_payload(got)["found"])
        live = svc.get_memory(access, adm.memory_id, now=later)
        self.assertIsNotNone(live)
        self.assertEqual(live.version, 1)

    def test_expiry_hides_memory(self) -> None:
        svc = MemoryService(self.db)
        access = Access("u", "s", "p", frozenset(ALL_PERMS))
        point = svc.record_point(access, "q", "a", source_key="exp", now=NOW)
        adm = svc.consolidate(
            access,
            point,
            Draft("expires-soon", "exp", expires_at=NOW + 10),
            admission_score=1,
            now=NOW,
        )
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "memory_get", "arguments": {"memory_id": adm.memory_id}},
            }
        ]
        code, raw, _server = self._serve(_ndjson(messages), now=NOW + 10)
        self.assertEqual(code, 0)
        self.assertFalse(_tool_payload(_parse_ndjson(raw)[-1])["found"])

    def test_invalid_tool_arguments(self) -> None:
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "memory_search", "arguments": {"query": 12}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "no_such_tool", "arguments": {}},
            },
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        bad, unknown = _parse_ndjson(raw)[-2:]
        self.assertTrue(bad["result"]["isError"])
        self.assertEqual(_tool_payload(bad)["type"], "ValueError")
        self.assertEqual(unknown["error"]["code"], -32602)

    def test_batch_request_after_initialize(self) -> None:
        blob = _ndjson(self._handshake()) + (
            json.dumps(
                [
                    {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                ],
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )
        code, raw, _server = self._serve(blob)
        self.assertEqual(code, 0)
        responses = _parse_ndjson(raw)
        batched: list[dict[str, Any]] = []
        for item in responses[1:]:
            if isinstance(item, list):
                batched.extend(item)
            else:
                batched.append(item)
        ids = sorted(item["id"] for item in batched)
        self.assertEqual(ids, [2, 3])

    def test_cli_parser_requires_bound_identity(self) -> None:
        parser = build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args([])
        ns = parser.parse_args(
            ["--db", self.db, "--owner", "u", "--session", "s", "--project", "p", "--read-only"]
        )
        config = config_from_args(ns)
        self.assertTrue(config.read_only)
        self.assertEqual(config.access.owner, "u")

    def _record_memory(self, source_key: str, summary: str, **extra: Any) -> dict[str, Any]:
        arguments = {
            "question": extra.pop("question", "q"),
            "answer": extra.pop("answer", "a"),
            "source_key": source_key,
            "summary": summary,
        }
        arguments.update(extra)
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "memory_record", "arguments": arguments},
            }
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        return _tool_payload(_parse_ndjson(raw)[-1])

    def test_resources_list_and_read_stats_recent_item(self) -> None:
        recorded = self._record_memory("res-1", "resource summary", fields={"secret": "locked-value"})
        memory_id = recorded["admission"]["memory_id"]
        messages = self._handshake() + [
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "memory://stats"},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "resources/read",
                "params": {"uri": "memory://recent"},
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "resources/read",
                "params": {"uri": f"memory://item/{memory_id}"},
            },
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        listed, templates, stats, recent, item = _parse_ndjson(raw)[-5:]
        uris = [entry["uri"] for entry in listed["result"]["resources"]]
        self.assertIn("memory://stats", uris)
        self.assertIn("memory://recent", uris)
        self.assertIn(f"memory://item/{memory_id}", uris)
        self.assertEqual(templates["result"]["resourceTemplates"][0]["uriTemplate"], "memory://item/{id}")
        stats_payload = json.loads(stats["result"]["contents"][0]["text"])
        self.assertEqual(stats_payload["owner"], "u")
        self.assertNotIn("secret", json.dumps(stats_payload))
        recent_payload = json.loads(recent["result"]["contents"][0]["text"])
        self.assertTrue(any(hit["memory_id"] == memory_id for hit in recent_payload["hits"]))
        self.assertNotIn("locked-value", recent["result"]["contents"][0]["text"])
        item_payload = json.loads(item["result"]["contents"][0]["text"])
        self.assertEqual(item_payload["hit"]["summary"], "resource summary")
        self.assertNotIn("locked-value", item["result"]["contents"][0]["text"])
        self.assertNotIn("fields", item_payload)
        self.assertNotIn("values", item_payload)

    def test_resource_item_respects_scope_expiry_and_permission(self) -> None:
        svc = MemoryService(self.db)
        writer = Access("u", "s", "p", frozenset(ALL_PERMS))
        point = svc.record_point(writer, "q", "hidden-scope", source_key="scope-res", now=NOW)
        scoped = svc.consolidate(
            writer, point, Draft("hidden-scope", "scope-res", scope="project"), admission_score=1, now=NOW
        )
        locked_point = svc.record_point(writer, "q", "locked", source_key="lock-res", now=NOW)
        locked = svc.consolidate(
            writer,
            locked_point,
            Draft("locked-sum", "lock-res", permission="memory:confirm"),
            admission_score=1,
            now=NOW,
        )
        expired_point = svc.record_point(writer, "q", "exp", source_key="exp-res", now=NOW)
        expired = svc.consolidate(
            writer,
            expired_point,
            Draft("expires-soon", "exp-res", expires_at=NOW + 10),
            admission_score=1,
            now=NOW,
        )

        other = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": f"memory://item/{scoped.memory_id}"},
            },
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
        ]
        code, raw, _server = self._serve(_ndjson(other), project="other")
        self.assertEqual(code, 0)
        missing, listed = _parse_ndjson(raw)[-2:]
        self.assertEqual(missing["error"]["code"], -32602)
        self.assertNotIn(f"memory://item/{scoped.memory_id}", [r["uri"] for r in listed["result"]["resources"]])

        locked_msgs = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": f"memory://item/{locked.memory_id}"},
            }
        ]
        code, raw, _server = self._serve(
            _ndjson(locked_msgs),
            permissions=("conversation:read", "memory:read_pinned"),
        )
        self.assertEqual(code, 0)
        self.assertEqual(_parse_ndjson(raw)[-1]["error"]["code"], -32602)
        self.assertNotIn("locked-sum", raw.decode("utf-8"))

        expired_msgs = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": f"memory://item/{expired.memory_id}"},
            }
        ]
        code, raw, _server = self._serve(_ndjson(expired_msgs), now=NOW + 10)
        self.assertEqual(code, 0)
        self.assertEqual(_parse_ndjson(raw)[-1]["error"]["code"], -32602)

    def test_resource_read_rejects_access_override_and_unknown_uri(self) -> None:
        messages = self._handshake() + [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "memory://stats", "owner": "attacker"},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": "memory://item/../etc/passwd"},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "file:///etc/passwd"},
            },
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        override, traversal, foreign = _parse_ndjson(raw)[-3:]
        self.assertEqual(override["error"]["code"], -32602)
        self.assertEqual(traversal["error"]["code"], -32602)
        self.assertEqual(foreign["error"]["code"], -32602)

    def test_prompts_list_and_get(self) -> None:
        messages = self._handshake() + [
            {"jsonrpc": "2.0", "id": 2, "method": "prompts/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "prompts/get",
                "params": {"name": "memory_recall", "arguments": {"query": "猪脚饭"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "prompts/get",
                "params": {"name": "memory_capture", "arguments": {"topic": "meal"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "prompts/get",
                "params": {"name": "no_such_prompt"},
            },
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        listed, recall, capture, unknown = _parse_ndjson(raw)[-4:]
        names = [item["name"] for item in listed["result"]["prompts"]]
        self.assertEqual(names, ["memory_recall", "memory_capture"])
        recall_text = recall["result"]["messages"][0]["content"]["text"]
        self.assertIn("猪脚饭", recall_text)
        self.assertIn("L1", recall_text)
        self.assertIn("meal", capture["result"]["messages"][0]["content"]["text"])
        self.assertEqual(unknown["error"]["code"], -32602)

    def test_notifications_without_id_emit_no_response(self) -> None:
        messages = self._handshake() + [
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}},
            {"jsonrpc": "2.0", "method": "notifications/unknown"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        ]
        code, raw, _server = self._serve(_ndjson(messages))
        self.assertEqual(code, 0)
        responses = _parse_ndjson(raw)
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[1]["id"], 2)
        self.assertEqual(responses[1]["result"], {})

    def test_malformed_jsonrpc_payloads(self) -> None:
        blob = (
            b'{"id":1,"method":"ping"}\n'
            b'{"jsonrpc":"2.0","id":true,"method":"ping"}\n'
            b'{"jsonrpc":"2.0","id":2}\n'
            b"\xff\xfe not utf-8\n"
        )
        code, raw, _server = self._serve(blob)
        self.assertEqual(code, 0)
        responses = _parse_ndjson(raw)
        self.assertEqual(len(responses), 4)
        self.assertEqual(responses[0]["error"]["code"], -32600)
        self.assertEqual(responses[1]["error"]["code"], -32600)
        self.assertEqual(responses[2]["error"]["code"], -32600)
        self.assertEqual(responses[3]["error"]["code"], -32700)
        self.assertNotIn("Traceback", raw.decode("utf-8"))

    def test_crlf_content_length_headers(self) -> None:
        body = json.dumps(self._handshake()[0], separators=(",", ":")).encode("utf-8")
        blob = b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\nContent-Type: application/json\r\n\r\n" + body
        code, raw, _server = self._serve(blob)
        self.assertEqual(code, 0)
        responses = _parse_content_length(raw)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "layered-memory")

    def test_oversized_content_length_rejected(self) -> None:
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"' + (b"z" * 300) + b'"}}'
        blob = b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body
        code, raw, _server = self._serve(blob, max_message_bytes=256)
        self.assertEqual(code, 0)
        responses = _parse_content_length(raw)
        self.assertEqual(responses[0]["error"]["code"], -32600)
        self.assertIn("max_message_bytes", responses[0]["error"]["message"])


class McpStdioSubprocessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-mcp-proc-")
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / "memory.db")

    def _cmd(self, *extra: str) -> list[str]:
        return [
            sys.executable,
            "-m",
            "layered_memory.mcp_stdio",
            "--db",
            self.db,
            "--owner",
            "u",
            "--session",
            "s",
            "--project",
            "p",
            "--now",
            str(NOW),
            *extra,
        ]

    def _run(self, stdin_bytes: bytes, *extra: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            self._cmd(*extra),
            input=stdin_bytes,
            capture_output=True,
            cwd=str(ROOT),
            env=_env(),
            timeout=30,
            check=False,
        )

    def test_module_help_and_version(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, "-m", "layered_memory.mcp_stdio", "--help"],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
            env=_env(),
            timeout=30,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("layered-memory-mcp", help_proc.stdout)
        self.assertIn("--read-only", help_proc.stdout)
        ver = subprocess.run(
            [sys.executable, "-m", "layered_memory.mcp_stdio", "-V"],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
            env=_env(),
            timeout=30,
            check=False,
        )
        self.assertEqual(ver.returncode, 0, ver.stderr)
        self.assertTrue(ver.stdout.startswith("layered-memory "))

    def test_subprocess_lifecycle_record_search_and_eof(self) -> None:
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "memory_record",
                    "arguments": {
                        "question": "meal",
                        "answer": "rice",
                        "source_key": "sub-meal",
                        "summary": "rice bowl",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "memory_search", "arguments": {"query": "rice bowl"}},
            },
        ]
        proc = self._run(_ndjson(messages))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertNotIn(b"Traceback", proc.stderr)
        self.assertNotIn(b"Traceback", proc.stdout)
        responses = _parse_ndjson(proc.stdout)
        self.assertEqual(responses[0]["result"]["protocolVersion"], "2024-11-05")
        recorded = _tool_payload(responses[2])
        self.assertEqual(recorded["admission"]["status"], "created")
        hits = _tool_payload(responses[3])["hits"]
        self.assertTrue(any(hit["summary"] == "rice bowl" for hit in hits))

    def test_subprocess_read_only_and_content_length(self) -> None:
        blob = _content_length(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
            }
        ) + _content_length(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "memory_record",
                    "arguments": {"question": "q", "answer": "a", "source_key": "ro"},
                },
            }
        )
        proc = self._run(blob, "--read-only")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        responses = _parse_content_length(proc.stdout)
        self.assertTrue(responses[1]["result"]["isError"])
        self.assertEqual(_tool_payload(responses[1])["type"], "PermissionError")

    def test_subprocess_malformed_and_oversized(self) -> None:
        bad = self._run(b"[]\n")
        self.assertEqual(bad.returncode, 0, bad.stderr.decode("utf-8", "replace"))
        self.assertEqual(_parse_ndjson(bad.stdout)[0]["error"]["code"], -32600)

        huge = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"' + (b"y" * 300) + b'"}}\n'
        over = self._run(huge, "--max-message-bytes", "256")
        self.assertEqual(over.returncode, 0, over.stderr.decode("utf-8", "replace"))
        self.assertEqual(_parse_ndjson(over.stdout)[0]["error"]["code"], -32600)
        self.assertNotIn(b"Traceback", over.stdout + over.stderr)

    def test_subprocess_resources_prompts_crlf_and_notifications(self) -> None:
        init = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "0"},
            },
        }
        body = json.dumps(init, separators=(",", ":")).encode("utf-8")
        blob = (
            b"Content-Length: "
            + str(len(body)).encode("ascii")
            + b"\r\n\r\n"
            + body
        )
        # After Content-Length handshake, remaining traffic must stay Content-Length.
        for message in (
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 99}},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "prompts/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "memory://stats"},
            },
        ):
            encoded = json.dumps(message, separators=(",", ":")).encode("utf-8")
            blob += b"Content-Length: " + str(len(encoded)).encode("ascii") + b"\r\n\r\n" + encoded
        proc = self._run(blob)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertNotIn(b"Traceback", proc.stdout + proc.stderr)
        responses = _parse_content_length(proc.stdout)
        self.assertEqual(len(responses), 4)
        self.assertIn("resources", responses[0]["result"]["capabilities"])
        uris = [entry["uri"] for entry in responses[1]["result"]["resources"]]
        self.assertIn("memory://stats", uris)
        names = [item["name"] for item in responses[2]["result"]["prompts"]]
        self.assertIn("memory_recall", names)
        stats = json.loads(responses[3]["result"]["contents"][0]["text"])
        self.assertEqual(stats["owner"], "u")

    def test_subprocess_clean_eof_after_handshake(self) -> None:
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "t", "version": "0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ]
        proc = self._run(_ndjson(messages))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        responses = _parse_ndjson(proc.stdout)
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["result"]["protocolVersion"], "2024-11-05")


if __name__ == "__main__":
    unittest.main()
