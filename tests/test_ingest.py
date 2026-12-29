# SPDX-License-Identifier: MIT
"""Idempotent Markdown/JSONL ingestion, L1 export, and surface integrations."""

from __future__ import annotations

import http.client
import json
import math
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
from layered_memory.ingest import (
    export_markdown,
    ingest_file,
    ingest_text,
    parse_jsonl_entries,
    parse_markdown_entries,
)
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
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
SECRET_FIELD = "L2_SECRET_VALUE_INGEST_91c0"
CANARY_SUMMARY = "CANARY_SUMMARY_INGEST_77ab"
CANARY_KEY = "CANARY_KEY_INGEST_44aa"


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


def _memory_count(db: Path) -> int:
    conn = sqlite3.connect(str(db))
    try:
        row = conn.execute("SELECT COUNT(*) FROM memories").fetchone()
        return int(row[0])
    finally:
        conn.close()


class IngestTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-ingest-")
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
        scope: str = "user",
        now: float = NOW,
        field_value: str | None = None,
        expires_at: float | None = None,
    ) -> str:
        acc = self.access if access is None else access
        point = self.svc.record_point(acc, key, summary, source_key=key, now=now)
        details = ()
        if field_value is not None:
            details = (Detail("secret", "secret", field_value),)
        admission = self.svc.consolidate(
            acc,
            point,
            Draft(summary, key, scope=scope, details=details, expires_at=expires_at),
            admission_score=1,
            now=now,
        )
        self.assertIsNotNone(admission.memory_id)
        return str(admission.memory_id)

    def test_markdown_and_jsonl_parsing(self) -> None:
        markdown = "\n".join([
            "# MEMORY",
            "",
            "## 饮食",
            "",
            "- 午饭选猪脚饭",
            "key: meal",
            "tags: food, lunch",
            "* Coffee after lunch",
            "- ",
            "",
            "```",
            "- hidden fence item",
            "```",
            "### Notes",
            "- English preference for dark mode",
        ])
        parsed = parse_markdown_entries(markdown)
        summaries = [item.summary for item in parsed.candidates]
        self.assertEqual(
            summaries,
            ["午饭选猪脚饭", "Coffee after lunch", "English preference for dark mode"],
        )
        self.assertEqual(parsed.candidates[0].key, "meal")
        self.assertEqual(parsed.candidates[0].tags, ("food", "lunch"))
        self.assertTrue(parsed.candidates[1].tags)

        jsonl = "\n".join([
            '{"summary":"午饭选猪脚饭","key":"meal","tags":["food"]}',
            "",
            "{not-json",
            '{"summary":""}',
            '{"summary":"valid english row","confidence":0.9,"evidence":"note"}',
            '{"summary":"nan row","confidence":NaN}',
        ])
        batch = parse_jsonl_entries(jsonl)
        self.assertEqual(len(batch.candidates), 2)
        self.assertEqual(batch.candidates[0].key, "meal")
        self.assertGreaterEqual(len(batch.errors), 3)
        self.assertTrue(all(issue.source_line >= 1 for issue in batch.errors))

        with self.assertRaises(ValueError):
            ingest_text(self.svc, self.access, "ok\x00bad", format="markdown", now=NOW)
        with self.assertRaises(ValueError):
            ingest_text(
                self.svc,
                self.access,
                "x" * 32,
                format="markdown",
                max_bytes=8,
                now=NOW,
            )
        bad_utf = Path(self.temp.name) / "bad.md"
        bad_utf.write_bytes(b"\xff\xfe not utf-8")
        with self.assertRaises(ValueError):
            ingest_file(self.svc, self.access, bad_utf, now=NOW)

    def test_idempotent_reingest_and_dry_run_zero_side_effects(self) -> None:
        content = "- 午饭选猪脚饭\nkey: meal\n- Prefers dark mode\nkey: ui.theme\n"
        before_tables = _table_names(self.db)
        before_count = _memory_count(self.db)
        preview = ingest_text(
            self.svc,
            self.access,
            content,
            format="markdown",
            dry_run=True,
            now=NOW,
        )
        self.assertTrue(preview.dry_run)
        self.assertEqual(preview.parsed, 2)
        self.assertEqual(preview.created, 2)
        self.assertEqual(preview.created_ids, ())
        self.assertEqual(_memory_count(self.db), before_count)
        self.assertEqual(_table_names(self.db), before_tables)
        self.assertNotIn(AUDIT_TABLE, _table_names(self.db))
        self.assertNotIn(GRAPH_TABLE, _table_names(self.db))

        first = ingest_text(
            self.svc,
            self.access,
            content,
            format="markdown",
            dry_run=False,
            now=NOW,
        )
        self.assertFalse(first.dry_run)
        self.assertEqual(first.created, 2)
        self.assertEqual(len(first.created_ids), 2)
        second = ingest_text(
            self.svc,
            self.access,
            content,
            format="markdown",
            dry_run=False,
            now=NOW + 1,
        )
        self.assertEqual(second.created, 0)
        self.assertEqual(second.skipped_duplicate, 2)
        self.assertEqual(_memory_count(self.db), 2)

        jsonl = '{"summary":"午饭选猪脚饭","key":"meal"}\n{"summary":"new jsonl fact"}\n'
        third = ingest_text(
            self.svc,
            self.access,
            jsonl,
            format="jsonl",
            dry_run=False,
            now=NOW + 2,
        )
        self.assertEqual(third.skipped_duplicate, 1)
        self.assertEqual(third.created, 1)

    def test_execute_audit_is_count_only_and_requires_write(self) -> None:
        content = f"- {CANARY_SUMMARY}\nkey: {CANARY_KEY}\n"
        result = ingest_text(
            self.svc,
            self.access,
            content,
            format="markdown",
            dry_run=False,
            now=NOW,
            surface="api",
        )
        self.assertEqual(result.created, 1)
        events = AuditLog(self.svc).query(self.access, action="ingest")
        self.assertEqual(len(events), 1)
        detail = events[0].detail
        encoded = json.dumps(detail, ensure_ascii=False)
        self.assertNotIn(CANARY_SUMMARY, encoded)
        self.assertNotIn(CANARY_KEY, encoded)
        self.assertEqual(detail["parsed"], 1)
        self.assertEqual(detail["created"], 1)
        self.assertEqual(detail["skipped_duplicate"], 0)
        self.assertEqual(detail["rejected"], 0)
        self.assertIs(detail["dry_run"], False)
        self.assertNotIn("summary", detail)
        self.assertNotIn("content", detail)

        reader = Access("u", "s", "p", frozenset({"conversation:read"}))
        with self.assertRaises(PermissionError):
            ingest_text(
                self.svc,
                reader,
                "- another fact\n",
                format="markdown",
                dry_run=False,
                now=NOW,
            )

        with self.assertRaises(ValueError):
            ingest_text(
                self.svc,
                self.access,
                "- clock\n",
                format="markdown",
                dry_run=True,
                now=math.nan,
            )

    def test_export_markdown_l1_isolation_and_roundtrip(self) -> None:
        own = self.make("meal", "午饭选猪脚饭", field_value=SECRET_FIELD)
        self.make("theme", "prefers dark mode", scope="project")
        other = Access("other", "s", "p", ALL_PERMS)
        self.make("secret-other", "other owner lunch", access=other)
        foreign_session = Access("u", "other-session", "p", ALL_PERMS)
        self.make("sess", "session scoped secret", access=foreign_session, scope="session")
        expired_id = self.make("exp", "expired memory text", expires_at=NOW + 10)
        forgotten = self.make("gone", "forgotten memory text")
        self.assertTrue(self.svc.forget_memory(self.access, forgotten, now=NOW + 1))

        exported = export_markdown(self.svc, self.access, now=NOW + 20)
        self.assertGreaterEqual(exported.count, 2)
        self.assertIn("午饭选猪脚饭", exported.markdown)
        self.assertIn("prefers dark mode", exported.markdown)
        self.assertNotIn(SECRET_FIELD, exported.markdown)
        self.assertNotIn("other owner lunch", exported.markdown)
        self.assertNotIn("session scoped secret", exported.markdown)
        self.assertNotIn("forgotten memory text", exported.markdown)
        self.assertNotIn("expired memory text", exported.markdown)
        self.assertNotIn(AUDIT_TABLE, _table_names(self.db))
        self.assertNotIn(GRAPH_TABLE, _table_names(self.db))
        hit = self.svc.get_memory(self.access, own, now=NOW)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.summary, "午饭选猪脚饭")
        self.assertIsNone(self.svc.get_memory(self.access, expired_id, now=NOW + 20))

        before = _memory_count(self.db)
        replay = ingest_text(
            self.svc,
            self.access,
            exported.markdown,
            format="markdown",
            dry_run=False,
            now=NOW + 21,
        )
        self.assertEqual(replay.created, 0)
        self.assertGreaterEqual(replay.skipped_duplicate, 2)
        self.assertEqual(_memory_count(self.db), before)

        again = export_markdown(self.svc, self.access, now=NOW + 22)
        self.assertEqual(again.markdown, exported.markdown)

    def test_cli_ingest_dry_run_execute_and_export_md(self) -> None:
        source = Path(self.temp.name) / "notes.md"
        source.write_text("- CLI 猪脚饭\nkey: cli-meal\n", encoding="utf-8")
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW),
        ]
        before = _memory_count(self.db)
        code, out, err = _cli(base + ["ingest", "--input", str(source), "--format", "markdown", "--json"])
        self.assertEqual(code, 0, err)
        preview = json.loads(out)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["created"], 1)
        self.assertEqual(_memory_count(self.db), before)
        self.assertNotIn(AUDIT_TABLE, _table_names(self.db))

        code, out, err = _cli(
            base + ["ingest", "--input", str(source), "--format", "markdown", "--execute", "--json"]
        )
        self.assertEqual(code, 0, err)
        executed = json.loads(out)
        self.assertFalse(executed["dry_run"])
        self.assertEqual(executed["created"], 1)

        code, out, err = _cli(
            base + ["ingest", "--input", str(source), "--format", "markdown", "--execute", "--json"]
        )
        self.assertEqual(code, 0, err)
        replay = json.loads(out)
        self.assertEqual(replay["skipped_duplicate"], 1)
        self.assertEqual(replay["created"], 0)

        dest = Path(self.temp.name) / "MEMORY.md"
        code, out, err = _cli(base + ["export-md", "--output", str(dest)])
        self.assertEqual(code, 0, err)
        text = dest.read_text(encoding="utf-8")
        self.assertIn("CLI 猪脚饭", text)
        self.assertIn("# MEMORY", text)
        code, stdout, err = _cli(base + ["export-md"])
        self.assertEqual(code, 0, err)
        self.assertIn("CLI 猪脚饭", stdout)

        code, _, err = _cli(base + ["ingest", "--input", str(source), "--now", "nan"])
        self.assertEqual(code, 2)

    def _start(self, app: MemoryWebApp) -> tuple[str, int]:
        handler = make_handler(app)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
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
        payload: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            headers = {"Accept": "application/json"}
            body = None
            if payload is not None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                headers["Content-Type"] = "application/json"
            if token is not None:
                headers["X-LM-Operator-Token"] = token
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def test_web_ingest_and_export_markdown(self) -> None:
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-ingest",
            initial_now=NOW,
        )
        host, port = self._start(app)
        status, denied = self._json(
            host, port, "POST", "/api/ingest",
            payload={"content": "- web fact\n", "format": "markdown"},
        )
        self.assertEqual(status, 403)
        before = _memory_count(self.db)
        status, preview = self._json(
            host, port, "POST", "/api/ingest",
            payload={"content": "- web 猪脚饭\nkey: web-meal\n", "format": "markdown"},
            token="tok-ingest",
        )
        self.assertEqual(status, 200, preview)
        self.assertTrue(preview["ok"])
        self.assertTrue(preview["dry_run"])
        self.assertEqual(_memory_count(self.db), before)
        self.assertNotIn(AUDIT_TABLE, _table_names(self.db))

        status, blocked = self._json(
            host, port, "POST", "/api/ingest",
            payload={"content": "- x\n", "path": "/etc/passwd"},
            token="tok-ingest",
        )
        self.assertEqual(status, 400)
        status, executed = self._json(
            host, port, "POST", "/api/ingest",
            payload={
                "content": "- web 猪脚饭\nkey: web-meal\n",
                "format": "markdown",
                "dry_run": False,
            },
            token="tok-ingest",
        )
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["created"], 1)

        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request(
                "GET",
                "/api/export/markdown",
                headers={"X-LM-Operator-Token": "tok-ingest"},
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("text/markdown", resp.getheader("Content-Type", ""))
            self.assertIn("web 猪脚饭", raw)
        finally:
            conn.close()
        status, exported = self._json(
            host, port, "GET", "/api/export/markdown?json=1", token="tok-ingest"
        )
        self.assertEqual(status, 200, exported)
        self.assertGreaterEqual(exported["count"], 1)
        self.assertIn("web 猪脚饭", exported["markdown"])
        status, too_big = self._json(
            host, port, "POST", "/api/ingest",
            payload={"content": "x" * 64, "max_bytes": 8},
            token="tok-ingest",
        )
        self.assertEqual(status, 400)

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

    def test_mcp_ingest_and_export_read_only_and_privilege(self) -> None:
        writer = self._server()
        preview = _mcp_payload(
            self._call(
                writer,
                "memory_ingest_text",
                {"content": "- mcp 猪脚饭\nkey: mcp-meal\n", "format": "markdown"},
            )
        )
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["created"], 1)
        executed = _mcp_payload(
            self._call(
                writer,
                "memory_ingest_text",
                {
                    "content": "- mcp 猪脚饭\nkey: mcp-meal\n",
                    "format": "markdown",
                    "dry_run": False,
                },
            )
        )
        self.assertEqual(executed["created"], 1)
        exported = _mcp_payload(self._call(writer, "memory_export_markdown", {}))
        self.assertIn("mcp 猪脚饭", exported["markdown"])

        reader = self._server(read_only=True)
        allowed_preview = self._call(
            reader,
            "memory_ingest_text",
            {"content": "- mcp preview only\n", "format": "markdown"},
        )
        self.assertFalse(allowed_preview["result"]["isError"])
        denied = self._call(
            reader,
            "memory_ingest_text",
            {"content": "- mcp write\n", "format": "markdown", "dry_run": False},
        )
        self.assertTrue(denied["result"]["isError"])
        allowed_export = self._call(reader, "memory_export_markdown", {})
        self.assertFalse(allowed_export["result"]["isError"])

        events = AuditLog(self.svc).query(self.access, action="memory_ingest_text")
        denied_events = [item for item in events if item.outcome == "denied"]
        self.assertTrue(denied_events)
        blob = json.dumps([item.detail for item in denied_events], ensure_ascii=False)
        self.assertNotIn("mcp write", blob)

        for args in (
            {"owner": "other", "content": "- x\n"},
            {"permissions": ["memory:write"], "content": "- x\n"},
            {"now": NOW, "content": "- x\n"},
            {"path": "/tmp/x.md", "content": "- x\n"},
        ):
            response = self._call(writer, "memory_ingest_text", args)
            self.assertTrue(response["result"]["isError"])
        for args in (
            {"owner": "other"},
            {"permissions": ["memory:write"]},
            {"now": NOW},
        ):
            response = self._call(writer, "memory_export_markdown", args)
            self.assertTrue(response["result"]["isError"])
            self.assertIn("cannot override", response["result"]["content"][0]["text"])
