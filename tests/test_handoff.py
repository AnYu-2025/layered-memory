# SPDX-License-Identifier: MIT
"""Verified multi-agent handoff packets and CLI/Web/MCP surface integrations."""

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
from layered_memory.graph import GRAPH_TABLE, MemoryGraph
from layered_memory.handoff import (
    SCHEMA,
    canonical_integrity,
    create_handoff_packet,
    import_handoff_packet,
    verify_handoff_packet,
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
SECRET_FIELD = "L2_SECRET_VALUE_HANDOFF_91c0"
CANARY_SUMMARY = "CANARY_SUMMARY_HANDOFF_77ab"
API_SK = "sk-" + ("c" * 24)
GITHUB_TOKEN = "ghp_" + ("a" * 36)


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


def _assert_no_secrets(blob: str, *secrets: str) -> None:
    for secret in secrets:
        if secret and secret in blob:
            raise AssertionError("raw secret substring leaked into packet")


class HandoffTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-handoff-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.db)
        self.access = Access("u", "s", "p", ALL_PERMS)
        self.graph = MemoryGraph(self.svc)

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
        service: MemoryService | None = None,
    ) -> str:
        acc = self.access if access is None else access
        svc = self.svc if service is None else service
        point = svc.record_point(acc, key, summary, source_key=key, now=now)
        details = ()
        if field_value is not None:
            details = (Detail("secret", "secret", field_value),)
        admission = svc.consolidate(
            acc,
            point,
            Draft(summary, key, scope=scope, details=details, expires_at=expires_at),
            admission_score=1,
            now=now,
        )
        self.assertIsNotNone(admission.memory_id)
        return str(admission.memory_id)


class HandoffExportTests(HandoffTestCase):
    def test_export_read_only_isolation_and_secret_canary(self) -> None:
        visible = self.make(
            "meal",
            f"午饭选猪脚饭 token {API_SK}",
            field_value=SECRET_FIELD,
        )
        other_owner = Access("other", "s", "p", ALL_PERMS)
        self.make("secret-owner", "owner leak", access=other_owner)
        other_project = Access("u", "s", "other-p", ALL_PERMS)
        self.make("proj", "project leak", access=other_project, scope="project")
        other_session = Access("u", "other-s", "p", ALL_PERMS)
        self.make("sess", "session leak", access=other_session, scope="session")
        expired = self.make("old", "expired meal", expires_at=NOW + 10)
        forgotten = self.make("gone", "forgotten meal")
        self.svc.forget_memory(self.access, forgotten, now=NOW)
        kept = self.make("keep", "keep this visible summary")
        newer = self.make("newer", "newer replacement summary")
        self.graph.link(self.access, newer, kept, "supersedes", now=NOW)
        self.graph.link(
            self.access,
            visible,
            newer,
            "supports",
            note=f"see {GITHUB_TOKEN}",
            now=NOW,
        )

        before_tables = _table_names(self.db)
        packet = create_handoff_packet(
            self.svc,
            self.access,
            budget_tokens=4000,
            title="agent-a",
            now=NOW + 20,
        )
        self.assertEqual(packet["schema"], SCHEMA)
        verified = verify_handoff_packet(packet)
        self.assertTrue(verified.valid, verified.errors)
        blob = json.dumps(packet, ensure_ascii=False)
        _assert_no_secrets(blob, API_SK, GITHUB_TOKEN, SECRET_FIELD)
        self.assertIn("[REDACTED:api_sk]", blob)
        summaries = {item["summary"] for item in packet["items"]}
        ids = {item["id"] for item in packet["items"]}
        self.assertIn(visible, ids)
        self.assertIn(newer, ids)
        self.assertNotIn(kept, ids)
        self.assertNotIn(expired, ids)
        self.assertNotIn(forgotten, ids)
        self.assertNotIn("owner leak", summaries)
        self.assertNotIn("project leak", summaries)
        self.assertNotIn("session leak", summaries)
        self.assertNotIn("expired meal", summaries)
        self.assertNotIn("forgotten meal", summaries)
        self.assertTrue(packet["links"])
        self.assertTrue(
            all(SECRET_FIELD not in json.dumps(item) for item in packet["items"])
        )
        self.assertEqual(_table_names(self.db), before_tables)

        fresh = Path(self.temp.name) / "fresh.db"
        MemoryService(fresh)
        fresh_tables = _table_names(fresh)
        empty = create_handoff_packet(
            MemoryService(fresh, read_only=True),
            self.access,
            now=NOW,
        )
        self.assertEqual(empty["item_count"], 0)
        self.assertEqual(_table_names(fresh), fresh_tables)
        self.assertNotIn(GRAPH_TABLE, _table_names(fresh))
        self.assertNotIn(AUDIT_TABLE, _table_names(fresh))

        scoped = create_handoff_packet(
            self.svc,
            self.access,
            scopes=["user"],
            now=NOW + 20,
        )
        self.assertTrue(all(item["scope"] == "user" for item in scoped["items"]))

        queried = create_handoff_packet(
            self.svc,
            self.access,
            query="猪脚饭",
            now=NOW + 20,
        )
        self.assertTrue(any("猪脚饭" in item["summary"] for item in queried["items"]))

        tiny = create_handoff_packet(
            self.svc,
            self.access,
            budget_tokens=32,
            now=NOW + 20,
        )
        self.assertLessEqual(tiny["used_tokens"], 32)
        json.dumps(packet, ensure_ascii=False, allow_nan=False)


class HandoffVerifyImportTests(HandoffTestCase):
    def test_verify_rejects_tamper_schema_and_oversize(self) -> None:
        self.make("meal", "午饭选猪脚饭")
        packet = create_handoff_packet(self.svc, self.access, now=NOW)
        self.assertTrue(verify_handoff_packet(packet).valid)

        tampered_item = json.loads(json.dumps(packet))
        tampered_item["items"][0]["summary"] = "tampered summary"
        bad_item = verify_handoff_packet(tampered_item)
        self.assertFalse(bad_item.valid)
        self.assertTrue(any("integrity" in error for error in bad_item.errors))

        if packet["links"]:
            tampered_link = json.loads(json.dumps(packet))
            tampered_link["links"][0]["relation"] = "contradicts"
            bad_link = verify_handoff_packet(tampered_link)
            self.assertFalse(bad_link.valid)
        else:
            first = self.make("a", "alpha fact")
            second = self.make("b", "beta fact")
            self.graph.link(self.access, first, second, "relates_to", now=NOW)
            linked = create_handoff_packet(self.svc, self.access, now=NOW)
            self.assertTrue(linked["links"])
            tampered_link = json.loads(json.dumps(linked))
            tampered_link["links"][0]["relation"] = "contradicts"
            bad_link = verify_handoff_packet(tampered_link)
            self.assertFalse(bad_link.valid)

        bad_schema = json.loads(json.dumps(packet))
        bad_schema["schema"] = "layered-memory.handoff.v0"
        bad_schema["integrity_sha256"] = canonical_integrity(bad_schema)
        schema_result = verify_handoff_packet(bad_schema)
        self.assertFalse(schema_result.valid)

        oversized = {
            "schema": SCHEMA,
            "items": [],
            "links": [],
            "title": "x" * 1_100_000,
            "integrity_sha256": "0" * 64,
        }
        over = verify_handoff_packet(oversized)
        self.assertFalse(over.valid)

        nan_packet = json.loads(json.dumps(packet))
        nan_packet["created_at"] = float("nan")
        nan_result = verify_handoff_packet(nan_packet)
        self.assertFalse(nan_result.valid)

        nul_packet = json.loads(json.dumps(packet))
        nul_packet["title"] = "bad\x00title"
        nul_result = verify_handoff_packet(nul_packet)
        self.assertFalse(nul_result.valid)

    def test_import_dry_run_round_trip_idempotent_and_audit(self) -> None:
        first = self.make("meal", f"{CANARY_SUMMARY} 午饭选猪脚饭")
        second = self.make("tea", "afternoon tea preference")
        self.graph.link(
            self.access, first, second, "supports", note="pairs well", now=NOW
        )
        packet = create_handoff_packet(
            self.svc, self.access, title="round-trip", now=NOW
        )
        self.assertGreaterEqual(packet["item_count"], 2)
        self.assertGreaterEqual(packet["link_count"], 1)

        dest_db = Path(self.temp.name) / "dest.db"
        dest_svc = MemoryService(dest_db)
        dest_access = Access("v", "s2", "p2", ALL_PERMS)
        before_tables = _table_names(dest_db)
        before_count = _memory_count(dest_db)
        preview = import_handoff_packet(
            dest_svc, dest_access, packet, dry_run=True, now=NOW
        )
        self.assertTrue(preview.dry_run)
        self.assertEqual(preview.planned_create, packet["item_count"])
        self.assertEqual(preview.planned_skip, 0)
        self.assertEqual(preview.planned_links, packet["link_count"])
        self.assertEqual(preview.created, 0)
        self.assertEqual(_memory_count(dest_db), before_count)
        self.assertEqual(_table_names(dest_db), before_tables)
        self.assertNotIn(AUDIT_TABLE, _table_names(dest_db))
        self.assertNotIn(GRAPH_TABLE, _table_names(dest_db))

        imported = import_handoff_packet(
            dest_svc,
            dest_access,
            packet,
            dry_run=False,
            now=NOW,
            surface="api",
        )
        self.assertFalse(imported.dry_run)
        self.assertEqual(imported.created, packet["item_count"])
        self.assertEqual(imported.skipped, 0)
        self.assertEqual(imported.links_created, packet["link_count"])
        exported = create_handoff_packet(dest_svc, dest_access, now=NOW)
        dest_summaries = {item["summary"] for item in exported["items"]}
        self.assertTrue(any(CANARY_SUMMARY in summary for summary in dest_summaries))
        self.assertIn("afternoon tea preference", dest_summaries)
        self.assertGreaterEqual(exported["link_count"], 1)

        again = import_handoff_packet(
            dest_svc, dest_access, packet, dry_run=False, now=NOW + 1
        )
        self.assertEqual(again.created, 0)
        self.assertEqual(again.skipped, packet["item_count"])
        self.assertEqual(_memory_count(dest_db), imported.created)

        events = AuditLog(dest_svc).query(dest_access, action="handoff_import")
        self.assertGreaterEqual(len(events), 1)
        detail = events[0].detail
        encoded = json.dumps(detail, ensure_ascii=False)
        self.assertNotIn(CANARY_SUMMARY, encoded)
        self.assertNotIn("afternoon tea preference", encoded)
        self.assertEqual(detail["created"], imported.created)
        self.assertEqual(detail["dry_run"], False)
        self.assertNotIn("summary", detail)
        self.assertNotIn("packet", detail)

        with self.assertRaises(ValueError):
            tampered = json.loads(json.dumps(packet))
            tampered["items"][0]["summary"] = "nope"
            import_handoff_packet(dest_svc, dest_access, tampered, dry_run=True, now=NOW)

        reader = Access("v", "s2", "p2", frozenset({"conversation:read"}))
        with self.assertRaises(PermissionError):
            import_handoff_packet(
                dest_svc, reader, packet, dry_run=False, now=NOW
            )


class HandoffSurfaceTests(HandoffTestCase):
    def test_cli_export_verify_import(self) -> None:
        self.make("cli", "cli handoff memory about tea")
        packet_path = Path(self.temp.name) / "packet.json"
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW),
        ]
        code, out, err = _cli(
            base + [
                "handoff", "export",
                "--budget-tokens", "4000",
                "--title", "cli-export",
                "--output", str(packet_path),
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        exported = json.loads(out)
        self.assertEqual(exported["schema"], SCHEMA)
        self.assertTrue(packet_path.is_file())

        code, out, err = _cli(["handoff", "verify", "--input", str(packet_path), "--json"])
        self.assertEqual(code, 0, err)
        verified = json.loads(out)
        self.assertTrue(verified["valid"])

        tampered_path = Path(self.temp.name) / "tampered.json"
        tampered = json.loads(packet_path.read_text(encoding="utf-8"))
        tampered["items"][0]["summary"] = "tampered cli"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        code, out, err = _cli(
            ["handoff", "verify", "--input", str(tampered_path), "--json"]
        )
        self.assertEqual(code, 1, err)
        self.assertFalse(json.loads(out)["valid"])

        dest = Path(self.temp.name) / "cli-dest.db"
        MemoryService(dest)
        dest_base = [
            "--db", str(dest), "--owner", "v", "--session", "s2",
            "--project", "p2", "--now", str(NOW),
        ]
        before = _memory_count(dest)
        code, out, err = _cli(
            dest_base + ["handoff", "import", "--input", str(packet_path), "--json"]
        )
        self.assertEqual(code, 0, err)
        preview = json.loads(out)
        self.assertTrue(preview["dry_run"])
        self.assertGreaterEqual(preview["planned_create"], 1)
        self.assertEqual(_memory_count(dest), before)
        self.assertNotIn(AUDIT_TABLE, _table_names(dest))

        code, out, err = _cli(
            dest_base
            + ["handoff", "import", "--input", str(packet_path), "--execute", "--json"]
        )
        self.assertEqual(code, 0, err)
        executed = json.loads(out)
        self.assertFalse(executed["dry_run"])
        self.assertGreaterEqual(executed["created"], 1)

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

    def test_web_handoff_export_verify_import(self) -> None:
        self.make("web", f"web handoff {API_SK}")
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-handoff",
            initial_now=NOW,
        )
        host, port = self._start(app)
        status, denied = self._json(
            host, port, "POST", "/api/handoff/export", body={}
        )
        self.assertEqual(status, 403)
        before = _table_names(self.db)
        status, exported = self._json(
            host,
            port,
            "POST",
            "/api/handoff/export",
            token="tok-handoff",
            body={"budget_tokens": 4000, "title": "web"},
        )
        self.assertEqual(status, 200, exported)
        self.assertTrue(exported["ok"])
        self.assertEqual(exported["schema"], SCHEMA)
        _assert_no_secrets(json.dumps(exported), API_SK)
        self.assertEqual(_table_names(self.db), before)

        packet = {
            key: exported[key]
            for key in exported
            if key not in {"ok", "dropped_permissions"}
        }
        status, verified = self._json(
            host,
            port,
            "POST",
            "/api/handoff/verify",
            token="tok-handoff",
            body={"packet": packet},
        )
        self.assertEqual(status, 200, verified)
        self.assertTrue(verified["valid"])
        status, path_denied = self._json(
            host,
            port,
            "POST",
            "/api/handoff/verify",
            token="tok-handoff",
            body={"packet": packet, "input": "/tmp/packet.json"},
        )
        self.assertEqual(status, 400)

        dest = Path(self.temp.name) / "web-dest.db"
        dest_app = MemoryWebApp(
            dest,
            owner="v",
            default_session="s2",
            default_project="p2",
            operator_token="tok-dest",
            initial_now=NOW,
        )
        dest_host, dest_port = self._start(dest_app)
        before_count = _memory_count(dest)
        status, preview = self._json(
            dest_host,
            dest_port,
            "POST",
            "/api/handoff/import",
            token="tok-dest",
            body={"packet": packet},
        )
        self.assertEqual(status, 200, preview)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(_memory_count(dest), before_count)
        status, file_denied = self._json(
            dest_host,
            dest_port,
            "POST",
            "/api/handoff/import",
            token="tok-dest",
            body={"packet": packet, "path": "/etc/passwd"},
        )
        self.assertEqual(status, 400)
        status, executed = self._json(
            dest_host,
            dest_port,
            "POST",
            "/api/handoff/import",
            token="tok-dest",
            body={"packet": packet, "dry_run": False},
        )
        self.assertEqual(status, 200, executed)
        self.assertGreaterEqual(executed["created"], 1)

    def _server(self, *, read_only: bool = False, service: MemoryService | None = None, access: Access | None = None) -> McpMemoryServer:
        acc = self.access if access is None else access
        bound = bind_access(
            owner=acc.owner,
            session=acc.session,
            project=acc.project,
            permissions=tuple(acc.permissions),
            read_only=read_only,
        )
        svc = self.svc if service is None else service
        config = ServerConfig(
            db=str(svc.path),
            access=bound,
            read_only=read_only,
            max_message_bytes=1_048_576,
            now=NOW,
        )
        server = McpMemoryServer(config, service=svc)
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

    def test_mcp_handoff_read_only_and_privilege_rejection(self) -> None:
        self.make("mcp", "mcp handoff memory about rice")
        writer = self._server()
        exported = _mcp_payload(
            self._call(writer, "memory_handoff_export", {"budget_tokens": 4000})
        )
        self.assertEqual(exported["schema"], SCHEMA)
        verified = _mcp_payload(
            self._call(writer, "memory_handoff_verify", {"packet": exported})
        )
        self.assertTrue(verified["valid"])
        preview = _mcp_payload(
            self._call(writer, "memory_handoff_import", {"packet": exported})
        )
        self.assertTrue(preview["dry_run"])

        dest_db = Path(self.temp.name) / "mcp-dest.db"
        dest_svc = MemoryService(dest_db)
        dest_access = Access("v", "s2", "p2", ALL_PERMS)
        dest_writer = self._server(service=dest_svc, access=dest_access)
        executed = _mcp_payload(
            self._call(
                dest_writer,
                "memory_handoff_import",
                {"packet": exported, "dry_run": False},
            )
        )
        self.assertGreaterEqual(executed["created"], 1)

        reader = self._server(read_only=True)
        allowed_export = self._call(reader, "memory_handoff_export", {})
        self.assertFalse(allowed_export["result"]["isError"])
        allowed_verify = self._call(
            reader, "memory_handoff_verify", {"packet": exported}
        )
        self.assertFalse(allowed_verify["result"]["isError"])
        allowed_preview = self._call(
            reader, "memory_handoff_import", {"packet": exported}
        )
        self.assertFalse(allowed_preview["result"]["isError"])
        denied = self._call(
            reader,
            "memory_handoff_import",
            {"packet": exported, "dry_run": False},
        )
        self.assertTrue(denied["result"]["isError"])

        for tool, args in (
            ("memory_handoff_export", {"owner": "other"}),
            ("memory_handoff_export", {"permissions": ["memory:write"]}),
            ("memory_handoff_export", {"now": NOW}),
            ("memory_handoff_verify", {"owner": "other", "packet": exported}),
            ("memory_handoff_verify", {"now": NOW, "packet": exported}),
            ("memory_handoff_import", {"owner": "other", "packet": exported}),
            ("memory_handoff_import", {"permissions": ["memory:write"], "packet": exported}),
            ("memory_handoff_import", {"now": NOW, "packet": exported}),
            ("memory_handoff_import", {"path": "/tmp/x.json", "packet": exported}),
        ):
            response = self._call(writer, tool, args)
            self.assertTrue(response["result"]["isError"], (tool, args, response))

    def test_suppress_and_internal_links_handle_over_500_ids(self) -> None:
        from layered_memory.handoff import _VisibleMemory, _internal_links, _suppress_superseded

        conn = sqlite3.connect(self.db)
        try:
            conn.execute(
                f"""CREATE TABLE IF NOT EXISTS {GRAPH_TABLE} (
                    owner TEXT NOT NULL, src_id TEXT NOT NULL, dst_id TEXT NOT NULL,
                    relation TEXT NOT NULL, weight REAL NOT NULL, note TEXT NOT NULL,
                    created REAL NOT NULL, PRIMARY KEY (owner, src_id, dst_id, relation)
                )"""
            )
            conn.execute(
                f"INSERT INTO {GRAPH_TABLE} VALUES (?, ?, ?, 'supersedes', 1.0, 'n', ?)",
                ("u", "m-0001", "m-0520", NOW),
            )
            conn.commit()
        finally:
            conn.close()
        candidates = [
            _VisibleMemory(
                memory_id=f"m-{i:04d}",
                scope="user",
                key=f"k-{i:04d}",
                summary="s",
                started=NOW,
                score=1.0,
                permanent=False,
            )
            for i in range(550)
        ]
        kept = _suppress_superseded(self.db, "u", candidates)
        self.assertEqual(len(kept), 549)
        self.assertNotIn("m-0520", {c.memory_id for c in kept})
        links = _internal_links(self.db, "u", {c.memory_id for c in candidates}, redact_secrets=True)
        self.assertEqual(len(links), 1)
        self.assertEqual((links[0]["src_id"], links[0]["dst_id"]), ("m-0001", "m-0520"))
