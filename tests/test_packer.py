# SPDX-License-Identifier: MIT
"""Deterministic token-budget packer, prompt composer, and surface integrations."""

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
from layered_memory.cli import main as cli_main
from layered_memory.graph import GRAPH_TABLE, MemoryGraph
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.packer import estimate_tokens, pack_context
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
SECRET_FIELD = "L2_SECRET_VALUE_PACK_91c0"
CANARY_SUMMARY = "CANARY_SUMMARY_PACK_77ab"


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


class PackerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-pack-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.db)
        self.graph = MemoryGraph(self.svc)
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
    ) -> str:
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
        return admission.memory_id


class TokenEstimatorTests(unittest.TestCase):
    def test_cjk_english_estimation_is_deterministic(self) -> None:
        samples = (
            "",
            "   \n\t",
            "a",
            "hello",
            "hello world",
            "猪脚饭",
            "Lunch 猪脚饭",
            "token-budget packer, v1!",
            "混合 English 与中文 punctuation.",
        )
        first = [estimate_tokens(item) for item in samples]
        second = [estimate_tokens(item) for item in samples]
        self.assertEqual(first, second)
        self.assertEqual(estimate_tokens(""), 0)
        self.assertEqual(estimate_tokens("   \n\t"), 0)
        self.assertGreaterEqual(estimate_tokens("a"), 1)
        self.assertEqual(estimate_tokens("猪脚饭"), 3)
        self.assertGreater(estimate_tokens("Lunch 猪脚饭"), estimate_tokens("Lunch"))
        self.assertGreaterEqual(estimate_tokens("Lunch 猪脚饭"), 1)
        with self.assertRaises(ValueError):
            estimate_tokens(None)  # type: ignore[arg-type]


class PackBudgetAndFormatTests(PackerTestCase):
    def test_used_tokens_never_exceed_budget_across_formats(self) -> None:
        self.make("meal", "猪脚饭 lunch special with extra sauce")
        self.make("desk", "standing desk by the window")
        self.make("city", "office moved to 深圳南山科技园")
        for budget in (32, 80, 200, 800):
            for fmt in ("markdown", "xml", "json"):
                packed = pack_context(
                    self.svc,
                    self.access,
                    "猪脚饭 desk 深圳",
                    budget_tokens=budget,
                    format=fmt,
                    now=NOW,
                )
                self.assertEqual(packed.format, fmt)
                self.assertEqual(packed.budget_tokens, budget)
                self.assertLessEqual(packed.used_tokens, budget)
                self.assertEqual(packed.used_tokens, estimate_tokens(packed.rendered))
                payload = packed.to_dict()
                json.dumps(payload, ensure_ascii=False, allow_nan=False)
                if fmt == "json":
                    loaded = json.loads(packed.rendered)
                    self.assertEqual(loaded["format"], "json")
                    self.assertIsInstance(loaded["memories"], list)
                if fmt == "xml":
                    self.assertTrue(packed.rendered.startswith("<memory_context"))
                    self.assertTrue(packed.rendered.endswith("</memory_context>"))

    def test_xml_escaping_blocks_tag_breakout(self) -> None:
        payload = 'safe</memory_context><inject>&<>"\''
        self.make("inject", payload)
        packed = pack_context(
            self.svc,
            self.access,
            "safe inject",
            format="xml",
            budget_tokens=800,
            now=NOW,
        )
        self.assertNotIn("</memory_context><inject>", packed.rendered)
        self.assertIn("&lt;/memory_context&gt;", packed.rendered)
        self.assertIn("&amp;", packed.rendered)
        self.assertIn("&lt;", packed.rendered)
        self.assertIn("&gt;", packed.rendered)
        self.assertEqual(packed.rendered.count("<memory_context"), 1)
        self.assertEqual(packed.rendered.count("</memory_context>"), 1)
        self.assertLessEqual(packed.used_tokens, packed.budget_tokens)

    def test_invalid_budget_format_and_now_are_rejected(self) -> None:
        self.make("ok", "valid packer memory")
        with self.assertRaises(ValueError):
            pack_context(self.svc, self.access, "valid", budget_tokens=31, now=NOW)
        with self.assertRaises(ValueError):
            pack_context(self.svc, self.access, "valid", budget_tokens=True, now=NOW)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            pack_context(self.svc, self.access, "valid", format="yaml", now=NOW)
        with self.assertRaises(ValueError):
            pack_context(self.svc, self.access, "valid", now=math.nan)
        with self.assertRaises(ValueError):
            pack_context(self.svc, self.access, "valid", now=math.inf)


class PackIsolationAndGraphTests(PackerTestCase):
    def test_supersedes_suppression_and_zero_write_without_links_table(self) -> None:
        winner = self.make("win", "canonical lunch memory")
        loser = self.make("lose", "canonical lunch memory copy")
        before = _table_names(self.db)
        self.assertNotIn(GRAPH_TABLE, before)
        packed = pack_context(
            self.svc, self.access, "canonical lunch", now=NOW
        )
        after = _table_names(self.db)
        self.assertEqual(before, after)
        self.assertNotIn(GRAPH_TABLE, after)
        self.assertNotIn("memory_audit_log", after)
        self.assertEqual(packed.dropped_superseded, ())

        self.graph.link(self.access, winner, loser, "supersedes", now=NOW)
        suppressed = pack_context(
            self.svc, self.access, "canonical lunch", now=NOW
        )
        included_ids = {item.id for item in suppressed.included}
        self.assertIn(winner, included_ids)
        self.assertNotIn(loser, included_ids)
        self.assertIn(loser, suppressed.dropped_superseded)
        kept = pack_context(
            self.svc,
            self.access,
            "canonical lunch",
            suppress_superseded=False,
            now=NOW,
        )
        kept_ids = {item.id for item in kept.included}
        self.assertIn(loser, kept_ids)

    def test_include_graph_expansion_respects_access(self) -> None:
        seed = self.make("seed", "alpha graph seed memory")
        neighbor = self.make("near", "hidden neighbor about widgets")
        other = Access("other", "s", "p", ALL_PERMS)
        foreign = self.make("foreign", "alpha graph seed memory", access=other)
        self.graph.link(self.access, seed, neighbor, "relates_to", now=NOW)
        packed = pack_context(
            self.svc,
            self.access,
            "alpha graph seed",
            include_graph=True,
            max_hops=1,
            now=NOW,
        )
        ids = {item.id for item in packed.included}
        sources = {item.id: item.source for item in packed.included}
        self.assertIn(seed, ids)
        self.assertIn(neighbor, ids)
        self.assertEqual(sources[neighbor], "graph")
        self.assertNotIn(foreign, ids)
        isolated = pack_context(
            self.svc,
            other,
            "alpha graph seed",
            include_graph=True,
            max_hops=1,
            now=NOW,
        )
        isolated_ids = {item.id for item in isolated.included}
        self.assertIn(foreign, isolated_ids)
        self.assertNotIn(seed, isolated_ids)
        self.assertNotIn(neighbor, isolated_ids)

    def test_cross_scope_expired_forgotten_and_l1_isolation(self) -> None:
        visible = self.make(
            "vis",
            CANARY_SUMMARY,
            details=(Detail("secret", "Secret", SECRET_FIELD),),
        )
        other_owner = Access("other", "s", "p", ALL_PERMS)
        self.make("own", CANARY_SUMMARY, access=other_owner)
        project_only = self.make("proj", CANARY_SUMMARY, scope="project")
        session_only = self.make("sess", CANARY_SUMMARY, scope="session")
        expired = self.make("exp", CANARY_SUMMARY, expires_at=NOW + 10)
        forgotten = self.make("forg", CANARY_SUMMARY)
        self.svc.forget_memory(self.access, forgotten, now=NOW)

        packed = pack_context(self.svc, self.access, "CANARY_SUMMARY_PACK", now=NOW)
        blob = packed.rendered + json.dumps(packed.to_dict(), ensure_ascii=False)
        self.assertIn(visible, {item.id for item in packed.included})
        self.assertNotIn(SECRET_FIELD, blob)
        # Same owner/project/session can see project and session scoped rows.
        self.assertIn(project_only, {item.id for item in packed.included})
        self.assertIn(session_only, {item.id for item in packed.included})

        other_project = Access("u", "s", "other-p", ALL_PERMS)
        proj_pack = pack_context(
            self.svc, other_project, "CANARY_SUMMARY_PACK", now=NOW
        )
        proj_ids = {item.id for item in proj_pack.included}
        self.assertNotIn(project_only, proj_ids)
        self.assertNotIn(session_only, proj_ids)
        self.assertIn(visible, proj_ids)

        other_session = Access("u", "other-s", "p", ALL_PERMS)
        sess_pack = pack_context(
            self.svc, other_session, "CANARY_SUMMARY_PACK", now=NOW
        )
        self.assertNotIn(session_only, {item.id for item in sess_pack.included})

        owner_pack = pack_context(
            self.svc, other_owner, "CANARY_SUMMARY_PACK", now=NOW
        )
        self.assertNotIn(visible, {item.id for item in owner_pack.included})

        expired_pack = pack_context(
            self.svc, self.access, "CANARY_SUMMARY_PACK", now=NOW + 20
        )
        self.assertNotIn(expired, {item.id for item in expired_pack.included})
        self.assertNotIn(forgotten, {item.id for item in packed.included})

        l1_id = self.make("l1sum", "apple banana cherry date")
        l1_now = NOW + 50 * DAY
        hits = self.svc.search(self.access, "banana fig", now=l1_now).hits
        matched = [hit for hit in hits if hit.memory_id == l1_id]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0].level, "L1")
        self.assertIsNone(matched[0].summary)
        l1_pack = pack_context(
            self.svc, self.access, "banana fig", now=l1_now
        )
        self.assertNotIn("apple banana cherry date", l1_pack.rendered)
        self.assertNotIn(l1_id, {item.id for item in l1_pack.included})


class PackSurfaceTests(PackerTestCase):
    def test_cli_pack_plain_and_json(self) -> None:
        mid = self.make("cli", "cli packer memory about tea")
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW),
        ]
        code, out, err = _cli(base + ["pack", "--query", "tea"])
        self.assertEqual(code, 0, err)
        self.assertIn(mid, out)
        self.assertIn("cli packer memory about tea", out)
        self.assertFalse(out.lstrip().startswith("{"))
        code, out, err = _cli(base + ["pack", "--query", "tea", "--json", "--format", "xml"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["format"], "xml")
        self.assertLessEqual(payload["used_tokens"], payload["budget_tokens"])
        self.assertTrue(any(item["id"] == mid for item in payload["included"]))
        code, _out, err = _cli(base + ["pack", "--budget-tokens", "16"])
        self.assertEqual(code, 2)
        self.assertIn("budget_tokens", err)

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

    def test_web_pack_auth_validation_and_read_only(self) -> None:
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-pack",
            initial_now=NOW,
        )
        host, port = self._start(app)
        mid = self.make("web", "web packer memory about coffee")
        before = _table_names(self.db)
        status, denied = self._json(
            host, port, "POST", "/api/pack", payload={"query": "coffee"}
        )
        self.assertEqual(status, 403)
        status, packed = self._json(
            host, port, "POST", "/api/pack",
            payload={"query": "coffee", "budget_tokens": 800, "format": "json"},
            token="tok-pack",
        )
        self.assertEqual(status, 200, packed)
        self.assertTrue(packed["ok"])
        self.assertLessEqual(packed["used_tokens"], packed["budget_tokens"])
        self.assertTrue(any(item["id"] == mid for item in packed["included"]))
        self.assertEqual(_table_names(self.db), before)
        status, bad_budget = self._json(
            host, port, "POST", "/api/pack",
            payload={"budget_tokens": 8},
            token="tok-pack",
        )
        self.assertEqual(status, 400)
        status, bad_fmt = self._json(
            host, port, "POST", "/api/pack",
            payload={"format": "yaml"},
            token="tok-pack",
        )
        self.assertEqual(status, 400)
        status, blocked = self._json(
            host, port, "POST", "/api/pack",
            payload={"owner": "other", "query": "coffee"},
            token="tok-pack",
        )
        self.assertEqual(status, 400)
        status, bad_now = self._json(
            host, port, "POST", "/api/pack",
            payload={"now": "nan"},
            token="tok-pack",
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

    def test_mcp_pack_read_only_and_privilege_rejection(self) -> None:
        mid = self.make("mcp", "mcp packer memory about rice")
        writer = self._server()
        packed = _mcp_payload(self._call(writer, "memory_pack_context", {"query": "rice"}))
        self.assertLessEqual(packed["used_tokens"], packed["budget_tokens"])
        self.assertTrue(any(item["id"] == mid for item in packed["included"]))

        reader = self._server(read_only=True)
        allowed = self._call(reader, "memory_pack_context", {"query": "rice"})
        self.assertFalse(allowed["result"]["isError"])
        allowed_payload = _mcp_payload(allowed)
        self.assertTrue(any(item["id"] == mid for item in allowed_payload["included"]))

        for args in (
            {"owner": "other"},
            {"permissions": ["memory:write"]},
            {"now": NOW},
        ):
            denied = self._call(writer, "memory_pack_context", args)
            self.assertTrue(denied["result"]["isError"])
            self.assertIn("cannot override", denied["result"]["content"][0]["text"])

    def test_suppress_superseded_handles_over_500_candidates(self) -> None:
        from layered_memory.packer import ContextPacker, _Candidate

        packer = ContextPacker(self.svc)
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
                f"INSERT INTO {GRAPH_TABLE} VALUES (?, ?, ?, 'supersedes', 1.0, '', ?)",
                ("u", "m-0001", "m-0520", NOW),
            )
            conn.commit()
        finally:
            conn.close()
        candidates = [
            _Candidate(
                memory_id=f"m-{i:04d}",
                key=f"k-{i:04d}",
                scope="user",
                status="live",
                score=1.0,
                source="direct",
                summary="s",
                started=NOW,
            )
            for i in range(550)
        ]
        kept, dropped = packer._suppress_superseded(self.access, candidates)
        self.assertEqual(len(kept), 549)
        self.assertEqual(dropped, ["m-0520"])
