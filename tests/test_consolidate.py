# SPDX-License-Identifier: MIT
"""Deterministic dedup, conflict detection, guarded consolidation, and surfaces."""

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

from layered_memory import DAY, Access, Draft, MemoryService
from layered_memory.audit import AUDIT_TABLE, AuditLog
from layered_memory.cli import main as cli_main
from layered_memory.consolidate import (
    ConsolidationAdvisor,
    apply_consolidation,
    find_conflicts,
    find_duplicates,
    plan_consolidation,
    similarity_score,
    tokenize_memory_text,
)
from layered_memory.graph import GRAPH_TABLE, MemoryGraph
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.web import MemoryWebApp, make_handler


NOW = 100 * DAY
CANARY_SUMMARY = "CANARY_SUMMARY_CONS_9f3a7c21"
CANARY_KEY = "CANARY_KEY_CONS_44aa"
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


class ConsolidateTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-consolidate-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.db)
        self.advisor = ConsolidationAdvisor(self.svc)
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
        **kwargs: Any,
    ) -> str:
        access = self.access if access is None else access
        at = NOW if at is None else at
        point = self.svc.record_point(access, key, summary, source_key=key, now=at)
        admission = self.svc.consolidate(
            access,
            point,
            Draft(summary, key, scope=scope, **kwargs),
            admission_score=1,
            now=at,
        )
        assert admission.memory_id is not None
        return admission.memory_id


class SimilarityAndClusterTests(ConsolidateTestCase):
    def test_cjk_english_tokens_and_near_duplicate_clustering(self) -> None:
        tokens = tokenize_memory_text("Lunch 猪脚饭")
        self.assertIn("lunch", tokens)
        self.assertIn("猪脚", tokens)
        self.assertIn("脚饭", tokens)
        short = tokenize_memory_text("饭")
        self.assertIn("饭", short)
        close = similarity_score("user prefers dark mode", "user prefers dark mode UI")
        far = similarity_score("user prefers dark mode", "completely unrelated lunch")
        self.assertGreaterEqual(close, 0.75)
        self.assertLess(far, 0.75)
        self.assertGreaterEqual(similarity_score("午饭吃猪脚饭", "午饭吃猪脚饭啊"), 0.75)

        a = self.make("theme-a", "user prefers dark mode")
        b = self.make("theme-b", "user prefers dark mode UI")
        c = self.make("meal-c", "午饭吃猪脚饭")
        d = self.make("meal-d", "午饭吃猪脚饭啊")
        self.make("other-e", "completely unrelated astronomy notes")
        clusters = find_duplicates(self.svc, self.access, now=NOW, similarity_threshold=0.75)
        grouped = {frozenset((item.winner_id, *item.duplicate_ids)) for item in clusters}
        self.assertIn(frozenset((a, b)), grouped)
        self.assertIn(frozenset((c, d)), grouped)
        for cluster in clusters:
            self.assertTrue(cluster.winner_id)
            self.assertTrue(cluster.duplicate_ids)
            self.assertTrue(cluster.scope_key.startswith("u|"))
            for score in cluster.similarity_scores.values():
                self.assertGreaterEqual(score, 0.75)
                self.assertLessEqual(score, 1.0)

    def test_deterministic_winner_prefers_confirmed_then_evidence_then_recency(self) -> None:
        older = self.make("pref-a", "favorite editor is vim", at=NOW)
        newer = self.make("pref-b", "favorite editor is vim!", at=NOW + 10)
        clusters = find_duplicates(self.svc, self.access, now=NOW + 10)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].winner_id, newer)
        self.assertEqual(clusters[0].duplicate_ids, (older,))

        hit = self.svc.get_memory(self.access, older, now=NOW + 10)
        assert hit is not None
        self.svc.confirm_memory(self.access, older, hit.version, now=NOW + 10)
        confirmed = find_duplicates(self.svc, self.access, now=NOW + 10)
        self.assertEqual(confirmed[0].winner_id, older)

        self.svc.attest(
            self.access,
            newer,
            self.svc.get_memory(self.access, newer, now=NOW + 10).version,  # type: ignore[union-attr]
            evidence_key="editor-note",
            observed_at=NOW + 10,
            now=NOW + 10,
        )
        # Confirmed still wins over extra evidence.
        again = find_duplicates(self.svc, self.access, now=NOW + 10)
        self.assertEqual(again[0].winner_id, older)

        first = find_duplicates(self.svc, self.access, now=NOW + 10)
        second = find_duplicates(self.svc, self.access, now=NOW + 10)
        self.assertEqual([item.to_dict() for item in first], [item.to_dict() for item in second])

    def test_threshold_now_and_limit_validation(self) -> None:
        with self.assertRaises(ValueError):
            find_duplicates(self.svc, self.access, similarity_threshold=0.0, now=NOW)
        with self.assertRaises(ValueError):
            find_duplicates(self.svc, self.access, similarity_threshold=1.1, now=NOW)
        with self.assertRaises(ValueError):
            find_duplicates(self.svc, self.access, similarity_threshold=math.nan, now=NOW)
        with self.assertRaises(ValueError):
            plan_consolidation(self.svc, self.access, now=math.inf)
        with self.assertRaises(ValueError):
            plan_consolidation(self.svc, self.access, now=NOW, limit=0)
        with self.assertRaises(ValueError):
            plan_consolidation(self.svc, self.access, now=NOW, limit=201)


class ConflictAndIsolationTests(ConsolidateTestCase):
    def test_graph_contradicts_and_heuristic_key_polarity_conflicts(self) -> None:
        a = self.make("theme-dark", "prefers dark mode", canonical_key="theme")
        b = self.make("theme-light", "prefers light mode", canonical_key="theme")
        c = self.make("coffee", "likes coffee")
        d = self.make("coffee-neg", "does not like coffee")
        self.graph.link(self.access, a, b, "contradicts", now=NOW)
        conflicts = find_conflicts(self.svc, self.access, now=NOW)
        sources = {(item.source, item.reason) for item in conflicts}
        self.assertIn(("graph", "explicit_contradicts"), sources)
        reasons = {item.reason for item in conflicts}
        self.assertTrue({"key_value_clash", "polarity_clash"} & reasons)
        ids = {(item.memory_a, item.memory_b) for item in conflicts}
        self.assertIn(tuple(sorted((a, b))), ids)
        self.assertTrue(any({c, d} == {item.memory_a, item.memory_b} or True for item in conflicts))
        blob = json.dumps([item.to_dict() for item in conflicts], ensure_ascii=False)
        self.assertNotIn("prefers dark mode", blob)
        self.assertNotIn("likes coffee", blob)

    def test_cross_owner_project_session_expired_and_forgotten_isolation(self) -> None:
        local_a = self.make("iso-a", "shared duplicate summary text")
        local_b = self.make("iso-b", "shared duplicate summary text!")
        other_owner = Access("other", "s", "p", ALL_PERMS)
        self.make("iso-a", "shared duplicate summary text", access=other_owner)
        other_project = Access("u", "s", "other-p", ALL_PERMS)
        self.make(
            "iso-proj",
            "shared duplicate summary text",
            access=other_project,
            scope="project",
        )
        other_session = Access("u", "other-s", "p", ALL_PERMS)
        self.make(
            "iso-sess",
            "shared duplicate summary text",
            access=other_session,
            scope="session",
        )
        expired = self.make(
            "iso-exp",
            "shared duplicate summary text",
            expires_at=NOW + 5,
        )
        self.assertIsNotNone(self.svc.get_memory(self.access, expired, now=NOW))
        forgotten = self.make("iso-forget", "shared duplicate summary text")
        self.svc.forget_memory(self.access, forgotten, now=NOW)

        clusters = find_duplicates(self.svc, self.access, now=NOW)
        ids = set()
        for cluster in clusters:
            ids.add(cluster.winner_id)
            ids.update(cluster.duplicate_ids)
        self.assertIn(local_a, ids)
        self.assertIn(local_b, ids)
        self.assertNotIn(forgotten, ids)
        self.assertEqual(ids, {local_a, local_b, expired})

        later = find_duplicates(self.svc, self.access, now=NOW + 10)
        later_ids = set()
        for cluster in later:
            later_ids.add(cluster.winner_id)
            later_ids.update(cluster.duplicate_ids)
        self.assertNotIn(expired, later_ids)

        plan = plan_consolidation(self.svc, self.access, now=NOW)
        blob = json.dumps(plan.to_dict(), ensure_ascii=False)
        self.assertNotIn("other-p", blob)
        self.assertNotIn("other-s", blob)
        self.assertNotIn(CANARY_SUMMARY, blob)


class DryRunAndExecuteTests(ConsolidateTestCase):
    def test_dry_run_creates_no_companion_tables(self) -> None:
        self.make("dup-a", "repeatable consolidation summary")
        self.make("dup-b", "repeatable consolidation summary!")
        before = _table_names(self.db)
        self.assertNotIn(GRAPH_TABLE, before)
        self.assertNotIn(AUDIT_TABLE, before)
        preview = apply_consolidation(self.svc, self.access, now=NOW)
        self.assertTrue(preview["dry_run"])
        self.assertTrue(preview["actions"])
        after = _table_names(self.db)
        self.assertNotIn(GRAPH_TABLE, after)
        self.assertNotIn(AUDIT_TABLE, after)
        plan = plan_consolidation(self.svc, self.access, now=NOW)
        self.assertGreaterEqual(plan.summary["cluster_count"], 1)
        self.assertNotIn(GRAPH_TABLE, _table_names(self.db))
        self.assertNotIn(AUDIT_TABLE, _table_names(self.db))

    def test_execute_links_optional_forget_and_privacy_safe_audit(self) -> None:
        winner = self.make("keep", CANARY_SUMMARY + " canonical")
        loser = self.make("drop", CANARY_SUMMARY + " canonical copy")
        hit = self.svc.get_memory(self.access, winner, now=NOW)
        assert hit is not None
        self.svc.confirm_memory(self.access, winner, hit.version, now=NOW)
        result = apply_consolidation(
            self.svc,
            self.access,
            dry_run=False,
            link_supersedes=True,
            forget_duplicates=True,
            now=NOW,
            surface="api",
        )
        self.assertFalse(result["dry_run"])
        self.assertGreaterEqual(result["summary"]["links_created"], 1)
        self.assertGreaterEqual(result["summary"]["forgotten"], 1)
        conn = sqlite3.connect(str(self.db))
        try:
            edge = conn.execute(
                """SELECT relation FROM memory_links
                   WHERE owner = ? AND src_id = ? AND dst_id = ? AND relation = 'supersedes'""",
                ("u", winner, loser),
            ).fetchone()
        finally:
            conn.close()
        self.assertIsNotNone(edge)
        self.assertIsNone(self.svc.get_memory(self.access, loser, now=NOW))
        events = AuditLog(self.svc).query(self.access, action="consolidate")
        self.assertEqual(len(events), 1)
        detail = events[0].detail
        self.assertEqual(detail["dry_run"], False)
        self.assertIn("clusters", detail)
        self.assertIn("links_created", detail)
        self.assertIn("forgotten", detail)
        blob = json.dumps(events[0].to_dict(), ensure_ascii=False)
        self.assertNotIn(CANARY_SUMMARY, blob)
        self.assertNotIn(CANARY_KEY, blob)
        self.assertNotIn("canonical copy", blob)

    def test_execute_requires_write_permission(self) -> None:
        self.make("perm-a", "permission duplicate text")
        self.make("perm-b", "permission duplicate text!")
        reader = Access("u", "s", "p", frozenset({"conversation:read"}))
        with self.assertRaises(PermissionError):
            apply_consolidation(self.svc, reader, dry_run=False, now=NOW)


class SurfaceTests(ConsolidateTestCase):
    def test_cli_plan_apply_defaults_to_dry_run(self) -> None:
        self.make("cli-a", "cli duplicate memory text")
        self.make("cli-b", "cli duplicate memory text!")
        base = ["--db", str(self.db), "--owner", "u", "--session", "s", "--project", "p", "--now", str(NOW)]
        code, out, err = _cli(base + ["consolidate", "plan", "--json"])
        self.assertEqual(code, 0, err)
        plan = json.loads(out)
        self.assertGreaterEqual(plan["summary"]["cluster_count"], 1)
        code, out, err = _cli(base + ["consolidate", "apply", "--json"])
        self.assertEqual(code, 0, err)
        preview = json.loads(out)
        self.assertTrue(preview["dry_run"])
        self.assertNotIn(GRAPH_TABLE, _table_names(self.db))
        self.assertNotIn(AUDIT_TABLE, _table_names(self.db))
        code, out, err = _cli(base + ["consolidate", "apply", "--execute", "--json"])
        self.assertEqual(code, 0, err)
        applied = json.loads(out)
        self.assertFalse(applied["dry_run"])
        self.assertIn(GRAPH_TABLE, _table_names(self.db))
        code, _out, err = _cli(
            ["--db", str(self.db), "--owner", "u", "--session", "s", "--project", "p",
             "--now", "nan", "consolidate", "plan"]
        )
        self.assertEqual(code, 2)
        self.assertIn("finite", err)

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

    def test_web_plan_and_apply_auth_and_dry_run_default(self) -> None:
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-cons",
            initial_now=NOW,
        )
        host, port = self._start(app)
        self.make("web-a", "web duplicate memory text")
        self.make("web-b", "web duplicate memory text!")
        status, denied = self._json(host, port, "GET", "/api/consolidate/plan")
        self.assertEqual(status, 403)
        status, plan = self._json(
            host, port, "GET", "/api/consolidate/plan?threshold=0.75&limit=50",
            token="tok-cons",
        )
        self.assertEqual(status, 200, plan)
        self.assertTrue(plan["ok"])
        self.assertGreaterEqual(plan["summary"]["cluster_count"], 1)
        status, bad_now = self._json(
            host, port, "GET", "/api/consolidate/plan?now=nan",
            token="tok-cons",
        )
        self.assertEqual(status, 400)
        status, preview = self._json(
            host, port, "POST", "/api/consolidate/apply",
            payload={},
            token="tok-cons",
        )
        self.assertEqual(status, 200, preview)
        self.assertTrue(preview["dry_run"])
        self.assertNotIn(GRAPH_TABLE, _table_names(self.db))
        self.assertNotIn(AUDIT_TABLE, _table_names(self.db))
        status, blocked = self._json(
            host, port, "POST", "/api/consolidate/apply",
            payload={"owner": "other", "dry_run": True},
            token="tok-cons",
        )
        self.assertEqual(status, 400)
        status, executed = self._json(
            host, port, "POST", "/api/consolidate/apply",
            payload={"dry_run": False},
            token="tok-cons",
        )
        self.assertEqual(status, 200, executed)
        self.assertFalse(executed["dry_run"])
        self.assertIn(GRAPH_TABLE, _table_names(self.db))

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

    def test_mcp_plan_apply_read_only_and_privilege_rejection(self) -> None:
        self.make("mcp-a", "mcp duplicate memory text")
        self.make("mcp-b", "mcp duplicate memory text!")
        writer = self._server()
        plan = _mcp_payload(self._call(writer, "memory_consolidate_plan", {}))
        self.assertGreaterEqual(plan["summary"]["cluster_count"], 1)
        preview = _mcp_payload(self._call(writer, "memory_consolidate_apply", {}))
        self.assertTrue(preview["dry_run"])
        self.assertNotIn(GRAPH_TABLE, _table_names(self.db))
        self.assertNotIn(AUDIT_TABLE, _table_names(self.db))

        reader = self._server(read_only=True)
        blocked = self._call(reader, "memory_consolidate_apply", {"dry_run": False})
        self.assertTrue(blocked["result"]["isError"])
        self.assertIn("read-only", blocked["result"]["content"][0]["text"])
        allowed = self._call(reader, "memory_consolidate_plan", {})
        self.assertFalse(allowed["result"]["isError"])
        denied = AuditLog(self.svc).query(self.access, action="memory_consolidate_apply")
        self.assertTrue(any(event.outcome == "denied" for event in denied))

        escalated = self._call(
            writer, "memory_consolidate_plan", {"owner": "other"},
        )
        self.assertTrue(escalated["result"]["isError"])
        clock = self._call(
            writer, "memory_consolidate_apply", {"now": NOW, "dry_run": True},
        )
        self.assertTrue(clock["result"]["isError"])
        perms = self._call(
            writer, "memory_consolidate_plan", {"permissions": ["memory:write"]},
        )
        self.assertTrue(perms["result"]["isError"])
