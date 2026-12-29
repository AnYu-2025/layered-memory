# SPDX-License-Identifier: MIT
"""Memory graph links, bounded multi-hop recall, and surface integrations."""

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
from layered_memory.cli import main as cli_main
from layered_memory.doctor import run_doctor
from layered_memory.graph import GRAPH_TABLE, MemoryGraph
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
WRITE_PERMS = frozenset({
    "conversation:write",
    "memory:write",
    "memory:forget",
})


def _mcp_payload(response: dict[str, Any]) -> dict[str, Any]:
    result = response["result"]
    if "structuredContent" in result and isinstance(result["structuredContent"], dict):
        return result["structuredContent"]
    loaded = json.loads(result["content"][0]["text"])
    if not isinstance(loaded, dict):
        raise AssertionError(f"tool payload is not an object: {loaded!r}")
    return loaded


class GraphTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-graph-")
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
        **kwargs: Any,
    ) -> str:
        access = self.access if access is None else access
        at = NOW if at is None else at
        point = self.svc.record_point(access, key, summary, source_key=key, now=at)
        admission = self.svc.consolidate(
            access, point, Draft(summary, key, **kwargs), admission_score=1, now=at
        )
        self.assertEqual(admission.status, "created", admission)
        assert admission.memory_id is not None
        return admission.memory_id

    def table_names(self) -> set[str]:
        conn = sqlite3.connect(self.db)
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
            return {str(row[0]) for row in rows}
        finally:
            conn.close()


class GraphCoreTests(GraphTestCase):
    def test_link_upsert_unlink_and_neighbors(self) -> None:
        a = self.make("alpha", "alpha memory about graphs")
        b = self.make("beta", "beta memory about graphs")
        created = self.graph.link(
            self.access, a, b, "supports", weight=0.8, note="first", now=NOW
        )
        self.assertTrue(created["created"])
        self.assertEqual(created["relation"], "supports")
        updated = self.graph.link(
            self.access, a, b, "supports", weight=0.5, note="second", now=NOW + 1
        )
        self.assertFalse(updated["created"])
        self.assertEqual(updated["weight"], 0.5)
        self.assertEqual(updated["note"], "second")
        self.assertEqual(updated["created_at"], created["created_at"])
        neighbors = self.graph.neighbors(self.access, a, now=NOW)
        self.assertEqual(neighbors["count"], 1)
        self.assertEqual(neighbors["neighbors"][0]["memory_id"], b)
        self.assertEqual(neighbors["neighbors"][0]["summary"], "beta memory about graphs")
        removed = self.graph.unlink(self.access, a, b, "supports")
        self.assertEqual(removed["removed"], 1)
        self.assertEqual(self.graph.neighbors(self.access, a, now=NOW)["count"], 0)

    def test_rejects_self_loop_bad_relation_and_nonfinite_values(self) -> None:
        a = self.make("alpha", "alpha memory")
        b = self.make("beta", "beta memory")
        with self.assertRaises(ValueError):
            self.graph.link(self.access, a, a, "relates_to", now=NOW)
        with self.assertRaises(ValueError):
            self.graph.link(self.access, a, b, "owns", now=NOW)
        with self.assertRaises(ValueError):
            self.graph.link(self.access, a, b, "supports", weight=math.nan, now=NOW)
        with self.assertRaises(ValueError):
            self.graph.link(self.access, a, b, "supports", weight=math.inf, now=NOW)
        with self.assertRaises(ValueError):
            self.graph.link(self.access, a, b, "supports", now=math.nan)
        with self.assertRaises(ValueError):
            self.graph.neighbors(self.access, a, direction="sideways", now=NOW)
        with self.assertRaises(ValueError):
            self.graph.graph_recall(self.access, "alpha", hops=3, now=NOW)
        with self.assertRaises(ValueError):
            self.graph.find_path(self.access, a, b, max_hops=5, now=NOW)

    def test_write_permission_required(self) -> None:
        a = self.make("alpha", "alpha memory")
        b = self.make("beta", "beta memory")
        reader = Access("u", "s", "p", frozenset({"conversation:read"}))
        with self.assertRaises(PermissionError):
            self.graph.link(reader, a, b, "supports", now=NOW)
        with self.assertRaises(PermissionError):
            self.graph.unlink(reader, a, b)
        with self.assertRaises(PermissionError):
            self.graph.prune_orphans(reader, dry_run=True, now=NOW)

    def test_cross_owner_and_missing_ids_do_not_leak(self) -> None:
        mine = self.make("mine", "owner u memory")
        other_access = Access("v", "s", "p", ALL_PERMS)
        theirs = self.make("theirs", "owner v memory", access=other_access)
        with self.assertRaises(LookupError) as foreign:
            self.graph.link(self.access, mine, theirs, "relates_to", now=NOW)
        with self.assertRaises(LookupError) as missing:
            self.graph.link(self.access, mine, "does-not-exist", "relates_to", now=NOW)
        self.assertEqual(str(foreign.exception), str(missing.exception))
        self.assertNotIn(theirs, str(foreign.exception))
        other_b = self.make("theirs-b", "owner v second", access=other_access)
        self.graph.link(other_access, theirs, other_b, "relates_to", now=NOW)
        self.assertEqual(self.graph.unlink(self.access, theirs, other_b)["removed"], 0)
        self.assertEqual(
            self.graph.neighbors(other_access, theirs, now=NOW)["count"],
            1,
        )

    def test_cross_scope_expired_and_forgotten_are_hidden(self) -> None:
        user_mem = self.make("user-scope", "user scoped graph node", scope="user")
        project_mem = self.make("project-scope", "project scoped graph node", scope="project")
        session_mem = self.make("session-scope", "session scoped graph node", scope="session")
        self.graph.link(self.access, user_mem, project_mem, "relates_to", now=NOW)
        self.graph.link(self.access, user_mem, session_mem, "supports", now=NOW)

        no_project = Access("u", "s", None, ALL_PERMS)
        visible = self.graph.neighbors(no_project, user_mem, now=NOW)
        ids = {item["memory_id"] for item in visible["neighbors"]}
        self.assertNotIn(project_mem, ids)
        self.assertNotIn(session_mem, ids)
        with self.assertRaises(LookupError):
            self.graph.link(no_project, user_mem, project_mem, "relates_to", now=NOW)

        other_session = Access("u", "other", "p", ALL_PERMS)
        hidden_session = self.graph.neighbors(other_session, user_mem, now=NOW)
        hidden_ids = {item["memory_id"] for item in hidden_session["neighbors"]}
        self.assertNotIn(session_mem, hidden_ids)

        expired = self.make(
            "expired",
            "expired graph node",
            expires_at=NOW + 10,
        )
        live = self.make("live-exp", "live neighbor of expired")
        self.graph.link(self.access, live, expired, "derived_from", now=NOW)
        later = self.graph.neighbors(self.access, live, now=NOW + 20)
        self.assertEqual(later["count"], 0)
        with self.assertRaises(LookupError):
            self.graph.neighbors(self.access, expired, now=NOW + 20)

        forgotten = self.make("gone", "soon forgotten graph node")
        keeper = self.make("keeper", "keeper graph node")
        self.graph.link(self.access, keeper, forgotten, "contradicts", now=NOW)
        self.assertTrue(self.svc.forget_memory(self.access, forgotten, now=NOW))
        after = self.graph.neighbors(self.access, keeper, now=NOW)
        self.assertEqual(after["count"], 0)

    def test_find_path_is_bounded_and_cycle_safe(self) -> None:
        a = self.make("n1", "path node one")
        b = self.make("n2", "path node two")
        c = self.make("n3", "path node three")
        d = self.make("n4", "path node four")
        e = self.make("n5", "path node five")
        self.graph.link(self.access, a, b, "relates_to", now=NOW)
        self.graph.link(self.access, b, c, "relates_to", now=NOW)
        self.graph.link(self.access, c, a, "relates_to", now=NOW)
        self.graph.link(self.access, c, d, "relates_to", now=NOW)
        self.graph.link(self.access, d, e, "relates_to", now=NOW)
        found = self.graph.find_path(self.access, a, c, max_hops=3, now=NOW)
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found["path"][0], a)
        self.assertEqual(found["path"][-1], c)
        self.assertLessEqual(found["hops"], 3)
        too_far = self.graph.find_path(self.access, a, e, max_hops=2, now=NOW)
        self.assertIsNone(too_far)
        reached = self.graph.find_path(self.access, a, e, max_hops=4, now=NOW)
        self.assertIsNotNone(reached)
        self.assertIsNone(self.graph.find_path(self.access, a, "missing", now=NOW))

    def test_graph_recall_ranks_decayed_hops_and_keeps_l1(self) -> None:
        seed = self.make("seed", "apple banana cherry date")
        near = self.make("near", "unrelated neighbor summary")
        far = self.make("far", "second hop neighbor summary")
        self.graph.link(self.access, seed, near, "supports", weight=1.0, now=NOW)
        self.graph.link(self.access, near, far, "supports", weight=1.0, now=NOW)
        recalled = self.graph.graph_recall(
            self.access,
            "apple banana cherry date",
            hops=2,
            decay_factor=0.5,
            now=NOW,
        )
        by_id = {item["memory_id"]: item for item in recalled["hits"]}
        self.assertIn(seed, by_id)
        self.assertIn(near, by_id)
        self.assertIn(far, by_id)
        self.assertEqual(by_id[seed]["hop"], 0)
        self.assertEqual(by_id[near]["hop"], 1)
        self.assertEqual(by_id[far]["hop"], 2)
        self.assertGreater(by_id[seed]["score"], by_id[near]["score"])
        self.assertGreater(by_id[near]["score"], by_id[far]["score"])
        scores = [item["score"] for item in recalled["hits"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

        l1 = self.make("l1seed", "apple banana cherry date")
        hidden = self.make("l1near", "quiet neighbor")
        self.graph.link(self.access, l1, hidden, "relates_to", now=NOW)
        aged = self.graph.graph_recall(
            self.access,
            "banana fig",
            hops=1,
            now=NOW + 50 * DAY,
        )
        l1_hits = [item for item in aged["hits"] if item["memory_id"] == l1]
        self.assertEqual(len(l1_hits), 1)
        self.assertEqual(l1_hits[0]["level"], "L1")
        self.assertIsNone(l1_hits[0]["summary"])
        self.assertTrue(l1_hits[0]["summary_redacted_l1"])

    def test_prune_orphans_counts_then_removes(self) -> None:
        a = self.make("keep-a", "keep a")
        b = self.make("keep-b", "keep b")
        gone = self.make("gone-b", "gone b")
        self.graph.link(self.access, a, b, "relates_to", now=NOW)
        self.graph.link(self.access, a, gone, "relates_to", now=NOW)
        self.svc.forget_memory(self.access, gone, now=NOW)
        preview = self.graph.prune_orphans(self.access, dry_run=True, now=NOW)
        self.assertEqual(preview["orphan_count"], 1)
        self.assertEqual(preview["removed"], 0)
        applied = self.graph.prune_orphans(self.access, dry_run=False, now=NOW)
        self.assertEqual(applied["removed"], 1)
        self.assertEqual(self.graph.neighbors(self.access, a, now=NOW)["count"], 1)

    def test_read_paths_do_not_create_table(self) -> None:
        mid = self.make("solo", "solo memory")
        self.assertNotIn(GRAPH_TABLE, self.table_names())
        result = self.graph.neighbors(self.access, mid, now=NOW)
        self.assertEqual(result["count"], 0)
        self.assertNotIn(GRAPH_TABLE, self.table_names())
        recalled = self.graph.graph_recall(self.access, "solo memory", now=NOW)
        self.assertTrue(any(item["memory_id"] == mid for item in recalled["hits"]))
        self.assertNotIn(GRAPH_TABLE, self.table_names())


class GraphCliTests(GraphTestCase):
    def _cli(self, args: list[str]) -> tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(args)
        return code, out.getvalue(), err.getvalue()

    def test_cli_link_neighbors_recall_and_finite_now(self) -> None:
        a = self.make("cli-a", "cli alpha graph")
        b = self.make("cli-b", "cli beta graph")
        base = ["--db", str(self.db), "--owner", "u", "--session", "s", "--project", "p", "--now", str(NOW)]
        code, out, err = self._cli(
            base + ["link", "--src", a, "--dst", b, "--relation", "supports", "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["relation"], "supports")
        code, out, err = self._cli(base + ["neighbors", a, "--json"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["neighbors"][0]["memory_id"], b)
        code, out, err = self._cli(base + ["graph-recall", "cli alpha graph", "--hops", "1", "--json"])
        self.assertEqual(code, 0, err)
        ids = {item["memory_id"] for item in json.loads(out)["hits"]}
        self.assertIn(a, ids)
        self.assertIn(b, ids)
        code, _out, err = self._cli(
            ["--db", str(self.db), "--owner", "u", "--session", "s", "--project", "p", "--now", "nan",
             "neighbors", a]
        )
        self.assertEqual(code, 2)
        self.assertIn("finite", err)
        code, out, err = self._cli(base + ["unlink", "--src", a, "--dst", b, "--relation", "supports"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["removed"], 1)


class GraphWebTests(GraphTestCase):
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

    def test_web_graph_endpoints_require_auth_and_roundtrip(self) -> None:
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-graph",
            initial_now=NOW,
        )
        host, port = self._start(app)
        a = self.make("web-a", "web alpha graph")
        b = self.make("web-b", "web beta graph")
        status, denied = self._json(
            host, port, "POST", "/api/graph/link",
            payload={"src_id": a, "dst_id": b, "relation": "supports"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(denied["type"], "CSRFError")
        status, linked = self._json(
            host, port, "POST", "/api/graph/link",
            payload={"src_id": a, "dst_id": b, "relation": "supports", "now": NOW},
            token="tok-graph",
        )
        self.assertEqual(status, 200, linked)
        self.assertTrue(linked["ok"])
        status, neighbors = self._json(
            host, port, "GET", f"/api/graph/neighbors?memory_id={a}",
            token="tok-graph",
        )
        self.assertEqual(status, 200, neighbors)
        self.assertEqual(neighbors["neighbors"][0]["memory_id"], b)
        status, recalled = self._json(
            host, port, "GET", "/api/graph/recall?query=web%20alpha%20graph&hops=1",
            token="tok-graph",
        )
        self.assertEqual(status, 200, recalled)
        ids = {item["memory_id"] for item in recalled["hits"]}
        self.assertIn(b, ids)
        status, bad_now = self._json(
            host, port, "GET", f"/api/graph/neighbors?memory_id={a}&now=nan",
            token="tok-graph",
        )
        self.assertEqual(status, 400)
        status, unlinked = self._json(
            host, port, "POST", "/api/graph/unlink",
            payload={"src_id": a, "dst_id": b, "relation": "supports"},
            token="tok-graph",
        )
        self.assertEqual(status, 200, unlinked)
        self.assertEqual(unlinked["removed"], 1)


class GraphMcpTests(GraphTestCase):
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

    def test_mcp_graph_tools_read_only_and_privilege_rejection(self) -> None:
        a = self.make("mcp-a", "mcp alpha graph")
        b = self.make("mcp-b", "mcp beta graph")
        writer = self._server()
        linked = self._call(
            writer, "memory_link",
            {"src_id": a, "dst_id": b, "relation": "supports"},
        )
        self.assertFalse(linked["result"]["isError"])
        neighbors = _mcp_payload(self._call(writer, "memory_neighbors", {"memory_id": a}))
        self.assertEqual(neighbors["neighbors"][0]["memory_id"], b)
        recalled = _mcp_payload(
            self._call(writer, "memory_graph_recall", {"query": "mcp alpha graph", "hops": 1})
        )
        self.assertTrue(any(item["memory_id"] == b for item in recalled["hits"]))

        reader = self._server(read_only=True)
        blocked = self._call(
            reader, "memory_link",
            {"src_id": a, "dst_id": b, "relation": "relates_to"},
        )
        self.assertTrue(blocked["result"]["isError"])
        self.assertIn("read-only", blocked["result"]["content"][0]["text"])
        allowed = self._call(reader, "memory_neighbors", {"memory_id": a})
        self.assertFalse(allowed["result"]["isError"])

        escalated = self._call(
            writer, "memory_link",
            {"src_id": a, "dst_id": b, "relation": "relates_to", "owner": "other"},
        )
        self.assertTrue(escalated["result"]["isError"])
        clock = self._call(
            writer, "memory_neighbors",
            {"memory_id": a, "now": NOW},
        )
        self.assertTrue(clock["result"]["isError"])
        perms = self._call(
            writer, "memory_unlink",
            {"src_id": a, "dst_id": b, "permissions": ["memory:write"]},
        )
        self.assertTrue(perms["result"]["isError"])


class GraphDoctorTests(GraphTestCase):
    def test_doctor_silent_without_table_and_privacy_safe_with_table(self) -> None:
        self.make("doc-a", "CANARY_GRAPH_SUMMARY_TEXT")
        silent = run_doctor(self.db, now=NOW, owner="u")
        names = [check.name for check in silent.checks]
        self.assertNotIn("graph.edges", names)
        self.assertNotIn(GRAPH_TABLE, silent.schema.get("extra_tables", []))

        a = self.make("doc-b", "doctor graph source")
        b = self.make("doc-c", "doctor graph target")
        self.graph.link(
            self.access, a, b, "supports", note="CANARY_GRAPH_NOTE_TEXT", now=NOW
        )
        healthy = run_doctor(self.db, now=NOW, owner="u")
        graph_checks = [check for check in healthy.checks if check.name == "graph.edges"]
        self.assertEqual(len(graph_checks), 1)
        self.assertEqual(graph_checks[0].status, "ok")
        self.assertEqual(graph_checks[0].details["edge_count"], 1)
        self.assertEqual(graph_checks[0].details["orphan_count"], 0)
        blob = json.dumps(healthy.to_dict(), ensure_ascii=False)
        self.assertNotIn("CANARY_GRAPH_SUMMARY_TEXT", blob)
        self.assertNotIn("CANARY_GRAPH_NOTE_TEXT", blob)
        self.assertNotIn("doctor graph source", blob)

        self.svc.forget_memory(self.access, b, now=NOW)
        warned = run_doctor(self.db, now=NOW, owner="u")
        orphan = [check for check in warned.checks if check.name == "graph.edges"][0]
        self.assertEqual(orphan.status, "warn")
        self.assertEqual(orphan.details["orphan_count"], 1)
        self.assertNotIn(GRAPH_TABLE, warned.schema.get("extra_tables", []))
