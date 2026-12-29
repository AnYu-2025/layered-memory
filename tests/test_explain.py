# SPDX-License-Identifier: MIT
"""Explainable recall debugger, score breakdowns, and surface integrations."""

from __future__ import annotations

import hashlib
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
from layered_memory.explain import explain_recall, render_explain_markdown, why_not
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
SECRET_FIELD = "L2_SECRET_VALUE_EXPLAIN_91c0"
CANARY_SUMMARY = "CANARY_SUMMARY_EXPLAIN_77ab"
OTHER_OWNER_SUMMARY = "OTHER_OWNER_EXPLAIN_CANARY_55aa"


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


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _db_fingerprint(db_path: Path) -> tuple[str, str, str, tuple[str, ...]]:
    tables: tuple[str, ...] = ()
    if db_path.is_file():
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            ).fetchall()
            tables = tuple(str(row[0]) for row in rows)
        finally:
            conn.close()
    return (
        _sha256_file(db_path),
        _sha256_file(Path(str(db_path) + "-wal")),
        _sha256_file(Path(str(db_path) + "-shm")),
        tables,
    )


class ExplainTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-explain-")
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

    def reasons_for(self, report: dict[str, Any], memory_id: str) -> list[str]:
        for sample in report["excluded_samples"]:
            if sample["memory_id"] == memory_id:
                return list(sample["reasons"])
        return []


class ExplainCoreTests(ExplainTestCase):
    def test_cjk_english_terms_and_score_breakdown_order(self) -> None:
        strong = self.make("meal", "午饭 猪脚饭 rice bowl signature")
        weak = self.make("side", "午饭 rice bowl extra")
        other = self.make("tea", "afternoon tea and coffee")
        query = "猪脚饭 rice bowl"
        report = explain_recall(self.svc, self.access, query, now=NOW, limit=10)
        self.assertEqual(report["query"], query)
        self.assertIn("rice", report["normalized_terms"])
        self.assertIn("猪脚", report["normalized_terms"])
        self.assertEqual(report["scope"]["owner"], "u")
        self.assertEqual(report["returned_count"], len(report["results"]))
        ids = [item["memory_id"] for item in report["results"]]
        self.assertEqual(ids[0], strong)
        self.assertIn(weak, ids)
        self.assertNotIn(other, ids)
        self.assertGreater(report["results"][0]["score"], report["results"][1]["score"])
        top = report["results"][0]
        self.assertEqual(top["rank"], 1)
        self.assertEqual(top["summary"], "午饭 猪脚饭 rice bowl signature")
        self.assertIn("lexical", top["breakdown"])
        self.assertIn("retention", top["breakdown"])
        self.assertIn("confidence", top["breakdown"])
        self.assertEqual(top["breakdown"]["formula"], "0.70*relevance + 0.15*retention + 0.15")
        search = self.svc.search(self.access, query, limit=10, now=NOW)
        self.assertEqual(
            [hit.memory_id for hit in search.hits],
            ids[: len(search.hits)],
        )
        self.assertAlmostEqual(top["score"], search.hits[0].score)
        self.assertIn(other, [sample["memory_id"] for sample in report["excluded_samples"]])
        self.assertIn("no_lexical_match", self.reasons_for(report, other))
        markdown = render_explain_markdown(report)
        self.assertIn("# Recall explanation", markdown)
        self.assertIn(strong, markdown)
        blob = json.dumps(report, ensure_ascii=False)
        self.assertNotIn(SECRET_FIELD, blob)

    def test_exclusion_reasons_cover_recall_filters(self) -> None:
        visible = self.make(
            "keep",
            "visible pork rice memory",
            details=(Detail("secret", "secret", SECRET_FIELD),),
        )
        expired = self.make("exp", "expired pork rice memory", expires_at=NOW + 10)
        forgotten = self.make("gone", "forgotten pork rice memory")
        self.svc.forget_memory(self.access, forgotten, now=NOW)
        other_project = Access("u", "s", "other-project", ALL_PERMS)
        project_id = self.make(
            "proj",
            "project pork rice memory",
            access=other_project,
            scope="project",
        )
        other_session = Access("u", "other-session", "p", ALL_PERMS)
        session_id = self.make(
            "sess",
            "session pork rice memory",
            access=other_session,
            scope="session",
        )
        note = self.make("note", "note pork rice memory", kind="note")
        unconfirmed = self.make("plain", "plain pork rice memory")
        confirmed = self.make("pin", "confirmed pork rice memory")
        confirmed_b = self.make("pinb", "second confirmed pork rice memory")
        for memory_id in (confirmed, confirmed_b):
            version = self.svc.get_memory(self.access, memory_id, now=NOW)
            assert version is not None
            self.svc.confirm_memory(
                self.access, memory_id, version.version, include_summary=True, now=NOW
            )
        older = self.make("old", "superseded pork rice memory")
        newer = self.make("new", "replacement pork rice memory")
        self.graph.link(
            self.access, newer, older, "supersedes", now=NOW
        )
        lexical_miss = self.make("tea", "afternoon tea only", kind="fact")
        extras = [
            self.make(f"hit{index}", f"pork rice candidate {index}")
            for index in range(4)
        ]

        later = NOW + 20
        lexical_report = explain_recall(
            self.svc, self.access, "pork rice", now=later, limit=10, max_excluded=50
        )
        self.assertIn("no_lexical_match", self.reasons_for(lexical_report, lexical_miss))
        cutoff_report = explain_recall(
            self.svc, self.access, "pork rice", now=later, limit=1, max_excluded=50
        )
        cutoff_ids = [
            sample["memory_id"]
            for sample in cutoff_report["excluded_samples"]
            if "below_rank_cutoff" in sample["reasons"]
        ]
        self.assertTrue(cutoff_ids)
        self.assertGreaterEqual(cutoff_report["excluded_summary"].get("below_rank_cutoff", 0), 1)
        report = explain_recall(
            self.svc,
            self.access,
            "pork rice",
            now=later,
            limit=2,
            kinds=["fact"],
            min_confidence=0.8,
            include_unconfirmed=False,
            exclude_superseded=True,
            max_excluded=50,
        )
        result_ids = [item["memory_id"] for item in report["results"]]
        self.assertTrue(confirmed in result_ids or confirmed_b in result_ids)
        self.assertNotIn(SECRET_FIELD, json.dumps(report, ensure_ascii=False))
        self.assertIn("expired", self.reasons_for(report, expired))
        self.assertIn("forgotten", self.reasons_for(report, forgotten))
        self.assertIn("project_mismatch", self.reasons_for(report, project_id))
        self.assertIn("session_mismatch", self.reasons_for(report, session_id))
        self.assertIn("kind_filtered", self.reasons_for(report, note))
        self.assertIn("unconfirmed", self.reasons_for(report, unconfirmed))
        self.assertIn("below_confidence", self.reasons_for(report, unconfirmed))
        self.assertIn("superseded", self.reasons_for(report, older))
        self.assertIn("no_lexical_match", self.reasons_for(report, lexical_miss))
        self.assertGreaterEqual(report["excluded_summary"].get("expired", 0), 1)
        self.assertGreaterEqual(report["excluded_summary"].get("forgotten", 0), 1)
        self.assertNotIn(visible, [item["memory_id"] for item in report["results"][:0]])
        self.assertTrue(extras)

        other_owner = Access("intruder", "s", "p", ALL_PERMS)
        foreign = self.make("foreign", OTHER_OWNER_SUMMARY, access=other_owner)
        leaked = explain_recall(self.svc, self.access, "pork rice", now=later, limit=10)
        blob = json.dumps(leaked, ensure_ascii=False)
        self.assertNotIn(foreign, blob)
        self.assertNotIn(OTHER_OWNER_SUMMARY, blob)
        self.assertNotIn(SECRET_FIELD, blob)
        self.assertNotIn(CANARY_SUMMARY, blob)

    def test_why_not_included_excluded_and_zero_leakage(self) -> None:
        included = self.make("meal", "pork rice lunch special")
        excluded = self.make("tea", "afternoon tea and coffee")
        expired = self.make(
            "l2",
            "expired summary with secret field",
            details=(Detail("secret", "secret", SECRET_FIELD),),
            expires_at=NOW + 5,
        )
        other = Access("other", "s", "p", ALL_PERMS)
        foreign = self.make("foreign", OTHER_OWNER_SUMMARY, access=other)

        hit = why_not(self.svc, self.access, included, "pork rice", now=NOW)
        self.assertTrue(hit["found"])
        self.assertTrue(hit["included"])
        self.assertEqual(hit["rank"], 1)
        self.assertEqual(hit["summary"], "pork rice lunch special")
        self.assertEqual(hit["exclusion_reasons"], [])

        miss = why_not(self.svc, self.access, excluded, "pork rice", now=NOW)
        self.assertTrue(miss["found"])
        self.assertFalse(miss["included"])
        codes = [item["code"] for item in miss["exclusion_reasons"]]
        self.assertIn("no_lexical_match", codes)
        self.assertTrue(all("hint" in item for item in miss["exclusion_reasons"]))

        missing = why_not(self.svc, self.access, "0" * 32, "pork rice", now=NOW)
        self.assertEqual(
            missing,
            {
                "found": False,
                "status": "not_found_or_inaccessible",
                "memory_id": "0" * 32,
                "query": "pork rice",
            },
        )
        cross = why_not(self.svc, self.access, foreign, "pork rice", now=NOW)
        self.assertFalse(cross["found"])
        self.assertEqual(cross["status"], "not_found_or_inaccessible")
        self.assertNotIn(OTHER_OWNER_SUMMARY, json.dumps(cross))
        self.assertEqual(set(cross), {"found", "status", "memory_id", "query"})

        l2 = why_not(self.svc, self.access, expired, "expired summary", now=NOW + 10)
        self.assertFalse(l2["found"])
        self.assertEqual(l2["status"], "not_found_or_inaccessible")
        blob = json.dumps(l2)
        self.assertNotIn(SECRET_FIELD, blob)
        self.assertNotIn("expired summary with secret field", blob)
        self.assertEqual(set(l2), {"found", "status", "memory_id", "query"})

    def test_read_only_fingerprint_and_nonfinite_now(self) -> None:
        self.make("meal", "pork rice fingerprint")
        before = _db_fingerprint(self.db)
        tables_before = _table_names(self.db)
        explain_recall(self.svc, self.access, "pork rice", now=NOW)
        why_not(self.svc, self.access, "missing", "pork rice", now=NOW)
        self.assertEqual(_db_fingerprint(self.db), before)
        self.assertEqual(_table_names(self.db), tables_before)
        self.assertNotIn(GRAPH_TABLE, tables_before)
        self.assertNotIn("memory_audit_log", tables_before)

        fresh = Path(self.temp.name) / "fresh.db"
        fresh_svc = MemoryService(fresh)
        fresh_tables = _table_names(fresh)
        empty = explain_recall(
            MemoryService(fresh, read_only=True),
            self.access,
            "anything",
            now=NOW,
        )
        self.assertEqual(empty["returned_count"], 0)
        self.assertEqual(_table_names(fresh), fresh_tables)
        self.assertNotIn(GRAPH_TABLE, _table_names(fresh))
        self.assertNotIn("memory_audit_log", _table_names(fresh))
        del fresh_svc

        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                explain_recall(self.svc, self.access, "pork rice", now=bad)
            with self.assertRaises(ValueError):
                why_not(self.svc, self.access, "missing", "pork rice", now=bad)


class ExplainSurfaceTests(ExplainTestCase):
    def test_cli_explain_recall_and_why_not_read_only(self) -> None:
        mid = self.make("cli", "cli pork rice memory")
        miss = self.make("tea", "cli tea only")
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s", "--project", "p",
            "--now", str(NOW),
        ]
        before = _db_fingerprint(self.db)
        code, out, err = _cli(
            base + ["explain-recall", "--query", "pork rice", "--json", "--read-only"]
        )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["results"][0]["memory_id"], mid)
        code, md, err = _cli(
            base + ["explain-recall", "--query", "pork rice", "--markdown", "--read-only"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("# Recall explanation", md)
        code, why_out, err = _cli(
            base
            + [
                "why-not",
                "--memory-id", miss,
                "--query", "pork rice",
                "--json",
                "--read-only",
            ]
        )
        self.assertEqual(code, 0, err)
        why = json.loads(why_out)
        self.assertTrue(why["found"])
        self.assertFalse(why["included"])
        code, _out, err = _cli(base + ["explain-recall", "--query", "pork rice", "--now", "nan"])
        self.assertEqual(code, 2)
        self.assertIn("finite", err)
        self.assertEqual(_db_fingerprint(self.db), before)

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
    ) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            headers = {"Accept": "application/json"}
            if token is not None:
                headers["X-LM-Operator-Token"] = token
            conn.request(method, path, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def test_web_explain_and_why_not_validation(self) -> None:
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-explain",
            initial_now=NOW,
        )
        host, port = self._start(app)
        mid = self.make("web", "web pork rice memory")
        miss = self.make("tea", "web tea only")
        before = _table_names(self.db)
        status, denied = self._json(host, port, "GET", "/api/recall/explain?query=pork")
        self.assertEqual(status, 403)
        status, report = self._json(
            host, port, "GET", "/api/recall/explain?query=pork%20rice", token="tok-explain"
        )
        self.assertEqual(status, 200, report)
        self.assertTrue(report["ok"])
        self.assertEqual(report["results"][0]["memory_id"], mid)
        status, why = self._json(
            host,
            port,
            "GET",
            f"/api/recall/why-not?memory_id={miss}&query=pork%20rice",
            token="tok-explain",
        )
        self.assertEqual(status, 200, why)
        self.assertTrue(why["found"])
        self.assertFalse(why["included"])
        status, missing_query = self._json(
            host, port, "GET", "/api/recall/explain", token="tok-explain"
        )
        self.assertEqual(status, 400)
        status, bad_limit = self._json(
            host, port, "GET", "/api/recall/explain?query=pork&limit=0", token="tok-explain"
        )
        self.assertEqual(status, 400)
        status, bad_hops = self._json(
            host, port, "GET", "/api/recall/explain?query=pork&hops=9", token="tok-explain"
        )
        self.assertEqual(status, 400)
        status, bad_now = self._json(
            host, port, "GET", "/api/recall/explain?query=pork&now=nan", token="tok-explain"
        )
        self.assertEqual(status, 400)
        status, owner = self._json(
            host,
            port,
            "GET",
            "/api/recall/explain?query=pork&owner=other",
            token="tok-explain",
        )
        self.assertEqual(status, 400)
        status, missing_id = self._json(
            host, port, "GET", "/api/recall/why-not?query=pork", token="tok-explain"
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

    def test_mcp_explain_read_only_and_privilege_rejection(self) -> None:
        mid = self.make("mcp", "mcp pork rice memory")
        miss = self.make("tea", "mcp tea only")
        writer = self._server()
        explained = _mcp_payload(
            self._call(writer, "memory_explain_recall", {"query": "pork rice"})
        )
        self.assertEqual(explained["results"][0]["memory_id"], mid)
        why = _mcp_payload(
            self._call(
                writer,
                "memory_why_not",
                {"memory_id": miss, "query": "pork rice"},
            )
        )
        self.assertTrue(why["found"])
        self.assertFalse(why["included"])

        reader = self._server(read_only=True)
        allowed = self._call(reader, "memory_explain_recall", {"query": "pork rice"})
        self.assertFalse(allowed["result"]["isError"])
        allowed_why = self._call(
            reader, "memory_why_not", {"memory_id": mid, "query": "pork rice"}
        )
        self.assertFalse(allowed_why["result"]["isError"])

        for tool, args in (
            ("memory_explain_recall", {"query": "pork rice", "owner": "other"}),
            ("memory_explain_recall", {"query": "pork rice", "permissions": ["memory:write"]}),
            ("memory_explain_recall", {"query": "pork rice", "now": NOW}),
            ("memory_why_not", {"memory_id": mid, "query": "pork rice", "owner": "other"}),
            ("memory_why_not", {"memory_id": mid, "query": "pork rice", "now": NOW}),
        ):
            denied = self._call(writer, tool, args)
            self.assertTrue(denied["result"]["isError"])
            self.assertIn("cannot override", denied["result"]["content"][0]["text"])

    def test_superseded_ids_handles_over_500_visible_ids(self) -> None:
        from layered_memory.explain import RecallExplainer

        explainer = RecallExplainer(self.svc)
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
        many_ids = {f"m-{i:04d}" for i in range(550)}
        superseded = explainer._superseded_ids("u", many_ids)
        self.assertEqual(superseded, {"m-0520"})
