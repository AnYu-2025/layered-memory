# SPDX-License-Identifier: MIT
"""Episodic timeline, deterministic digest, decay forecast, and surface integrations."""

from __future__ import annotations

import http.client
import json
import math
import sqlite3
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from typing import Any

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.audit import AUDIT_TABLE, AuditLog
from layered_memory.cli import main as cli_main
from layered_memory.graph import GRAPH_TABLE, MemoryGraph
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.timeline import build_digest, build_timeline, extract_terms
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
SECRET_FIELD = "L2_SECRET_VALUE_TIMELINE_91c0"
CANARY_SUMMARY = "CANARY_SUMMARY_TIMELINE_77ab"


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


def _utc_day(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def _utc_week(ts: float) -> str:
    iso = datetime.fromtimestamp(ts, tz=timezone.utc).isocalendar()
    return f"{iso.year}-W{iso.week:02d}"


class TimelineTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-timeline-")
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


class TimelineCoreTests(TimelineTestCase):
    def test_day_and_week_bucketing_and_window_filters(self) -> None:
        first = self.make("meal", "午饭 猪脚饭 rice bowl", at=NOW)
        second = self.make("tea", "afternoon tea and coffee", at=NOW + DAY)
        third = self.make("walk", "evening walk in the park", at=NOW + 8 * DAY)
        later = NOW + 8 * DAY

        day = build_timeline(self.svc, self.access, bucket="day", now=later)
        self.assertEqual(day.total, 3)
        self.assertEqual([bucket.key for bucket in day.buckets], [
            _utc_day(NOW),
            _utc_day(NOW + DAY),
            _utc_day(NOW + 8 * DAY),
        ])
        self.assertEqual(day.buckets[0].entries[0].id, first)
        self.assertEqual(day.buckets[0].by_scope.get("user"), 1)
        self.assertEqual(day.buckets[0].by_status.get("active"), 1)
        payload = day.to_dict()
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        self.assertEqual(payload["buckets"][1]["entries"][0]["id"], second)

        week = build_timeline(self.svc, self.access, bucket="week", now=later)
        week_keys = [bucket.key for bucket in week.buckets]
        self.assertEqual(week_keys, sorted({_utc_week(NOW), _utc_week(NOW + 8 * DAY)}))
        self.assertTrue(all(key.startswith("1970-W") for key in week_keys))

        window = build_timeline(
            self.svc,
            self.access,
            since=NOW + DAY,
            until=NOW + DAY,
            now=later,
        )
        ids = [entry.id for bucket in window.buckets for entry in bucket.entries]
        self.assertEqual(ids, [second])
        self.assertNotIn(first, ids)
        self.assertNotIn(third, ids)

        again = build_timeline(self.svc, self.access, bucket="day", now=later)
        self.assertEqual(again.to_dict(), day.to_dict())

    def test_since_until_and_nonfinite_validation(self) -> None:
        self.make("ok", "visible timeline memory")
        with self.assertRaises(ValueError):
            build_timeline(self.svc, self.access, since=NOW + 10, until=NOW, now=NOW)
        with self.assertRaises(ValueError):
            build_digest(self.svc, self.access, since=NOW + 10, until=NOW, now=NOW)
        with self.assertRaises(ValueError):
            build_timeline(self.svc, self.access, now=math.nan)
        with self.assertRaises(ValueError):
            build_timeline(self.svc, self.access, now=math.inf)
        with self.assertRaises(ValueError):
            build_timeline(self.svc, self.access, since=math.nan, now=NOW)
        with self.assertRaises(ValueError):
            build_digest(self.svc, self.access, until=math.inf, now=NOW)
        with self.assertRaises(ValueError):
            build_timeline(self.svc, self.access, bucket="month", now=NOW)
        with self.assertRaises(ValueError):
            build_timeline(self.svc, self.access, limit=0, now=NOW)
        with self.assertRaises(ValueError):
            build_digest(self.svc, self.access, expiring_within_seconds=-1, now=NOW)
        with self.assertRaises(ValueError):
            build_digest(self.svc, self.access, top_terms=0, now=NOW)

    def test_digest_terms_expiry_graph_audit_and_zero_write(self) -> None:
        before = _table_names(self.db)
        self.assertNotIn(GRAPH_TABLE, before)
        self.assertNotIn(AUDIT_TABLE, before)
        empty = build_digest(self.svc, self.access, now=NOW)
        self.assertEqual(empty.total_visible, 0)
        self.assertEqual(empty.graph_hubs, ())
        self.assertEqual(empty.audit_summary, {})
        self.assertEqual(_table_names(self.db), before)
        empty_timeline = build_timeline(self.svc, self.access, now=NOW)
        self.assertEqual(empty_timeline.total, 0)
        self.assertEqual(_table_names(self.db), before)

        meal = self.make("meal", "午饭 猪脚饭 rice bowl")
        tea = self.make("tea", "afternoon tea rice bowl")
        soon = self.make("soon", "expires soon coffee", expires_at=NOW + 2 * DAY)
        later = self.make("later", "expires later coffee", expires_at=NOW + 20 * DAY)
        self.graph.link(self.access, meal, tea, "relates_to", now=NOW)
        AuditLog(self.svc).record(
            self.access.owner,
            "record",
            actor="s",
            surface="cli",
            now=NOW,
        )

        digest = build_digest(
            self.svc,
            self.access,
            expiring_within_seconds=7 * DAY,
            top_terms=20,
            now=NOW,
        )
        self.assertEqual(digest.total_visible, 4)
        terms = [item.term for item in digest.top_terms]
        self.assertIn("rice", terms)
        self.assertIn("bowl", terms)
        self.assertTrue(any("猪脚" in term or term == "猪脚饭" for term in terms))
        self.assertEqual(
            [item.term for item in digest.top_terms],
            [
                item.term
                for item in build_digest(
                    self.svc,
                    self.access,
                    expiring_within_seconds=7 * DAY,
                    top_terms=20,
                    now=NOW,
                ).top_terms
            ],
        )
        extracted = extract_terms("The 午饭 猪脚饭 rice bowl")
        self.assertIn("rice", extracted)
        self.assertNotIn("the", extracted)

        expiring_ids = [item.id for item in digest.expiring_soon]
        self.assertEqual(expiring_ids, [soon])
        self.assertNotIn(later, expiring_ids)
        self.assertEqual(digest.expiring_soon[0].expires_at, NOW + 2 * DAY)

        hub_ids = {hub.id for hub in digest.graph_hubs}
        self.assertEqual(hub_ids, {meal, tea})
        self.assertTrue(all(hub.degree >= 1 for hub in digest.graph_hubs))
        self.assertGreaterEqual(digest.audit_summary.get("record", 0), 1)
        markdown = digest.render_markdown()
        self.assertIn("# Memory digest", markdown)
        self.assertIn(soon, markdown)
        json.dumps(digest.to_dict(), ensure_ascii=False, allow_nan=False)

        other = Access("other", "s", "p", ALL_PERMS)
        foreign = build_digest(self.svc, other, now=NOW)
        self.assertEqual(foreign.audit_summary, {})
        self.assertEqual(foreign.graph_hubs, ())

    def test_cross_scope_expired_forgotten_and_l2_isolation(self) -> None:
        visible = self.make(
            "vis",
            CANARY_SUMMARY,
            details=(Detail("secret", "Secret", SECRET_FIELD),),
        )
        other_owner = Access("other", "s", "p", ALL_PERMS)
        foreign = self.make("own", CANARY_SUMMARY, access=other_owner)
        project_only = self.make("proj", CANARY_SUMMARY, scope="project")
        session_only = self.make("sess", CANARY_SUMMARY, scope="session")
        expired = self.make("exp", CANARY_SUMMARY, expires_at=NOW + 10)
        forgotten = self.make("forg", CANARY_SUMMARY)
        self.svc.forget_memory(self.access, forgotten, now=NOW)

        timeline = build_timeline(self.svc, self.access, now=NOW)
        digest = build_digest(self.svc, self.access, now=NOW)
        blob = json.dumps(timeline.to_dict(), ensure_ascii=False) + json.dumps(
            digest.to_dict(), ensure_ascii=False
        )
        ids = {entry.id for bucket in timeline.buckets for entry in bucket.entries}
        self.assertIn(visible, ids)
        self.assertIn(project_only, ids)
        self.assertIn(session_only, ids)
        self.assertNotIn(foreign, ids)
        self.assertNotIn(forgotten, ids)
        self.assertNotIn(SECRET_FIELD, blob)

        other_project = Access("u", "s", "other-p", ALL_PERMS)
        proj_ids = {
            entry.id
            for bucket in build_timeline(self.svc, other_project, now=NOW).buckets
            for entry in bucket.entries
        }
        self.assertIn(visible, proj_ids)
        self.assertNotIn(project_only, proj_ids)
        self.assertNotIn(session_only, proj_ids)

        other_session = Access("u", "other-s", "p", ALL_PERMS)
        sess_ids = {
            entry.id
            for bucket in build_timeline(self.svc, other_session, now=NOW).buckets
            for entry in bucket.entries
        }
        self.assertNotIn(session_only, sess_ids)

        owner_ids = {
            entry.id
            for bucket in build_timeline(self.svc, other_owner, now=NOW).buckets
            for entry in bucket.entries
        }
        self.assertNotIn(visible, owner_ids)
        self.assertIn(foreign, owner_ids)

        expired_ids = {
            entry.id
            for bucket in build_timeline(self.svc, self.access, now=NOW + 20).buckets
            for entry in bucket.entries
        }
        self.assertNotIn(expired, expired_ids)

        for entry in (item for bucket in timeline.buckets for item in bucket.entries):
            payload = entry.to_dict()
            self.assertEqual(
                set(payload),
                {"id", "key", "scope", "status", "created_at", "updated_at", "summary"},
            )
            self.assertNotIn("fields", payload)
            self.assertNotIn(SECRET_FIELD, payload["summary"])


class TimelineSurfaceTests(TimelineTestCase):
    def test_cli_timeline_and_digest_plain_and_json(self) -> None:
        mid = self.make("cli", "cli timeline memory about tea")
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW),
        ]
        code, out, err = _cli(base + ["timeline"])
        self.assertEqual(code, 0, err)
        self.assertIn(mid, out)
        self.assertIn("cli timeline memory about tea", out)
        self.assertFalse(out.lstrip().startswith("{"))
        code, out, err = _cli(base + ["timeline", "--json", "--bucket", "week"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["bucket"], "week")
        self.assertTrue(
            any(entry["id"] == mid for bucket in payload["buckets"] for entry in bucket["entries"])
        )
        code, out, err = _cli(base + ["digest"])
        self.assertEqual(code, 0, err)
        self.assertIn("# Memory digest", out)
        self.assertIn("cli timeline memory about tea", out)
        code, out, err = _cli(base + ["digest", "--json", "--expiring-days", "7"])
        self.assertEqual(code, 0, err)
        digest = json.loads(out)
        self.assertGreaterEqual(digest["total_visible"], 1)
        self.assertIn("markdown", digest)
        code, _out, err = _cli(base + ["timeline", "--since", str(NOW + 10), "--until", str(NOW)])
        self.assertEqual(code, 2)
        self.assertIn("since", err)
        code, _out, err = _cli(base + ["timeline", "--now", "nan"])
        self.assertEqual(code, 2)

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

    def test_web_timeline_and_digest_json_and_markdown(self) -> None:
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-timeline",
            initial_now=NOW,
        )
        host, port = self._start(app)
        mid = self.make("web", "web timeline memory about coffee")
        before = _table_names(self.db)
        status, denied = self._json(host, port, "GET", "/api/timeline")
        self.assertEqual(status, 403)
        status, timeline = self._json(
            host, port, "GET", "/api/timeline?bucket=day", token="tok-timeline"
        )
        self.assertEqual(status, 200, timeline)
        self.assertTrue(timeline["ok"])
        self.assertTrue(
            any(
                entry["id"] == mid
                for bucket in timeline["buckets"]
                for entry in bucket["entries"]
            )
        )
        self.assertEqual(_table_names(self.db), before)
        status, digest = self._json(host, port, "GET", "/api/digest", token="tok-timeline")
        self.assertEqual(status, 200, digest)
        self.assertGreaterEqual(digest["total_visible"], 1)
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request(
                "GET",
                "/api/digest?format=markdown",
                headers={"X-LM-Operator-Token": "tok-timeline"},
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("text/markdown", resp.getheader("Content-Type", ""))
            self.assertIn("# Memory digest", raw)
            self.assertIn("web timeline memory about coffee", raw)
        finally:
            conn.close()
        status, bad_bucket = self._json(
            host, port, "GET", "/api/timeline?bucket=month", token="tok-timeline"
        )
        self.assertEqual(status, 400)
        status, bad_now = self._json(
            host, port, "GET", "/api/timeline?now=nan", token="tok-timeline"
        )
        self.assertEqual(status, 400)
        status, blocked = self._json(
            host, port, "GET", "/api/timeline?owner=other", token="tok-timeline"
        )
        self.assertEqual(status, 400)
        status, bad_window = self._json(
            host,
            port,
            "GET",
            f"/api/digest?since={NOW + 10}&until={NOW}",
            token="tok-timeline",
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

    def test_mcp_timeline_digest_read_only_and_privilege_rejection(self) -> None:
        mid = self.make("mcp", "mcp timeline memory about rice")
        writer = self._server()
        timeline = _mcp_payload(self._call(writer, "memory_timeline", {"bucket": "day"}))
        self.assertTrue(
            any(
                entry["id"] == mid
                for bucket in timeline["buckets"]
                for entry in bucket["entries"]
            )
        )
        digest = _mcp_payload(self._call(writer, "memory_digest", {}))
        self.assertGreaterEqual(digest["total_visible"], 1)
        self.assertIn("# Memory digest", digest["markdown"])

        reader = self._server(read_only=True)
        allowed_timeline = self._call(reader, "memory_timeline", {})
        self.assertFalse(allowed_timeline["result"]["isError"])
        allowed_digest = self._call(reader, "memory_digest", {})
        self.assertFalse(allowed_digest["result"]["isError"])

        for tool in ("memory_timeline", "memory_digest"):
            for args in (
                {"owner": "other"},
                {"permissions": ["memory:write"]},
                {"now": NOW},
            ):
                denied = self._call(writer, tool, args)
                self.assertTrue(denied["result"]["isError"])
                self.assertIn("cannot override", denied["result"]["content"][0]["text"])
