# SPDX-License-Identifier: MIT
"""Local Web UI workbench: offline HTML, XSS hygiene, capabilities, and API smoke."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import sqlite3
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from layered_memory import DAY, Access, Draft, MemoryService
from layered_memory.web import MemoryWebApp, make_handler
from layered_memory.web_ui import workbench_capabilities


NOW = 100 * DAY
WORKBENCH_TAB_MARKERS = (
    'data-workbench-tab="overview"',
    'data-workbench-tab="packer"',
    'data-workbench-tab="timeline"',
    'data-workbench-tab="policy"',
    'data-workbench-tab="graph"',
    'data-workbench-tab="handoff"',
)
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


class WebWorkbenchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-test-workbench-")
        self.addCleanup(self.temp.cleanup)
        self.db_path = Path(self.temp.name) / "workbench.db"

    def _start_http(self, app: MemoryWebApp) -> tuple[str, int]:
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        host, port = str(server.server_address[0]), int(server.server_address[1])
        return host, port

    def _raw_request(
        self,
        host: str,
        port: int,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            req_headers = dict(headers or {})
            conn.putrequest(method, path, skip_accept_encoding=True)
            has_cl = any(k.lower() == "content-length" for k in req_headers)
            if body is not None and not has_cl:
                conn.putheader("Content-Length", str(len(body)))
            for key, value in req_headers.items():
                conn.putheader(key, value)
            conn.endheaders(body)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, resp.headers, data
        finally:
            conn.close()

    def _json(
        self,
        host: str,
        port: int,
        method: str,
        path: str,
        *,
        token: str | None = None,
        payload: dict | None = None,
    ) -> tuple[int, dict]:
        headers = {"Accept": "application/json"}
        body = None
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["X-LM-Operator-Token"] = token
        status, _hdrs, raw = self._raw_request(
            host, port, method, path, body=body, headers=headers
        )
        return status, json.loads(raw.decode("utf-8"))

    def _seed(self) -> tuple[str, str]:
        svc = MemoryService(self.db_path)
        access = Access("alice", "s-main", "p-default", ALL_PERMS)
        first = svc.record_point(
            access, "lunch", "pork rice", source_key="meal", now=NOW
        )
        adm_a = svc.consolidate(
            access,
            first,
            Draft("lunch prefers pork rice", "meal", scope="user"),
            admission_score=1,
            now=NOW,
        )
        second = svc.record_point(
            access, "desk", "window seat", source_key="desk", now=NOW
        )
        adm_b = svc.consolidate(
            access,
            second,
            Draft("desk faces the window", "desk", scope="user"),
            admission_score=1,
            now=NOW,
        )
        assert adm_a.memory_id is not None
        assert adm_b.memory_id is not None
        return adm_a.memory_id, adm_b.memory_id

    def test_workbench_index_headers_offline_and_tab_markers(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice", operator_token="tok-workbench")
        host, port = self._start_http(app)
        status, hdrs, raw = self._raw_request(host, port, "GET", "/")
        html = raw.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("MiniReact", html)
        self.assertIn("tok-workbench", html)
        self.assertIn('data-workbench="local-workbench"', html)
        for marker in WORKBENCH_TAB_MARKERS:
            self.assertIn(marker, html)
        self.assertIn("Overview &amp; Health", html)
        self.assertIn("Context Packer", html)
        self.assertIn("Timeline &amp; Digest", html)
        self.assertIn("Policy &amp; Secret Scan", html)
        self.assertIn("Graph &amp; Consolidate", html)
        self.assertIn("Handoff &amp; Export", html)
        lowered = html.lower()
        self.assertNotIn("http://", lowered)
        self.assertNotIn("https://", lowered)
        self.assertNotIn("cdn.", lowered)
        self.assertIsNone(re.search(r"""<(?:script|link|img)[^>]+(?:src|href)\s*=\s*['"]https?:""", html, re.I))

    def test_workbench_html_xss_hygiene(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice", operator_token="tok-xss")
        host, port = self._start_http(app)
        status, _hdrs, raw = self._raw_request(host, port, "GET", "/")
        html = raw.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertNotIn("javascript:", html.lower())
        self.assertIsNone(re.search(r"innerHTML\s*=", html))
        self.assertIsNone(re.search(r"\.innerHTML\b", html))
        self.assertIsNone(re.search(r"document\.write\s*\(", html))
        self.assertIn("document.createElement", html)
        self.assertIn("createTextNode", html)
        self.assertIn("textContent", html)
        self.assertIn("wbExtractHandoffPacketJson", html)
        self.assertIn("callPostRawBody", html)

    def test_workbench_capabilities_auth_and_readonly(self) -> None:
        self._seed()
        app = MemoryWebApp(
            self.db_path,
            owner="alice",
            operator_token="tok-caps",
            initial_now=NOW,
        )
        host, port = self._start_http(app)
        before = _db_fingerprint(self.db_path)
        before_now = app.current_now

        status, denied = self._json(host, port, "GET", "/api/workbench/capabilities")
        self.assertEqual(status, 401)
        self.assertEqual(denied["type"], "Unauthorized")
        self.assertFalse(denied["ok"])

        status_bad, denied_bad = self._json(
            host, port, "GET", "/api/workbench/capabilities", token="wrong-token"
        )
        self.assertEqual(status_bad, 401)
        self.assertEqual(denied_bad["type"], "Unauthorized")

        status_ok, caps = self._json(
            host, port, "GET", "/api/workbench/capabilities", token="tok-caps"
        )
        self.assertEqual(status_ok, 200, caps)
        self.assertTrue(caps["ok"])
        self.assertTrue(caps["offline"])
        self.assertTrue(caps["read_only"])
        self.assertEqual(caps["version"], "0.4.2")
        module_ids = [item["id"] for item in caps["modules"]]
        self.assertEqual(
            module_ids,
            ["overview", "packer", "timeline", "policy", "graph", "handoff", "staging", "federation", "watches"],
        )
        self.assertIn("GET /api/workbench/capabilities", caps["routes"])
        self.assertIn("GET /api/health/doctor", caps["routes"])
        self.assertIn("POST /api/pack", caps["routes"])
        self.assertIn("GET /api/timeline", caps["routes"])
        self.assertIn("POST /api/policy/scan", caps["routes"])
        self.assertIn("GET /api/graph/neighbors", caps["routes"])
        self.assertIn("GET /api/consolidate/plan", caps["routes"])
        self.assertIn("POST /api/handoff/export", caps["routes"])
        self.assertIn("GET /api/export/markdown", caps["routes"])
        json.dumps(caps, allow_nan=False)
        self.assertEqual(caps, workbench_capabilities())

        status_extra, extra = self._json(
            host,
            port,
            "GET",
            "/api/workbench/capabilities?owner=attacker",
            token="tok-caps",
        )
        self.assertEqual(status_extra, 400)
        self.assertEqual(extra["type"], "ValueError")

        self.assertEqual(_db_fingerprint(self.db_path), before)
        self.assertEqual(app.current_now, before_now)

    def test_workbench_authenticated_api_smoke_flow(self) -> None:
        mid_a, mid_b = self._seed()
        app = MemoryWebApp(
            self.db_path,
            owner="alice",
            default_session="s-main",
            default_project="p-default",
            operator_token="tok-smoke",
            initial_now=NOW,
        )
        host, port = self._start_http(app)
        tok = "tok-smoke"
        before_tables = _db_fingerprint(self.db_path)[3]

        status, doctor = self._json(host, port, "GET", "/api/health/doctor", token=tok)
        self.assertEqual(status, 200, doctor)
        self.assertTrue(doctor["ok"])
        self.assertIn(doctor["report"]["status"], {"ok", "warn"})

        status, audit = self._json(host, port, "GET", "/api/audit/verify", token=tok)
        self.assertEqual(status, 200, audit)
        self.assertTrue(audit["ok"])
        self.assertTrue(audit["verification"]["ok"])

        status, packed = self._json(
            host,
            port,
            "POST",
            "/api/pack",
            token=tok,
            payload={"query": "pork rice", "budget_tokens": 800, "format": "markdown"},
        )
        self.assertEqual(status, 200, packed)
        self.assertTrue(packed["ok"])
        self.assertLessEqual(packed["used_tokens"], packed["budget_tokens"])
        self.assertIn("rendered", packed)

        status, timeline = self._json(
            host, port, "GET", "/api/timeline?bucket=day&limit=50", token=tok
        )
        self.assertEqual(status, 200, timeline)
        self.assertTrue(timeline["ok"])
        self.assertIn("buckets", timeline)

        status, digest = self._json(
            host, port, "GET", "/api/digest?expiring_days=7&top_terms=8", token=tok
        )
        self.assertEqual(status, 200, digest)
        self.assertTrue(digest["ok"])
        self.assertIn("top_terms", digest)
        self.assertIn("expiring_soon", digest)

        status, policy = self._json(
            host, port, "POST", "/api/policy/check", token=tok, payload={"policy": {}}
        )
        self.assertEqual(status, 200, policy)
        self.assertTrue(policy["ok"])
        self.assertIn("violations", policy)

        leak = "sk-" + ("a" * 24)
        status, scanned = self._json(
            host,
            port,
            "POST",
            "/api/policy/scan",
            token=tok,
            payload={"text": "preflight " + leak},
        )
        self.assertEqual(status, 200, scanned)
        self.assertTrue(scanned["ok"])
        self.assertGreaterEqual(scanned["match_count"], 1)
        findings_blob = json.dumps(scanned["findings"], ensure_ascii=False)
        self.assertNotIn(leak, findings_blob)
        self.assertIn("[REDACTED:", scanned["redacted_text"])
        self.assertNotIn(leak, scanned["redacted_text"])

        status, plan = self._json(
            host, port, "GET", "/api/consolidate/plan?threshold=0.75&limit=20", token=tok
        )
        self.assertEqual(status, 200, plan)
        self.assertTrue(plan["ok"])
        self.assertIn("duplicate_clusters", plan)

        status, recall = self._json(
            host, port, "GET", "/api/graph/recall?query=pork&hops=1", token=tok
        )
        self.assertEqual(status, 200, recall)
        self.assertTrue(recall["ok"])

        status, neighbors = self._json(
            host, port, "GET", f"/api/graph/neighbors?memory_id={mid_a}", token=tok
        )
        self.assertEqual(status, 200, neighbors)
        self.assertTrue(neighbors["ok"])
        self.assertEqual(neighbors["memory_id"], mid_a)

        status, exported = self._json(
            host,
            port,
            "POST",
            "/api/handoff/export",
            token=tok,
            payload={"budget_tokens": 4000, "title": "workbench"},
        )
        self.assertEqual(status, 200, exported)
        self.assertTrue(exported["ok"])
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
            token=tok,
            payload={"packet": packet},
        )
        self.assertEqual(status, 200, verified)
        self.assertTrue(verified["ok"])
        self.assertTrue(verified["valid"])

        status, markdown = self._json(
            host, port, "GET", "/api/export/markdown?json=1&limit=50", token=tok
        )
        self.assertEqual(status, 200, markdown)
        self.assertTrue(markdown["ok"])
        self.assertIn("lunch prefers pork rice", markdown["markdown"])
        self.assertIn("desk faces the window", markdown["markdown"])
        self.assertNotIn(mid_b + "-secret", markdown["markdown"])

        self.assertEqual(_db_fingerprint(self.db_path)[3], before_tables)
