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
    'data-workbench-tab="explain"',
    'data-workbench-tab="staging"',
    'data-workbench-tab="federation"',
    'data-workbench-tab="watches"',
)
WORKBENCH_PANEL_MARKERS = (
    'data-workbench-panel="overview"',
    'data-workbench-panel="packer"',
    'data-workbench-panel="timeline"',
    'data-workbench-panel="policy"',
    'data-workbench-panel="graph"',
    'data-workbench-panel="handoff"',
    'data-workbench-panel="explain"',
    'data-workbench-panel="staging"',
    'data-workbench-panel="federation"',
    'data-workbench-panel="watches"',
)
LAZY_TABLES = ("memory_proposals", "memory_watches")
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
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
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
        self.assertIn("Explain / Why-Not", html)
        self.assertIn("Staging Review Queue", html)
        self.assertIn("Federation", html)
        self.assertIn("Watchlist &amp; Alerts", html)
        for marker in WORKBENCH_PANEL_MARKERS:
            self.assertIn(marker, html)
        self.assertIn("/api/recall/explain", html)
        self.assertIn("/api/recall/why-not", html)
        self.assertIn("/api/staging/proposals", html)
        self.assertIn("/api/staging/propose", html)
        self.assertIn("/api/staging/review", html)
        self.assertIn("/api/federation/sources", html)
        self.assertIn("/api/federation/recall", html)
        self.assertIn("/api/federation/pack", html)
        self.assertIn("/api/watches", html)
        self.assertIn("/api/watches/evaluate", html)
        self.assertIn("/api/watches/remove", html)
        self.assertIn("query_match", html)
        self.assertIn("expiring_soon", html)
        self.assertIn("unconfirmed_ratio", html)
        self.assertIn("pending_proposals", html)
        self.assertIn("secret_hygiene", html)
        self.assertIn("--federated-source alias=path", html)
        self.assertIn("Dry-Run Approve", html)
        self.assertIn("also_in_sources", html)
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
        self.assertFalse(caps["read_only"])
        self.assertEqual(caps["federated_sources"], 0)
        self.assertEqual(caps["version"], "0.4.2")
        module_ids = [item["id"] for item in caps["modules"]]
        self.assertEqual(
            module_ids,
            [
                "overview",
                "packer",
                "timeline",
                "policy",
                "graph",
                "handoff",
                "explain",
                "staging",
                "federation",
                "watches",
            ],
        )
        self.assertEqual(len(module_ids), 10)
        self.assertIn("GET /api/workbench/capabilities", caps["routes"])
        self.assertIn("GET /api/health/doctor", caps["routes"])
        self.assertIn("POST /api/pack", caps["routes"])
        self.assertIn("GET /api/timeline", caps["routes"])
        self.assertIn("POST /api/policy/scan", caps["routes"])
        self.assertIn("GET /api/graph/neighbors", caps["routes"])
        self.assertIn("GET /api/consolidate/plan", caps["routes"])
        self.assertIn("POST /api/handoff/export", caps["routes"])
        self.assertIn("GET /api/export/markdown", caps["routes"])
        self.assertIn("GET /api/recall/explain", caps["routes"])
        self.assertIn("GET /api/recall/why-not", caps["routes"])
        self.assertIn("GET /api/staging/proposals", caps["routes"])
        self.assertIn("POST /api/staging/propose", caps["routes"])
        self.assertIn("GET /api/federation/sources", caps["routes"])
        self.assertIn("GET /api/watches/evaluate", caps["routes"])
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

    def test_workbench_capabilities_readonly_and_federated_count(self) -> None:
        self._seed()
        secondary = Path(self.temp.name) / "archive.db"
        MemoryService(secondary)
        app = MemoryWebApp(
            self.db_path,
            owner="alice",
            operator_token="tok-ro-caps",
            initial_now=NOW,
            read_only=True,
            federated_sources=[f"archive={secondary}"],
        )
        host, port = self._start_http(app)
        before = _db_fingerprint(self.db_path)
        status, caps = self._json(
            host, port, "GET", "/api/workbench/capabilities", token="tok-ro-caps"
        )
        self.assertEqual(status, 200, caps)
        self.assertTrue(caps["read_only"])
        self.assertEqual(caps["federated_sources"], 1)
        self.assertEqual(
            [item["id"] for item in caps["modules"]],
            [
                "overview",
                "packer",
                "timeline",
                "policy",
                "graph",
                "handoff",
                "explain",
                "staging",
                "federation",
                "watches",
            ],
        )
        self.assertEqual(
            caps,
            workbench_capabilities(read_only=True, federated_sources=1),
        )
        self.assertEqual(_db_fingerprint(self.db_path), before)

    def test_workbench_fresh_db_readonly_lists_do_not_create_lazy_tables(self) -> None:
        app = MemoryWebApp(
            self.db_path,
            owner="alice",
            default_session="s-main",
            default_project="p-default",
            operator_token="tok-fresh",
            initial_now=NOW,
        )
        host, port = self._start_http(app)
        before_tables = _db_fingerprint(self.db_path)[3]
        self.assertNotIn("memory_proposals", before_tables)
        self.assertNotIn("memory_watches", before_tables)

        status, caps = self._json(
            host, port, "GET", "/api/workbench/capabilities", token="tok-fresh"
        )
        self.assertEqual(status, 200, caps)
        self.assertEqual(len(caps["modules"]), 10)

        status, proposals = self._json(
            host, port, "GET", "/api/staging/proposals", token="tok-fresh"
        )
        self.assertEqual(status, 200, proposals)
        self.assertEqual(proposals["count"], 0)

        status, watches = self._json(host, port, "GET", "/api/watches", token="tok-fresh")
        self.assertEqual(status, 200, watches)
        self.assertEqual(watches["count"], 0)

        status, evaluated = self._json(
            host, port, "GET", "/api/watches/evaluate", token="tok-fresh"
        )
        self.assertEqual(status, 200, evaluated)
        self.assertEqual(evaluated["evaluated_count"], 0)

        status, sources = self._json(
            host, port, "GET", "/api/federation/sources", token="tok-fresh"
        )
        self.assertEqual(status, 200, sources)
        self.assertEqual({item["alias"] for item in sources["sources"]}, {"primary"})

        after_tables = _db_fingerprint(self.db_path)[3]
        self.assertEqual(after_tables, before_tables)
        for table in LAZY_TABLES:
            self.assertNotIn(table, after_tables)

    def test_workbench_v2_http_smoke_and_readonly_guards(self) -> None:
        mid_a, mid_b = self._seed()
        secondary = Path(self.temp.name) / "kitchen.db"
        sec_svc = MemoryService(secondary)
        sec_access = Access("alice", "s-main", "p-default", ALL_PERMS)
        sec_point = sec_svc.record_point(
            sec_access, "archive-lunch", "pork rice archive", source_key="archive-meal", now=NOW
        )
        sec_adm = sec_svc.consolidate(
            sec_access,
            sec_point,
            Draft("archive lunch prefers pork rice", "archive-meal", scope="user"),
            admission_score=1,
            now=NOW,
        )
        self.assertIsNotNone(sec_adm.memory_id)

        app = MemoryWebApp(
            self.db_path,
            owner="alice",
            default_session="s-main",
            default_project="p-default",
            operator_token="tok-v2",
            initial_now=NOW,
            federated_sources=[f"kitchen={secondary}:1.25"],
        )
        host, port = self._start_http(app)
        tok = "tok-v2"

        status, explained = self._json(
            host,
            port,
            "GET",
            "/api/recall/explain?query=pork%20rice&session=s-main&project=p-default",
            token=tok,
        )
        self.assertEqual(status, 200, explained)
        self.assertTrue(explained["ok"])
        self.assertGreaterEqual(explained["returned_count"], 1)
        hit = explained["results"][0]
        self.assertIn("lexical", hit["breakdown"])
        self.assertIn("retention", hit["breakdown"])
        self.assertIn("confirmation_factor", hit["breakdown"])
        self.assertIn("matched_terms", hit)
        self.assertNotIn("L2", json.dumps(explained))

        status, why = self._json(
            host,
            port,
            "GET",
            f"/api/recall/why-not?query=window%20seat&memory_id={mid_a}&session=s-main&project=p-default",
            token=tok,
        )
        self.assertEqual(status, 200, why)
        self.assertTrue(why["ok"])
        self.assertEqual(why["memory_id"], mid_a)
        self.assertIn(why["status"], {"included", "excluded"})
        self.assertIn("exclusion_reasons", why)
        why_blob = json.dumps(why, ensure_ascii=False)
        self.assertNotIn("window seat-secret", why_blob)

        leak = "sk-" + ("b" * 24)
        status, proposed = self._json(
            host,
            port,
            "POST",
            "/api/staging/propose",
            token=tok,
            payload={
                "action": "create",
                "payload": {"kind": "fact", "summary": "preflight " + leak, "scope": "user"},
            },
        )
        self.assertEqual(status, 200, proposed)
        proposal_id = proposed["proposal_id"]
        hygiene_blob = json.dumps(proposed.get("hygiene"), ensure_ascii=False)
        self.assertNotIn(leak, hygiene_blob)
        self.assertGreaterEqual(int(proposed["hygiene"]["finding_count"]), 1)
        self.assertTrue(proposed["hygiene"]["rule_ids"])

        status, listed = self._json(
            host, port, "GET", "/api/staging/proposals?status=pending", token=tok
        )
        self.assertEqual(status, 200, listed)
        self.assertGreaterEqual(listed["count"], 1)
        listed_blob = json.dumps(listed["proposals"], ensure_ascii=False)
        for item in listed["proposals"]:
            self.assertNotIn(leak, json.dumps(item.get("hygiene"), ensure_ascii=False))
        self.assertIn(proposal_id, listed_blob)

        status, dry = self._json(
            host,
            port,
            "POST",
            "/api/staging/review",
            token=tok,
            payload={"proposal_id": proposal_id, "decision": "reject", "dry_run": True},
        )
        self.assertEqual(status, 200, dry)
        self.assertTrue(dry["dry_run"])

        status, rejected = self._json(
            host,
            port,
            "POST",
            "/api/staging/review",
            token=tok,
            payload={"proposal_id": proposal_id, "decision": "reject", "dry_run": False},
        )
        self.assertEqual(status, 200, rejected)
        self.assertFalse(rejected["dry_run"])

        status, clean = self._json(
            host,
            port,
            "POST",
            "/api/staging/propose",
            token=tok,
            payload={
                "action": "create",
                "payload": {"kind": "fact", "summary": "staged window herb", "scope": "user"},
            },
        )
        self.assertEqual(status, 200, clean)
        clean_id = clean["proposal_id"]
        status, approved = self._json(
            host,
            port,
            "POST",
            "/api/staging/review",
            token=tok,
            payload={"proposal_id": clean_id, "decision": "approve", "dry_run": False},
        )
        self.assertEqual(status, 200, approved)
        self.assertEqual(approved["status"], "approved")
        self.assertFalse(approved["dry_run"])

        status, pending_ro = self._json(
            host,
            port,
            "POST",
            "/api/staging/propose",
            token=tok,
            payload={
                "action": "create",
                "payload": {"kind": "fact", "summary": "pending readonly preview", "scope": "user"},
            },
        )
        self.assertEqual(status, 200, pending_ro)
        pending_ro_id = pending_ro["proposal_id"]

        status, sources = self._json(
            host, port, "GET", "/api/federation/sources", token=tok
        )
        self.assertEqual(status, 200, sources)
        source_blob = json.dumps(sources, ensure_ascii=False)
        self.assertNotIn(str(secondary), source_blob)
        self.assertNotIn(str(self.db_path), source_blob)
        self.assertEqual({item["alias"] for item in sources["sources"]}, {"primary", "kitchen"})

        status, fused = self._json(
            host,
            port,
            "GET",
            "/api/federation/recall?query=pork%20rice&fusion=rrf&session=s-main&project=p-default",
            token=tok,
        )
        self.assertEqual(status, 200, fused)
        self.assertTrue(fused["ok"])
        self.assertGreaterEqual(len(fused["results"]), 1)
        self.assertTrue(any(item.get("also_in_sources") is not None for item in fused["results"]))

        status, weighted = self._json(
            host,
            port,
            "GET",
            "/api/federation/recall?query=pork%20rice&fusion=weighted&session=s-main&project=p-default",
            token=tok,
        )
        self.assertEqual(status, 200, weighted)
        self.assertEqual(weighted["fusion"], "weighted")

        status, packed = self._json(
            host,
            port,
            "POST",
            "/api/federation/pack",
            token=tok,
            payload={"query": "pork rice", "budget_tokens": 800, "format": "markdown", "fusion": "rrf"},
        )
        self.assertEqual(status, 200, packed)
        self.assertLessEqual(packed["used_tokens"], packed["budget_tokens"])
        self.assertIn("kitchen", packed["rendered"] + json.dumps(packed, ensure_ascii=False))

        status, added = self._json(
            host,
            port,
            "POST",
            "/api/watches",
            token=tok,
            payload={
                "name": "meal-query",
                "rule_type": "query_match",
                "severity": "warning",
                "params": {"query": "pork rice", "min_hits": 1},
            },
        )
        self.assertEqual(status, 200, added)
        watch_id = added["watch_id"]

        status, watches = self._json(host, port, "GET", "/api/watches", token=tok)
        self.assertEqual(status, 200, watches)
        self.assertGreaterEqual(watches["count"], 1)

        status, evaluated = self._json(
            host, port, "GET", "/api/watches/evaluate", token=tok
        )
        self.assertEqual(status, 200, evaluated)
        self.assertGreaterEqual(evaluated["evaluated_count"], 1)
        self.assertTrue(any(item["triggered"] for item in evaluated["alerts"]))
        self.assertTrue(any(item["severity"] == "warning" for item in evaluated["alerts"]))

        status, removed = self._json(
            host,
            port,
            "POST",
            "/api/watches/remove",
            token=tok,
            payload={"watch_id": watch_id},
        )
        self.assertEqual(status, 200, removed)

        status, added_again = self._json(
            host,
            port,
            "POST",
            "/api/watches",
            token=tok,
            payload={
                "name": "expire-soon",
                "rule_type": "expiring_soon",
                "params": {"within_seconds": 7 * DAY, "min_count": 1},
            },
        )
        self.assertEqual(status, 200, added_again)
        status, deleted = self._json(
            host,
            port,
            "DELETE",
            f"/api/watches?watch_id={added_again['watch_id']}",
            token=tok,
        )
        self.assertEqual(status, 200, deleted)

        readonly_app = MemoryWebApp(
            self.db_path,
            owner="alice",
            default_session="s-main",
            default_project="p-default",
            operator_token="tok-v2-ro",
            initial_now=NOW,
            read_only=True,
            federated_sources=[f"kitchen={secondary}"],
        )
        ro_host, ro_port = self._start_http(readonly_app)
        status, ro_caps = self._json(
            ro_host, ro_port, "GET", "/api/workbench/capabilities", token="tok-v2-ro"
        )
        self.assertEqual(status, 200, ro_caps)
        self.assertTrue(ro_caps["read_only"])
        self.assertEqual(ro_caps["federated_sources"], 1)

        status, blocked_propose = self._json(
            ro_host,
            ro_port,
            "POST",
            "/api/staging/propose",
            token="tok-v2-ro",
            payload={
                "action": "create",
                "payload": {"kind": "fact", "summary": "blocked", "scope": "user"},
            },
        )
        self.assertEqual(status, 403)

        status, listed_ro = self._json(
            ro_host, ro_port, "GET", "/api/staging/proposals", token="tok-v2-ro"
        )
        self.assertEqual(status, 200, listed_ro)

        status, dry_ro = self._json(
            ro_host,
            ro_port,
            "POST",
            "/api/staging/review",
            token="tok-v2-ro",
            payload={"proposal_id": pending_ro_id, "decision": "reject", "dry_run": True},
        )
        self.assertEqual(status, 200, dry_ro)
        self.assertTrue(dry_ro["dry_run"])

        status, exec_blocked = self._json(
            ro_host,
            ro_port,
            "POST",
            "/api/staging/review",
            token="tok-v2-ro",
            payload={"proposal_id": pending_ro_id, "decision": "reject", "dry_run": False},
        )
        self.assertEqual(status, 403)

        status, blocked_watch = self._json(
            ro_host,
            ro_port,
            "POST",
            "/api/watches",
            token="tok-v2-ro",
            payload={"name": "nope", "rule_type": "secret_hygiene"},
        )
        self.assertEqual(status, 403)
        status, blocked_remove = self._json(
            ro_host,
            ro_port,
            "POST",
            "/api/watches/remove",
            token="tok-v2-ro",
            payload={"name": "meal-query"},
        )
        self.assertEqual(status, 403)
        status, ro_eval = self._json(
            ro_host, ro_port, "GET", "/api/watches/evaluate", token="tok-v2-ro"
        )
        self.assertEqual(status, 200, ro_eval)
        status, ro_explain = self._json(
            ro_host,
            ro_port,
            "GET",
            "/api/recall/explain?query=pork%20rice&session=s-main&project=p-default",
            token="tok-v2-ro",
        )
        self.assertEqual(status, 200, ro_explain)
        status, ro_why = self._json(
            ro_host,
            ro_port,
            "GET",
            f"/api/recall/why-not?query=pork%20rice&memory_id={mid_b}&session=s-main&project=p-default",
            token="tok-v2-ro",
        )
        self.assertEqual(status, 200, ro_why)
        self.assertEqual(ro_why["memory_id"], mid_b)
