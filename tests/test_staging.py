# SPDX-License-Identifier: MIT
"""Guarded staging proposals, batch review, and surface integrations."""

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

from layered_memory import DAY, Access, Draft, MemoryService
from layered_memory.audit import AUDIT_TABLE, AuditLog
from layered_memory.cli import main as cli_main
from layered_memory.doctor import run_doctor
from layered_memory.graph import GRAPH_TABLE, MemoryGraph
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.staging import (
    PROPOSALS_TABLE,
    StagingError,
    batch_review_proposals,
    get_proposal,
    inspect_proposal_counts,
    list_proposals,
    propose_change,
    review_proposal,
)
from layered_memory.web import MemoryWebApp, make_handler
from layered_memory.web_ui import workbench_capabilities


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
SECRET_CANARY = "sk-abcdefghijklmnopqrstuvwxyz12"
CANARY_SUMMARY = "CANARY_SUMMARY_STAGING_77ab"
OTHER_OWNER_SUMMARY = "OTHER_OWNER_STAGING_CANARY_55aa"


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


def _memory_count(db: Path) -> int:
    conn = sqlite3.connect(str(db))
    try:
        row = conn.execute("SELECT COUNT(*) FROM memories WHERE forgotten = 0").fetchone()
        return int(row[0])
    finally:
        conn.close()


def _audit_blob(db: Path, owner: str) -> str:
    if AUDIT_TABLE not in _table_names(db):
        return ""
    events = AuditLog(MemoryService(db, read_only=True)).query(
        Access(owner, "s", "p", ALL_PERMS),
        limit=200,
    )
    return json.dumps([event.to_dict() for event in events], ensure_ascii=False)


class StagingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-staging-")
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
    ) -> str:
        acc = self.access if access is None else access
        point = self.svc.record_point(acc, key, summary, source_key=key, now=now)
        admission = self.svc.consolidate(
            acc,
            point,
            Draft(summary, key, scope=scope),
            admission_score=1,
            now=now,
        )
        self.assertIsNotNone(admission.memory_id)
        return str(admission.memory_id)

    def test_fresh_db_readonly_list_and_doctor_create_zero_tables(self) -> None:
        before = _db_fingerprint(self.db)
        listed = list_proposals(self.svc, self.access, now=NOW)
        self.assertEqual(listed, [])
        self.assertIsNone(get_proposal(self.svc, self.access, "prop_missing", now=NOW))
        with self.assertRaises(LookupError):
            review_proposal(
                self.svc,
                self.access,
                "prop_missing",
                "approve",
                dry_run=True,
                now=NOW,
            )
        counts = inspect_proposal_counts(self.db, owner="u")
        self.assertFalse(counts["available"])
        self.assertEqual(counts["pending_count"], 0)
        report = run_doctor(self.db, owner="u", now=NOW)
        pending = [check for check in report.checks if check.name == "staging.pending"]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0].status, "ok")
        self.assertEqual(pending[0].details.get("pending_count"), 0)
        self.assertNotIn(PROPOSALS_TABLE, _table_names(self.db))
        self.assertEqual(_db_fingerprint(self.db), before)

        code, out, err = _cli([
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW), "proposals", "--json",
        ])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["count"], 0)
        self.assertNotIn(PROPOSALS_TABLE, _table_names(self.db))

    def test_idempotent_proposal_deduplication(self) -> None:
        first = propose_change(
            self.svc,
            self.access,
            "create",
            {"kind": "fact", "summary": "staging pork rice"},
            rationale="first write",
            now=NOW,
        )
        self.assertFalse(first["deduplicated"])
        self.assertEqual(first["status"], "pending")
        second = propose_change(
            self.svc,
            self.access,
            "create",
            {"kind": "fact", "summary": "staging pork rice"},
            rationale="retry",
            now=NOW,
        )
        self.assertTrue(second["deduplicated"])
        self.assertEqual(second["proposal_id"], first["proposal_id"])
        listed = list_proposals(self.svc, self.access, now=NOW)
        self.assertEqual(len(listed), 1)
        self.assertEqual(_memory_count(self.db), 0)

    def test_secret_canary_blocked_and_never_echoed(self) -> None:
        proposed = propose_change(
            self.svc,
            self.access,
            "create",
            {"kind": "fact", "summary": f"token {SECRET_CANARY}"},
            rationale=f"contains {SECRET_CANARY}",
            now=NOW,
        )
        hygiene_dump = json.dumps(proposed["hygiene"], ensure_ascii=False)
        self.assertNotIn(SECRET_CANARY, hygiene_dump)
        self.assertGreaterEqual(proposed["hygiene"]["finding_count"], 1)
        self.assertIn("api_sk", proposed["hygiene"]["rule_ids"])
        with self.assertRaises(StagingError) as blocked:
            review_proposal(
                self.svc,
                self.access,
                proposed["proposal_id"],
                "approve",
                dry_run=False,
                now=NOW,
            )
        self.assertEqual(blocked.exception.code, "secrets_blocked")
        self.assertNotIn(SECRET_CANARY, str(blocked.exception))
        self.assertNotIn(SECRET_CANARY, json.dumps(blocked.exception.to_dict()))
        self.assertEqual(_memory_count(self.db), 0)
        self.assertNotIn(SECRET_CANARY, _audit_blob(self.db, "u"))

        preview = review_proposal(
            self.svc,
            self.access,
            proposed["proposal_id"],
            "approve",
            dry_run=True,
            allow_secrets=True,
            now=NOW,
        )
        self.assertTrue(preview["dry_run"])
        self.assertEqual(_memory_count(self.db), 0)

        applied = review_proposal(
            self.svc,
            self.access,
            proposed["proposal_id"],
            "approve",
            dry_run=False,
            allow_secrets=True,
            now=NOW,
        )
        self.assertEqual(applied["status"], "approved")
        self.assertEqual(_memory_count(self.db), 1)
        self.assertNotIn(SECRET_CANARY, json.dumps(applied["hygiene"], ensure_ascii=False))
        self.assertNotIn(SECRET_CANARY, _audit_blob(self.db, "u"))

    def test_full_lifecycle_create_correct_forget_link(self) -> None:
        create = propose_change(
            self.svc,
            self.access,
            "create",
            {"kind": "fact", "summary": "lifecycle meal"},
            now=NOW,
        )
        dry = review_proposal(
            self.svc, self.access, create["proposal_id"], "approve", dry_run=True, now=NOW
        )
        self.assertTrue(dry["dry_run"])
        self.assertEqual(_memory_count(self.db), 0)
        approved = review_proposal(
            self.svc, self.access, create["proposal_id"], "approve", dry_run=False, now=NOW
        )
        self.assertEqual(approved["status"], "approved")
        memory_id = approved["applied_ref"]
        hit = self.svc.get_memory(self.access, memory_id, now=NOW)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.summary, "lifecycle meal")
        with self.assertRaises(StagingError) as again:
            review_proposal(
                self.svc, self.access, create["proposal_id"], "reject", dry_run=False, now=NOW
            )
        self.assertEqual(again.exception.code, "already_reviewed")

        correct = propose_change(
            self.svc,
            self.access,
            "correct_summary",
            {"memory_id": memory_id, "new_summary": "lifecycle meal corrected"},
            now=NOW,
        )
        review_proposal(
            self.svc, self.access, correct["proposal_id"], "approve", dry_run=False, now=NOW
        )
        updated = self.svc.get_memory(self.access, memory_id, now=NOW)
        self.assertIsNotNone(updated)
        self.assertEqual(updated.summary, "lifecycle meal corrected")

        other = self.make("tea", "lifecycle tea")
        link = propose_change(
            self.svc,
            self.access,
            "link",
            {"source_id": memory_id, "target_id": other, "relation": "relates_to"},
            now=NOW,
        )
        linked = review_proposal(
            self.svc, self.access, link["proposal_id"], "approve", dry_run=False, now=NOW
        )
        self.assertEqual(linked["status"], "approved")
        self.assertIn(GRAPH_TABLE, _table_names(self.db))
        neighbors = MemoryGraph(self.svc).neighbors(self.access, memory_id, now=NOW)
        neighbor_ids = {
            str(item.get("memory_id") or item.get("dst_id") or item.get("id") or "")
            for item in neighbors.get("neighbors", [])
        }
        self.assertIn(other, neighbor_ids)

        reject_forget = propose_change(
            self.svc,
            self.access,
            "forget",
            {"memory_id": other},
            now=NOW,
        )
        rejected = review_proposal(
            self.svc, self.access, reject_forget["proposal_id"], "reject", dry_run=False, now=NOW
        )
        self.assertEqual(rejected["status"], "rejected")
        self.assertIsNotNone(self.svc.get_memory(self.access, other, now=NOW))

        forget = propose_change(
            self.svc,
            self.access,
            "forget",
            {"memory_id": memory_id},
            now=NOW,
        )
        forgotten = review_proposal(
            self.svc, self.access, forget["proposal_id"], "approve", dry_run=False, now=NOW
        )
        self.assertEqual(forgotten["status"], "approved")
        self.assertIsNone(self.svc.get_memory(self.access, memory_id, now=NOW))
        blob = _audit_blob(self.db, "u")
        self.assertIn("proposal_create", blob)
        self.assertIn("proposal_approve", blob)
        self.assertIn("proposal_reject", blob)
        self.assertNotIn("lifecycle meal", blob)

    def test_batch_review_dry_run_and_execute(self) -> None:
        first = propose_change(
            self.svc, self.access, "create", {"kind": "fact", "summary": "batch one"}, now=NOW
        )
        second = propose_change(
            self.svc, self.access, "create", {"kind": "fact", "summary": "batch two"}, now=NOW
        )
        preview = batch_review_proposals(
            self.svc,
            self.access,
            [first["proposal_id"], second["proposal_id"]],
            "approve",
            dry_run=True,
            now=NOW,
        )
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["approved"], 2)
        self.assertEqual(_memory_count(self.db), 0)
        executed = batch_review_proposals(
            self.svc,
            self.access,
            [first["proposal_id"], second["proposal_id"]],
            "approve",
            dry_run=False,
            now=NOW,
        )
        self.assertFalse(executed["dry_run"])
        self.assertEqual(executed["approved"], 2)
        self.assertEqual(_memory_count(self.db), 2)

    def test_cross_owner_project_session_isolation(self) -> None:
        proposed = propose_change(
            self.svc,
            self.access,
            "create",
            {"kind": "fact", "summary": CANARY_SUMMARY},
            now=NOW,
        )
        other_owner = Access("v", "s", "p", ALL_PERMS)
        other_project = Access("u", "s", "other", ALL_PERMS)
        other_session = Access("u", "other", "p", ALL_PERMS)
        for foreign in (other_owner, other_project, other_session):
            self.assertEqual(list_proposals(self.svc, foreign, now=NOW), [])
            self.assertIsNone(get_proposal(self.svc, foreign, proposed["proposal_id"], now=NOW))
            with self.assertRaises(LookupError) as missing:
                review_proposal(
                    self.svc, foreign, proposed["proposal_id"], "approve", dry_run=True, now=NOW
                )
            self.assertNotIn(CANARY_SUMMARY, str(missing.exception))
            self.assertNotIn(proposed["proposal_id"], str(missing.exception).replace("proposal is not visible", ""))

        listed = list_proposals(self.svc, self.access, include_preview=True, now=NOW)
        self.assertEqual(listed[0]["payload"]["summary"], CANARY_SUMMARY)
        other = Access("v", "s", "p", ALL_PERMS)
        propose_change(
            self.svc,
            other,
            "create",
            {"kind": "fact", "summary": OTHER_OWNER_SUMMARY},
            now=NOW,
        )
        mine = json.dumps(list_proposals(self.svc, self.access, now=NOW), ensure_ascii=False)
        self.assertNotIn(OTHER_OWNER_SUMMARY, mine)

    def test_nonfinite_now_rejected(self) -> None:
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                propose_change(
                    self.svc,
                    self.access,
                    "create",
                    {"kind": "fact", "summary": "clock"},
                    now=bad,
                )
            with self.assertRaises(ValueError):
                list_proposals(self.svc, self.access, now=bad)
            with self.assertRaises(ValueError):
                run_doctor(self.db, now=bad)
        code, _, err = _cli([
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", "nan", "proposals",
        ])
        self.assertEqual(code, 2)
        self.assertTrue(err)

    def test_cli_web_mcp_readonly_and_scope_rejection(self) -> None:
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW),
        ]
        code, out, err = _cli(
            base + ["propose", "--action", "create", "--kind", "fact", "--summary", "cli meal", "--json"]
        )
        self.assertEqual(code, 0, err)
        proposed = json.loads(out)
        proposal_id = proposed["proposal_id"]

        code, listed, err = _cli(base + ["--read-only", "proposals", "--json"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(listed)["count"], 1)

        code, preview, err = _cli(
            base + [
                "review-proposal", "--proposal-id", proposal_id,
                "--decision", "approve", "--json", "--read-only",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(preview)["dry_run"])
        self.assertEqual(_memory_count(self.db), 0)

        code, _, err = _cli(
            base + ["--read-only", "propose", "--action", "create", "--kind", "fact", "--summary", "nope"]
        )
        self.assertEqual(code, 2)
        self.assertIn("read-only", err)

        code, _, err = _cli(
            base + [
                "--read-only", "review-proposal", "--proposal-id", proposal_id,
                "--decision", "approve", "--execute",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("read-only", err)

        code, executed, err = _cli(
            base + [
                "review-proposal", "--proposal-id", proposal_id,
                "--decision", "approve", "--execute", "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(executed)["status"], "approved")
        self.assertEqual(_memory_count(self.db), 1)

        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-staging",
            initial_now=NOW,
        )
        host, port = self._start(app)
        status, denied = self._json(host, port, "GET", "/api/staging/proposals")
        self.assertEqual(status, 403)
        status, listed_web = self._json(
            host, port, "GET", "/api/staging/proposals", token="tok-staging"
        )
        self.assertEqual(status, 200, listed_web)
        self.assertGreaterEqual(listed_web["count"], 1)
        status, owner_block = self._json(
            host, port, "GET", "/api/staging/proposals?owner=other", token="tok-staging"
        )
        self.assertEqual(status, 400)
        status, bad_now = self._json(
            host, port, "GET", "/api/staging/proposals?now=nan", token="tok-staging"
        )
        self.assertEqual(status, 400)
        status, proposed_web = self._json(
            host, port, "POST", "/api/staging/propose",
            payload={"action": "create", "payload": {"kind": "fact", "summary": "web meal"}},
            token="tok-staging",
        )
        self.assertEqual(status, 200, proposed_web)
        web_id = proposed_web["proposal_id"]
        status, dry_web = self._json(
            host, port, "POST", "/api/staging/review",
            payload={"proposal_id": web_id, "decision": "approve"},
            token="tok-staging",
        )
        self.assertEqual(status, 200, dry_web)
        self.assertTrue(dry_web["dry_run"])
        status, escalate = self._json(
            host, port, "POST", "/api/staging/propose",
            payload={
                "action": "create",
                "payload": {"kind": "fact", "summary": "x"},
                "owner": "attacker",
            },
            token="tok-staging",
        )
        self.assertEqual(status, 400)

        readonly_app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-ro",
            initial_now=NOW,
            read_only=True,
        )
        ro_host, ro_port = self._start(readonly_app)
        status, blocked = self._json(
            ro_host, ro_port, "POST", "/api/staging/propose",
            payload={"action": "create", "payload": {"kind": "fact", "summary": "blocked"}},
            token="tok-ro",
        )
        self.assertEqual(status, 403)
        status, dry_ok = self._json(
            ro_host, ro_port, "POST", "/api/staging/review",
            payload={"proposal_id": web_id, "decision": "reject", "dry_run": True},
            token="tok-ro",
        )
        self.assertEqual(status, 200, dry_ok)
        status, exec_blocked = self._json(
            ro_host, ro_port, "POST", "/api/staging/review",
            payload={"proposal_id": web_id, "decision": "reject", "dry_run": False},
            token="tok-ro",
        )
        self.assertEqual(status, 403)

        caps = workbench_capabilities()
        self.assertIn("staging", [item["id"] for item in caps["modules"]])
        self.assertIn("GET /api/staging/proposals", caps["routes"])

        writer = self._server()
        listed_mcp = _mcp_payload(self._call(writer, "memory_list_proposals", {}))
        self.assertGreaterEqual(listed_mcp["count"], 1)
        created = _mcp_payload(
            self._call(
                writer,
                "memory_propose",
                {"action": "create", "payload": {"kind": "fact", "summary": "mcp meal"}},
            )
        )
        mcp_id = created["proposal_id"]
        dry_mcp = _mcp_payload(
            self._call(
                writer,
                "memory_review_proposal",
                {"proposal_id": mcp_id, "decision": "approve"},
            )
        )
        self.assertTrue(dry_mcp["dry_run"])
        reader = self._server(read_only=True)
        allowed = self._call(reader, "memory_list_proposals", {})
        self.assertFalse(allowed["result"]["isError"])
        denied_propose = self._call(
            reader,
            "memory_propose",
            {"action": "create", "payload": {"kind": "fact", "summary": "nope"}},
        )
        self.assertTrue(denied_propose["result"]["isError"])
        self.assertIn("read-only", denied_propose["result"]["content"][0]["text"])
        denied_exec = self._call(
            reader,
            "memory_review_proposal",
            {"proposal_id": mcp_id, "decision": "approve", "dry_run": False},
        )
        self.assertTrue(denied_exec["result"]["isError"])
        for tool, args in (
            ("memory_list_proposals", {"owner": "other"}),
            ("memory_propose", {"action": "create", "payload": {"kind": "fact", "summary": "x"}, "owner": "other"}),
            ("memory_review_proposal", {"proposal_id": mcp_id, "decision": "approve", "now": NOW}),
            ("memory_review_proposal", {"proposal_id": mcp_id, "decision": "approve", "permissions": ["memory:write"]}),
        ):
            denied_priv = self._call(writer, tool, args)
            self.assertTrue(denied_priv["result"]["isError"])
            self.assertIn("cannot override", denied_priv["result"]["content"][0]["text"])

        report = run_doctor(self.db, owner="u", now=NOW)
        pending = [check for check in report.checks if check.name == "staging.pending"]
        self.assertEqual(len(pending), 1)
        self.assertGreaterEqual(pending[0].details.get("pending_count", 0), 1)
        self.assertNotIn(CANARY_SUMMARY, json.dumps(report.to_dict(), ensure_ascii=False))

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
        server = McpMemoryServer(config, service=self.svc if not read_only else MemoryService(self.db, read_only=True))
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


if __name__ == "__main__":
    unittest.main()
