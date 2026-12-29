# SPDX-License-Identifier: MIT
"""Append-only tamper-evident audit log, compliance export, and surfaces."""

from __future__ import annotations

import hashlib
import http.client
import json
import multiprocessing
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
from layered_memory.audit import (
    AUDIT_TABLE,
    GENESIS_HASH,
    AuditLog,
    canonical_json,
    verify_chain,
)
from layered_memory.cli import main as cli_main
from layered_memory.doctor import run_doctor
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
CANARY_SUMMARY = "CANARY_AUDIT_SUMMARY_TEXT"
CANARY_NOTE = "CANARY_AUDIT_NOTE_SECRET"
CANARY_ANSWER = "CANARY_AUDIT_ANSWER_TEXT"


def _mcp_payload(response: dict[str, Any]) -> dict[str, Any]:
    result = response["result"]
    if "structuredContent" in result and isinstance(result["structuredContent"], dict):
        return result["structuredContent"]
    loaded = json.loads(result["content"][0]["text"])
    if not isinstance(loaded, dict):
        raise AssertionError(f"tool payload is not an object: {loaded!r}")
    return loaded


def _append_worker(db_path: str, owner: str, count: int, prefix: str) -> None:
    log = AuditLog(db_path)
    for index in range(count):
        log.record(
            owner,
            "concurrent",
            actor=prefix,
            surface="api",
            target_id=f"{prefix}-{index}",
            detail={"count": index},
            now=NOW + index,
        )


class AuditTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-audit-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.db)
        self.log = AuditLog(self.svc)
        self.access = Access("u", "s", "p", ALL_PERMS)

    def make(self, key: str, summary: str, *, access: Access | None = None) -> str:
        access = self.access if access is None else access
        point = self.svc.record_point(access, key, summary, source_key=key, now=NOW)
        admission = self.svc.consolidate(
            access, point, Draft(summary, key), admission_score=1, now=NOW
        )
        self.assertEqual(admission.status, "created", admission)
        assert admission.memory_id is not None
        return admission.memory_id

    def audit_blob(self) -> str:
        conn = sqlite3.connect(self.db)
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
                (AUDIT_TABLE,),
            ).fetchone()
            if rows is None:
                return ""
            payload = conn.execute("SELECT * FROM memory_audit_log").fetchall()
            return json.dumps(payload, ensure_ascii=False, default=str)
        finally:
            conn.close()

    def _cli(self, args: list[str]) -> tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(args)
        return code, out.getvalue(), err.getvalue()


class AuditCoreTests(AuditTestCase):
    def test_hash_chain_create_and_verify(self) -> None:
        first = self.log.record(
            "u", "record", actor="s", surface="api", target_id="m1",
            detail={"status": "created", "count": 1}, now=NOW,
        )
        second = self.log.record(
            "u", "forget", actor="s", surface="api", target_id="m1",
            detail={"forgotten": True, "erase_text": False}, now=NOW + 1,
        )
        self.assertEqual(first.seq, 1)
        self.assertEqual(first.prev_hash, GENESIS_HASH)
        self.assertEqual(second.seq, 2)
        self.assertEqual(second.prev_hash, first.entry_hash)
        report = self.log.verify_chain()
        self.assertTrue(report.ok)
        self.assertEqual(report.checked, 2)
        self.assertEqual(report.head_hash, second.entry_hash)
        self.assertIsNone(report.first_broken_seq)
        again = verify_chain(db_path_or_conn=self.db)
        self.assertTrue(again.ok)
        self.assertEqual(again.head_hash, report.head_hash)

    def test_tamper_field_mutation_row_deletion_and_hash_forgery(self) -> None:
        self.log.record("u", "record", target_id="a", now=NOW)
        self.log.record("u", "confirm", target_id="a", now=NOW + 1)
        self.log.record("u", "forget", target_id="a", now=NOW + 2)
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("UPDATE memory_audit_log SET action = 'tampered' WHERE seq = 2")
            conn.commit()
        finally:
            conn.close()
        mutated = self.log.verify_chain()
        self.assertFalse(mutated.ok)
        self.assertEqual(mutated.first_broken_seq, 2)
        self.assertEqual(mutated.reason, "entry_hash_mismatch")

        self.db.unlink()
        self.svc = MemoryService(self.db)
        self.log = AuditLog(self.svc)
        self.log.record("u", "record", target_id="a", now=NOW)
        self.log.record("u", "confirm", target_id="a", now=NOW + 1)
        self.log.record("u", "forget", target_id="a", now=NOW + 2)
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("DELETE FROM memory_audit_log WHERE seq = 2")
            conn.commit()
        finally:
            conn.close()
        deleted = self.log.verify_chain()
        self.assertFalse(deleted.ok)
        self.assertEqual(deleted.reason, "sequence_gap")
        self.assertEqual(deleted.first_broken_seq, 3)

        self.db.unlink()
        self.svc = MemoryService(self.db)
        self.log = AuditLog(self.svc)
        event = self.log.record("u", "record", target_id="a", now=NOW)
        conn = sqlite3.connect(self.db)
        try:
            conn.execute(
                "UPDATE memory_audit_log SET entry_hash = ? WHERE seq = 1",
                ("f" * 64,),
            )
            conn.commit()
        finally:
            conn.close()
        forged = self.log.verify_chain()
        self.assertFalse(forged.ok)
        self.assertEqual(forged.first_broken_seq, 1)
        self.assertEqual(forged.reason, "entry_hash_mismatch")
        self.assertNotEqual(event.entry_hash, "f" * 64)

    def test_rejects_unsafe_detail_and_nonfinite_timestamps(self) -> None:
        with self.assertRaises(ValueError):
            self.log.record("u", "record", detail={"summary": CANARY_SUMMARY}, now=NOW)
        with self.assertRaises(ValueError):
            self.log.record("u", "record", detail={"note": CANARY_NOTE}, now=NOW)
        with self.assertRaises(ValueError):
            self.log.record("u", "record", detail={"count": float("nan")}, now=NOW)
        with self.assertRaises(ValueError):
            self.log.record("u", "record", now=float("inf"))
        with self.assertRaises(ValueError):
            self.log.query(self.access, since=float("nan"))
        with self.assertRaises(ValueError):
            self.log.query(self.access, limit=0)
        self.assertEqual(self.log.query(self.access), [])

    def test_cross_owner_isolation_and_privacy_canary(self) -> None:
        other = Access("v", "s", "p", ALL_PERMS)
        self.make("meal", CANARY_SUMMARY)
        self.log.record(
            "u", "record", actor="s", surface="cli", target_id="m-u",
            scope=self.access, detail={"status": "created"}, now=NOW,
        )
        self.log.record(
            "v", "record", actor="s", surface="cli", target_id="m-v",
            scope=other, detail={"status": "created"}, now=NOW + 1,
        )
        mine = self.log.query(self.access)
        theirs = self.log.query(other)
        self.assertEqual([event.owner for event in mine], ["u"])
        self.assertEqual([event.target_id for event in mine], ["m-u"])
        self.assertEqual([event.owner for event in theirs], ["v"])
        blob = json.dumps([event.to_dict() for event in mine], ensure_ascii=False)
        self.assertNotIn(CANARY_SUMMARY, blob)
        self.assertNotIn(CANARY_NOTE, blob)
        self.assertNotIn("m-v", blob)
        exported = self.log.export_bundle(self.access, now=NOW)
        export_blob = json.dumps(exported, ensure_ascii=False)
        self.assertNotIn(CANARY_SUMMARY, export_blob)
        self.assertEqual(exported["owner"], "u")
        self.assertEqual(exported["count"], 1)

    def test_deterministic_export_bundle_and_manifest(self) -> None:
        self.log.record("u", "record", target_id="a", detail={"count": 1}, now=NOW)
        self.log.record("u", "confirm", target_id="a", detail={"version": 2}, now=NOW + 1)
        first = self.log.export_bundle(self.access, now=NOW + 5)
        second = self.log.export_bundle(self.access, now=NOW + 5)
        self.assertEqual(first["manifest_sha256"], second["manifest_sha256"])
        lines = [canonical_json(event) for event in first["events"]]
        digest = hashlib.sha256(
            ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(first["manifest_sha256"], digest)
        jsonl = self.log.export_jsonl(self.access, now=NOW + 5)
        jsonl_again = self.log.export_jsonl(self.access, now=NOW + 5)
        self.assertEqual(jsonl, jsonl_again)
        parsed = [json.loads(line) for line in jsonl.splitlines() if line.strip()]
        self.assertEqual(parsed[-1]["type"], "manifest")
        self.assertEqual(parsed[-1]["manifest_sha256"], first["manifest_sha256"])
        self.assertEqual(parsed[-1]["count"], 2)
        self.assertTrue(first["verification"]["ok"])


class AuditConcurrencyTests(AuditTestCase):
    def test_threaded_begin_immediate_appends_do_not_fork_chain(self) -> None:
        errors: list[BaseException] = []

        def worker(prefix: str) -> None:
            try:
                log = AuditLog(self.db)
                for index in range(12):
                    log.record(
                        "u", "concurrent", actor=prefix, surface="api",
                        target_id=f"{prefix}-{index}", detail={"count": index},
                        now=NOW + index,
                    )
            except BaseException as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(f"t{n}",))
            for n in range(4)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        report = self.log.verify_chain()
        self.assertTrue(report.ok, report)
        self.assertEqual(report.checked, 48)
        events = self.log.query(self.access, action="concurrent", limit=1000)
        self.assertEqual(len(events), 48)
        self.assertEqual([event.seq for event in events], list(range(1, 49)))

    def test_multiprocess_begin_immediate_appends_do_not_fork_chain(self) -> None:
        self.log.record("u", "seed", target_id="seed", now=NOW)
        procs = [
            multiprocessing.Process(
                target=_append_worker,
                args=(str(self.db), "u", 8, f"p{n}"),
            )
            for n in range(3)
        ]
        for proc in procs:
            proc.start()
        for proc in procs:
            proc.join(30)
            self.assertEqual(proc.exitcode, 0)
        report = verify_chain(db_path_or_conn=self.db)
        self.assertTrue(report.ok, report)
        self.assertEqual(report.checked, 1 + 24)
        conn = sqlite3.connect(self.db)
        try:
            seqs = [int(row[0]) for row in conn.execute(
                "SELECT seq FROM memory_audit_log ORDER BY seq ASC"
            )]
            hashes = [str(row[0]) for row in conn.execute(
                "SELECT entry_hash FROM memory_audit_log ORDER BY seq ASC"
            )]
        finally:
            conn.close()
        self.assertEqual(seqs, list(range(1, 26)))
        self.assertEqual(len(set(hashes)), 25)


class AuditCliTests(AuditTestCase):
    def test_cli_list_verify_export_and_legacy_raw_audit(self) -> None:
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW),
        ]
        code, out, err = self._cli(
            base + [
                "record", "--question", "meal", "--answer", CANARY_ANSWER,
                "--source-key", "meal", "--summary", CANARY_SUMMARY,
            ]
        )
        self.assertEqual(code, 0, err)
        mid = json.loads(out)["admission"]["memory_id"]
        code, listed, err = self._cli(base + ["audit", "list", "--json"])
        self.assertEqual(code, 0, err)
        payload = json.loads(listed)
        self.assertGreaterEqual(payload["count"], 1)
        self.assertEqual(payload["events"][0]["action"], "record")
        self.assertEqual(payload["events"][0]["surface"], "cli")
        blob = listed
        self.assertNotIn(CANARY_SUMMARY, blob)
        self.assertNotIn(CANARY_ANSWER, blob)
        code, verified, err = self._cli(base + ["audit", "verify", "--json"])
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(verified)["ok"])
        export_path = Path(self.temp.name) / "audit.jsonl"
        code, exported, err = self._cli(
            base + ["audit", "export", "--out", str(export_path)]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(export_path.is_file())
        lines = [json.loads(line) for line in export_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(lines[-1]["type"], "manifest")
        code, raw, err = self._cli(base + ["audit", "--memory-id", mid])
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(raw)["raw_owner_audit"])
        code, _out, err = self._cli(base + ["audit", "list", "--since", "nan"])
        self.assertEqual(code, 2)
        self.assertIn("finite", err)
        other = [
            "--db", str(self.db), "--owner", "v", "--session", "s",
            "--project", "p", "--now", str(NOW),
        ]
        code, other_list, err = self._cli(other + ["audit", "list"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(other_list)["count"], 0)
        empty_db = Path(self.temp.name) / "preview.db"
        empty_db.write_bytes(b"")
        batch = Path(self.temp.name) / "preview.jsonl"
        batch.write_text(
            '{"op":"record","question":"q","answer":"a","source_key":"k","summary":"s"}\n',
            encoding="utf-8",
        )
        code, preview, err = self._cli(
            [
                "--db", str(empty_db), "--owner", "u", "--session", "s",
                "--project", "p", "--now", str(NOW),
                "import", str(batch), "--dry-run",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(preview)["mode"], "dry_run")
        self.assertEqual(empty_db.stat().st_size, 0)


class AuditWebTests(AuditTestCase):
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

    def test_web_audit_endpoints_auth_privacy_and_mutation_recording(self) -> None:
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-audit",
            initial_now=NOW,
        )
        host, port = self._start(app)
        status, denied = self._json(host, port, "GET", "/api/audit/events")
        self.assertEqual(status, 403)
        self.assertEqual(denied["type"], "CSRFError")
        status, recorded = self._json(
            host, port, "POST", "/api/record",
            payload={
                "question": "meal",
                "answer": CANARY_ANSWER,
                "source_key": "meal",
                "summary": CANARY_SUMMARY,
                "now": NOW,
            },
            token="tok-audit",
        )
        self.assertEqual(status, 200, recorded)
        status, events = self._json(
            host, port, "GET", "/api/audit/events", token="tok-audit",
        )
        self.assertEqual(status, 200, events)
        self.assertGreaterEqual(events["count"], 1)
        self.assertEqual(events["events"][0]["action"], "record")
        blob = json.dumps(events, ensure_ascii=False)
        self.assertNotIn(CANARY_SUMMARY, blob)
        self.assertNotIn(CANARY_ANSWER, blob)
        status, verified = self._json(
            host, port, "GET", "/api/audit/verify", token="tok-audit",
        )
        self.assertEqual(status, 200, verified)
        self.assertTrue(verified["verification"]["ok"])
        status, exported = self._json(
            host, port, "GET", "/api/audit/export", token="tok-audit",
        )
        self.assertEqual(status, 200, exported)
        self.assertIn("manifest_sha256", exported["bundle"])
        self.assertNotIn(CANARY_SUMMARY, json.dumps(exported, ensure_ascii=False))
        status, owner_block = self._json(
            host, port, "GET", "/api/audit/events?owner=v", token="tok-audit",
        )
        self.assertEqual(status, 400)
        status, bad_since = self._json(
            host, port, "GET", "/api/audit/events?since=nan", token="tok-audit",
        )
        self.assertEqual(status, 400)


class AuditMcpTests(AuditTestCase):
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

    def test_mcp_audit_recording_read_only_and_privilege_rejection(self) -> None:
        writer = self._server()
        recorded = self._call(
            writer,
            "memory_record",
            {
                "question": "meal",
                "answer": CANARY_ANSWER,
                "source_key": "meal",
                "summary": CANARY_SUMMARY,
            },
        )
        self.assertFalse(recorded["result"]["isError"], recorded)
        events = _mcp_payload(self._call(writer, "memory_audit_events", {}))
        self.assertGreaterEqual(events["count"], 1)
        self.assertEqual(events["events"][0]["action"], "memory_record")
        blob = json.dumps(events, ensure_ascii=False)
        self.assertNotIn(CANARY_SUMMARY, blob)
        self.assertNotIn(CANARY_ANSWER, blob)

        resource = writer.handle_raw(
            json.dumps({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "resources/read",
                "params": {"uri": "memory://audit"},
            }).encode("utf-8")
        )[0]
        audit_resource = json.loads(resource["result"]["contents"][0]["text"])
        self.assertTrue(audit_resource["ok"])
        self.assertGreaterEqual(audit_resource["count"], 1)
        self.assertNotIn(CANARY_SUMMARY, json.dumps(audit_resource, ensure_ascii=False))

        reader = self._server(read_only=True)
        blocked = self._call(
            reader,
            "memory_forget",
            {"memory_id": "missing"},
        )
        self.assertTrue(blocked["result"]["isError"])
        denied = _mcp_payload(self._call(writer, "memory_audit_events", {"outcome": "denied"}))
        self.assertGreaterEqual(denied["count"], 1)
        self.assertEqual(denied["events"][-1]["outcome"], "denied")
        self.assertEqual(denied["events"][-1]["detail"]["reason_code"], "read_only")

        escalated = self._call(
            writer,
            "memory_forget",
            {"memory_id": "missing", "owner": "other"},
        )
        self.assertTrue(escalated["result"]["isError"])
        denied_priv = _mcp_payload(
            self._call(writer, "memory_audit_events", {"outcome": "denied"})
        )
        reasons = {event["detail"].get("reason_code") for event in denied_priv["events"]}
        self.assertIn("privilege_escalation", reasons)
        owner_override = self._call(
            writer, "memory_audit_events", {"owner": "other"},
        )
        self.assertTrue(owner_override["result"]["isError"])
        allowed = self._call(reader, "memory_audit_events", {})
        self.assertFalse(allowed["result"]["isError"])


class AuditDoctorTests(AuditTestCase):
    def test_doctor_silent_without_table_and_privacy_safe_with_chain(self) -> None:
        self.make("doc", CANARY_SUMMARY)
        silent = run_doctor(self.db, now=NOW, owner="u")
        names = [check.name for check in silent.checks]
        self.assertNotIn("audit.chain", names)
        self.assertNotIn(AUDIT_TABLE, silent.schema.get("extra_tables", []))

        self.log.record(
            "u", "record", target_id="doc",
            detail={"status": "created"}, now=NOW,
        )
        healthy = run_doctor(self.db, now=NOW, owner="u")
        checks = [check for check in healthy.checks if check.name == "audit.chain"]
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0].status, "ok")
        self.assertEqual(checks[0].details["checked"], 1)
        self.assertIsNone(checks[0].details["first_broken_seq"])
        blob = json.dumps(healthy.to_dict(), ensure_ascii=False)
        self.assertNotIn(CANARY_SUMMARY, blob)
        self.assertNotIn(CANARY_NOTE, blob)
        self.assertNotIn(AUDIT_TABLE, healthy.schema.get("extra_tables", []))

        conn = sqlite3.connect(self.db)
        try:
            conn.execute("UPDATE memory_audit_log SET outcome = 'tampered' WHERE seq = 1")
            conn.commit()
        finally:
            conn.close()
        broken = run_doctor(self.db, now=NOW, owner="u")
        failed = [check for check in broken.checks if check.name == "audit.chain"][0]
        self.assertEqual(failed.status, "error")
        self.assertEqual(failed.details["first_broken_seq"], 1)
        self.assertEqual(broken.status, "error")
        broken_blob = json.dumps(broken.to_dict(), ensure_ascii=False)
        self.assertNotIn(CANARY_SUMMARY, broken_blob)
