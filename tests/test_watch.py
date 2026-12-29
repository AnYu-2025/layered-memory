# SPDX-License-Identifier: MIT
"""Deterministic memory watches, saved queries, and proactive alerts."""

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
from layered_memory.audit import AUDIT_TABLE, AuditLog
from layered_memory.cli import main as cli_main
from layered_memory.doctor import run_doctor
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.staging import propose_change
from layered_memory.watch import (
    WATCHES_TABLE,
    add_watch,
    evaluate_watches,
    inspect_watch_counts,
    list_watches,
    remove_watch,
    render_watch_report_markdown,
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
L2_CANARY = "L2_FIELD_WATCH_CANARY_91bc"
OTHER_OWNER_SUMMARY = "OTHER_OWNER_WATCH_CANARY_55aa"
OTHER_PROJECT_SUMMARY = "OTHER_PROJECT_WATCH_CANARY_22dd"
OTHER_SESSION_SUMMARY = "OTHER_SESSION_WATCH_CANARY_33ee"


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


def _audit_blob(db: Path, owner: str) -> str:
    if AUDIT_TABLE not in _table_names(db):
        return ""
    events = AuditLog(MemoryService(db, read_only=True)).query(
        Access(owner, "s", "p", ALL_PERMS),
        limit=200,
    )
    return json.dumps([event.to_dict() for event in events], ensure_ascii=False)


class WatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-watch-")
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
        expires_at: float | None = None,
        details: tuple[Detail, ...] = (),
        kind: str = "fact",
    ) -> str:
        acc = self.access if access is None else access
        point = self.svc.record_point(acc, key, summary, source_key=key, now=now)
        admission = self.svc.consolidate(
            acc,
            point,
            Draft(summary, key, scope=scope, kind=kind, expires_at=expires_at, details=details),
            admission_score=1,
            now=now,
        )
        self.assertIsNotNone(admission.memory_id)
        return str(admission.memory_id)

    def test_fresh_db_readonly_list_evaluate_doctor_create_zero_tables(self) -> None:
        before = _db_fingerprint(self.db)
        listed = list_watches(self.svc, self.access, now=NOW)
        self.assertEqual(listed, [])
        report = evaluate_watches(self.svc, self.access, now=NOW)
        self.assertEqual(report["evaluated_count"], 0)
        self.assertEqual(report["triggered_count"], 0)
        self.assertEqual(report["highest_severity"], "none")
        self.assertEqual(report["alerts"], [])
        counts = inspect_watch_counts(self.db, owner="u")
        self.assertFalse(counts["available"])
        self.assertEqual(counts["enabled_count"], 0)
        self.assertEqual(counts["total_count"], 0)
        doctor = run_doctor(self.db, owner="u", now=NOW)
        watches = [check for check in doctor.checks if check.name == "watches.counts"]
        self.assertEqual(len(watches), 1)
        self.assertEqual(watches[0].status, "ok")
        self.assertEqual(watches[0].details.get("enabled_count"), 0)
        self.assertEqual(watches[0].details.get("total_count"), 0)
        self.assertNotIn(WATCHES_TABLE, _table_names(self.db))
        self.assertEqual(_db_fingerprint(self.db), before)

        code, out, err = _cli([
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW), "watch-list", "--json",
        ])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["count"], 0)
        code, check_out, err = _cli([
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW), "watch-check", "--json",
        ])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(check_out)["evaluated_count"], 0)
        self.assertNotIn(WATCHES_TABLE, _table_names(self.db))
        self.assertEqual(_db_fingerprint(self.db), before)

    def test_all_five_rule_types_and_secret_canary_never_echoed(self) -> None:
        meal_id = self.make("meal", "watch pork rice")
        soon_id = self.make("soon", "expires tomorrow", expires_at=NOW + 3600)
        secret_id = self.make("token", f"leaked {SECRET_CANARY}")
        propose_change(
            self.svc,
            self.access,
            "create",
            {"kind": "fact", "summary": "pending watch meal"},
            now=NOW,
        )

        query_watch = add_watch(
            self.svc, self.access, "meal-query", "query_match",
            {"query": "pork rice", "min_hits": 1},
            severity="info", now=NOW,
        )
        expire_watch = add_watch(
            self.svc, self.access, "soon-expire", "expiring_soon",
            {"within_seconds": 86400, "min_count": 1},
            severity="warning", now=NOW,
        )
        ratio_watch = add_watch(
            self.svc, self.access, "unconfirmed", "unconfirmed_ratio",
            {"max_ratio": 0.0},
            severity="warning", now=NOW,
        )
        pending_watch = add_watch(
            self.svc, self.access, "pending", "pending_proposals",
            {"min_count": 1},
            severity="critical", now=NOW,
        )
        hygiene_watch = add_watch(
            self.svc, self.access, "hygiene", "secret_hygiene",
            {"min_count": 1},
            severity="critical", now=NOW,
        )
        self.assertFalse(query_watch["updated"])

        report = evaluate_watches(self.svc, self.access, now=NOW)
        by_name = {item["name"]: item for item in report["alerts"]}
        self.assertTrue(by_name["meal-query"]["triggered"])
        self.assertIn(meal_id, by_name["meal-query"]["memory_ids"])
        self.assertTrue(by_name["soon-expire"]["triggered"])
        self.assertIn(soon_id, by_name["soon-expire"]["memory_ids"])
        self.assertTrue(by_name["unconfirmed"]["triggered"])
        self.assertTrue(by_name["pending"]["triggered"])
        self.assertGreaterEqual(by_name["pending"]["metrics"]["pending_count"], 1)
        self.assertTrue(by_name["hygiene"]["triggered"])
        self.assertIn(secret_id, by_name["hygiene"]["memory_ids"])
        self.assertIn("api_sk", by_name["hygiene"]["metrics"]["rule_ids"])
        dumped = json.dumps(report, ensure_ascii=False)
        self.assertNotIn(SECRET_CANARY, dumped)
        self.assertEqual(report["highest_severity"], "critical")
        self.assertGreaterEqual(report["triggered_count"], 5)

        markdown = render_watch_report_markdown(report)
        self.assertIn("secret_hygiene", markdown)
        self.assertNotIn(SECRET_CANARY, markdown)
        self.assertNotIn(SECRET_CANARY, _audit_blob(self.db, "u"))

        quiet = evaluate_watches(
            self.svc,
            self.access,
            now=NOW,
            rules=[{
                "name": "no-hit",
                "rule_type": "query_match",
                "params": {"query": "zzzz-no-match", "min_hits": 1},
                "severity": "info",
            }],
            only_triggered=True,
        )
        self.assertTrue(all(item["triggered"] for item in quiet["alerts"]))
        self.assertNotIn("no-hit", [item["name"] for item in quiet["alerts"]])

        kind_miss = evaluate_watches(
            self.svc,
            self.access,
            now=NOW,
            rules=[{
                "rule_type": "query_match",
                "query": "pork rice",
                "kind": "constraint",
                "min_hits": 1,
            }],
        )
        adhoc = [item for item in kind_miss["alerts"] if item["watch_id"].startswith("adhoc_")]
        self.assertEqual(len(adhoc), 1)
        self.assertFalse(adhoc[0]["triggered"])

    def test_add_upsert_remove_lifecycle_and_metadata_audit(self) -> None:
        first = add_watch(
            self.svc, self.access, "lifecycle", "query_match",
            {"query": "alpha"},
            severity="info", now=NOW,
        )
        self.assertFalse(first["updated"])
        watch_id = first["watch_id"]
        second = add_watch(
            self.svc, self.access, "lifecycle", "pending_proposals",
            {"min_count": 2},
            severity="critical", now=NOW,
        )
        self.assertTrue(second["updated"])
        self.assertEqual(second["watch_id"], watch_id)
        self.assertEqual(second["rule_type"], "pending_proposals")
        listed = list_watches(self.svc, self.access, now=NOW)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["severity"], "critical")

        missing = remove_watch(self.svc, self.access, watch_id="watch_missing", now=NOW)
        self.assertEqual(missing, {"deleted": False, "watch_id": None, "name": None})
        removed = remove_watch(self.svc, self.access, name="lifecycle", now=NOW)
        self.assertTrue(removed["deleted"])
        self.assertEqual(removed["watch_id"], watch_id)
        self.assertEqual(list_watches(self.svc, self.access, now=NOW), [])

        blob = _audit_blob(self.db, "u")
        self.assertIn("watch_add", blob)
        self.assertIn("watch_remove", blob)
        events = json.loads(blob)
        for event in events:
            if event.get("action") in {"watch_add", "watch_remove"}:
                detail = event.get("detail") or {}
                dumped_detail = json.dumps(detail)
                self.assertNotIn("alpha", dumped_detail)
                self.assertNotIn("params", dumped_detail)
                self.assertNotIn("lifecycle", dumped_detail)
                self.assertIn("count", detail)

        doctor = run_doctor(self.db, owner="u", now=NOW)
        watches = [check for check in doctor.checks if check.name == "watches.counts"]
        self.assertEqual(watches[0].details.get("total_count"), 0)
        extra = [check for check in doctor.checks if check.name == "schema.extra_tables"]
        self.assertEqual(extra, [])

    def test_cross_owner_project_session_l2_and_expired_isolation(self) -> None:
        own_id = self.make(
            "own",
            "scoped watch meal",
            details=(Detail("note", "note", L2_CANARY),),
        )
        other_owner = Access("other", "s", "p", ALL_PERMS)
        other_project = Access("u", "s", "other-p", ALL_PERMS)
        other_session = Access("u", "other-s", "p", ALL_PERMS)
        self.make("oo", OTHER_OWNER_SUMMARY, access=other_owner)
        self.make("op", OTHER_PROJECT_SUMMARY, access=other_project, scope="project")
        self.make("os", OTHER_SESSION_SUMMARY, access=other_session, scope="session")
        expired_id = self.make("old", "expired watch meal", expires_at=NOW + 10)
        forgotten_id = self.make("gone", "forgotten watch meal")
        self.svc.forget_memory(self.access, forgotten_id, now=NOW)

        add_watch(
            self.svc, self.access, "iso-query", "query_match",
            {"query": "watch meal", "min_hits": 1},
            now=NOW,
        )
        add_watch(
            self.svc, other_owner, "other-owner-watch", "query_match",
            {"query": OTHER_OWNER_SUMMARY, "min_hits": 1},
            now=NOW,
        )

        report = evaluate_watches(self.svc, self.access, now=NOW + 20)
        dumped = json.dumps(report, ensure_ascii=False)
        self.assertNotIn(L2_CANARY, dumped)
        self.assertNotIn(OTHER_OWNER_SUMMARY, dumped)
        self.assertNotIn(OTHER_PROJECT_SUMMARY, dumped)
        self.assertNotIn(OTHER_SESSION_SUMMARY, dumped)
        alert = report["alerts"][0]
        self.assertTrue(alert["triggered"])
        self.assertIn(own_id, alert["memory_ids"])
        self.assertNotIn(expired_id, alert["memory_ids"])
        self.assertNotIn(forgotten_id, alert["memory_ids"])

        listed_other = list_watches(self.svc, other_owner, now=NOW)
        self.assertEqual(len(listed_other), 1)
        self.assertEqual(listed_other[0]["name"], "other-owner-watch")
        stolen = remove_watch(
            self.svc, self.access, watch_id=listed_other[0]["watch_id"], now=NOW
        )
        self.assertFalse(stolen["deleted"])
        self.assertEqual(len(list_watches(self.svc, other_owner, now=NOW)), 1)
        self.assertEqual(len(list_watches(self.svc, other_project, now=NOW)), 0)
        self.assertEqual(len(list_watches(self.svc, other_session, now=NOW)), 0)

        l2_eval = evaluate_watches(
            self.svc,
            self.access,
            now=NOW,
            rules=[{
                "rule_type": "query_match",
                "params": {"query": L2_CANARY, "min_hits": 1},
            }],
        )
        l2_dump = json.dumps(l2_eval, ensure_ascii=False)
        self.assertNotIn(L2_CANARY, l2_dump)

    def test_nonfinite_now_and_invalid_thresholds_rejected(self) -> None:
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                add_watch(
                    self.svc, self.access, "clock", "query_match",
                    {"query": "x"}, now=bad,
                )
            with self.assertRaises(ValueError):
                list_watches(self.svc, self.access, now=bad)
            with self.assertRaises(ValueError):
                evaluate_watches(self.svc, self.access, now=bad)
            with self.assertRaises(ValueError):
                run_doctor(self.db, now=bad)
        with self.assertRaises(ValueError):
            add_watch(self.svc, self.access, "bad-rule", "not_a_rule", {}, now=NOW)
        with self.assertRaises(ValueError):
            add_watch(
                self.svc, self.access, "bad-ratio", "unconfirmed_ratio",
                {"max_ratio": 1.5}, now=NOW,
            )
        with self.assertRaises(ValueError):
            add_watch(
                self.svc, self.access, "bad-window", "expiring_soon",
                {"within_seconds": 0}, now=NOW,
            )
        with self.assertRaises(ValueError):
            add_watch(
                self.svc, self.access, "bad-hits", "query_match",
                {"query": "x", "min_hits": 0}, now=NOW,
            )
        with self.assertRaises(ValueError):
            add_watch(
                self.svc, self.access, "bad-conf", "query_match",
                {"query": "x", "min_confidence": math.nan}, now=NOW,
            )
        with self.assertRaises(ValueError):
            add_watch(
                self.svc, self.access, "bad-sev", "secret_hygiene",
                {}, severity="fatal", now=NOW,
            )
        code, _, err = _cli([
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", "nan", "watch-list",
        ])
        self.assertEqual(code, 2)
        self.assertTrue(err)
        self.assertNotIn(WATCHES_TABLE, _table_names(self.db))

    def test_cli_web_mcp_readonly_and_scope_rejection(self) -> None:
        self.make("cli", "cli watch meal")
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(NOW),
        ]
        code, out, err = _cli(
            base + [
                "watch-add", "--name", "cli-meal", "--rule-type", "query_match",
                "--query", "cli watch meal", "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        added = json.loads(out)
        self.assertFalse(added["updated"])
        watch_id = added["watch_id"]

        code, listed, err = _cli(base + ["--read-only", "watch-list", "--json"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(listed)["count"], 1)
        code, checked, err = _cli(
            base + ["--read-only", "watch-check", "--json", "--only-triggered"]
        )
        self.assertEqual(code, 0, err)
        self.assertGreaterEqual(json.loads(checked)["triggered_count"], 1)
        code, md, err = _cli(base + ["watch-check", "--markdown"])
        self.assertEqual(code, 0, err)
        self.assertIn("Memory watch report", md)

        code, _, err = _cli(
            base + [
                "--read-only", "watch-add", "--name", "blocked",
                "--rule-type", "secret_hygiene",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("read-only", err)
        code, _, err = _cli(
            base + ["--read-only", "watch-remove", "--watch-id", watch_id]
        )
        self.assertEqual(code, 2)
        self.assertIn("read-only", err)

        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-watch",
            initial_now=NOW,
        )
        host, port = self._start(app)
        status, denied = self._json(host, port, "GET", "/api/watches")
        self.assertEqual(status, 403)
        status, listed_web = self._json(
            host, port, "GET", "/api/watches", token="tok-watch"
        )
        self.assertEqual(status, 200, listed_web)
        self.assertGreaterEqual(listed_web["count"], 1)
        status, owner_block = self._json(
            host, port, "GET", "/api/watches?owner=other", token="tok-watch"
        )
        self.assertEqual(status, 400)
        status, bad_now = self._json(
            host, port, "GET", "/api/watches/evaluate?now=nan", token="tok-watch"
        )
        self.assertEqual(status, 400)
        status, evaluated = self._json(
            host, port, "GET", "/api/watches/evaluate", token="tok-watch"
        )
        self.assertEqual(status, 200, evaluated)
        self.assertGreaterEqual(evaluated["evaluated_count"], 1)
        status, added_web = self._json(
            host, port, "POST", "/api/watches",
            payload={
                "name": "web-hygiene",
                "rule_type": "secret_hygiene",
                "params": {"min_count": 1},
            },
            token="tok-watch",
        )
        self.assertEqual(status, 200, added_web)
        web_id = added_web["watch_id"]
        status, escalate = self._json(
            host, port, "POST", "/api/watches",
            payload={
                "name": "escalate",
                "rule_type": "secret_hygiene",
                "owner": "attacker",
            },
            token="tok-watch",
        )
        self.assertEqual(status, 400)
        status, removed_web = self._json(
            host, port, "POST", "/api/watches/remove",
            payload={"watch_id": web_id},
            token="tok-watch",
        )
        self.assertEqual(status, 200, removed_web)
        self.assertTrue(removed_web["deleted"])
        status, added_again = self._json(
            host, port, "POST", "/api/watches",
            payload={
                "name": "web-delete",
                "rule_type": "pending_proposals",
                "params": {"min_count": 1},
            },
            token="tok-watch",
        )
        self.assertEqual(status, 200, added_again)
        status, deleted = self._json(
            host, port, "DELETE",
            f"/api/watches?watch_id={added_again['watch_id']}",
            token="tok-watch",
        )
        self.assertEqual(status, 200, deleted)
        self.assertTrue(deleted["deleted"])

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
            ro_host, ro_port, "POST", "/api/watches",
            payload={"name": "nope", "rule_type": "secret_hygiene"},
            token="tok-ro",
        )
        self.assertEqual(status, 403)
        status, blocked_rm = self._json(
            ro_host, ro_port, "POST", "/api/watches/remove",
            payload={"watch_id": watch_id},
            token="tok-ro",
        )
        self.assertEqual(status, 403)
        status, ro_eval = self._json(
            ro_host, ro_port, "GET", "/api/watches/evaluate", token="tok-ro"
        )
        self.assertEqual(status, 200, ro_eval)

        caps = workbench_capabilities()
        self.assertIn("watches", [item["id"] for item in caps["modules"]])
        self.assertIn("GET /api/watches/evaluate", caps["routes"])

        writer = self._server()
        listed_mcp = _mcp_payload(self._call(writer, "memory_list_watches", {}))
        self.assertGreaterEqual(listed_mcp["count"], 1)
        created = _mcp_payload(
            self._call(
                writer,
                "memory_add_watch",
                {
                    "name": "mcp-meal",
                    "rule_type": "query_match",
                    "params": {"query": "cli watch meal", "min_hits": 1},
                },
            )
        )
        mcp_id = created["watch_id"]
        evaluated_mcp = _mcp_payload(self._call(writer, "memory_evaluate_watches", {}))
        self.assertGreaterEqual(evaluated_mcp["evaluated_count"], 1)
        reader = self._server(read_only=True)
        allowed = self._call(reader, "memory_list_watches", {})
        self.assertFalse(allowed["result"]["isError"])
        allowed_eval = self._call(reader, "memory_evaluate_watches", {})
        self.assertFalse(allowed_eval["result"]["isError"])
        denied_add = self._call(
            reader,
            "memory_add_watch",
            {"name": "nope", "rule_type": "secret_hygiene", "params": {}},
        )
        self.assertTrue(denied_add["result"]["isError"])
        self.assertIn("read-only", denied_add["result"]["content"][0]["text"])
        denied_rm = self._call(reader, "memory_remove_watch", {"watch_id": mcp_id})
        self.assertTrue(denied_rm["result"]["isError"])
        for tool, args in (
            ("memory_list_watches", {"owner": "other"}),
            ("memory_evaluate_watches", {"now": NOW}),
            ("memory_add_watch", {
                "name": "x", "rule_type": "secret_hygiene", "params": {}, "owner": "other",
            }),
            ("memory_remove_watch", {"watch_id": mcp_id, "permissions": ["memory:write"]}),
        ):
            denied_priv = self._call(writer, tool, args)
            self.assertTrue(denied_priv["result"]["isError"])
            self.assertIn("cannot override", denied_priv["result"]["content"][0]["text"])

        removed_mcp = _mcp_payload(
            self._call(writer, "memory_remove_watch", {"watch_id": mcp_id})
        )
        self.assertTrue(removed_mcp["deleted"])

        code, removed_cli, err = _cli(
            base + ["watch-remove", "--watch-id", watch_id, "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(removed_cli)["deleted"])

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
        server = McpMemoryServer(
            config,
            service=self.svc if not read_only else MemoryService(self.db, read_only=True),
        )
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
