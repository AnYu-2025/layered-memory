# SPDX-License-Identifier: MIT
"""Offline Phone ↔ Desktop sync bundles: export, verify, preview, apply, CLI/MCP/Android."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from typing import Any

from layered_memory import Access, Detail, Draft, MemoryService
from layered_memory.cli import main as cli_main
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.sync_bundle import (
    FORMAT_VERSION,
    MAX_BUNDLE_BYTES,
    apply_sync_import,
    dump_sync_bundle,
    export_sync_bundle,
    items_sha256,
    preview_sync_import,
    verify_sync_bundle,
)


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "android-standalone" / "app" / "src" / "main" / "python" / "mobile_runtime.py"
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
SECRET_FIELD = "L2_SECRET_VALUE_SYNC_91c0"
CLASSIFIED = "classified lunch plan"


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


def _counts(db: Path) -> tuple[int, int, int]:
    conn = sqlite3.connect(str(db))
    try:
        memories = int(conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0])
        points = int(conn.execute("SELECT COUNT(*) FROM points").fetchone()[0])
        fields = int(conn.execute("SELECT COUNT(*) FROM fields").fetchone()[0])
        return memories, points, fields
    finally:
        conn.close()


def _load_runtime():
    runtime_dir = str(RUNTIME.parent)
    src_dir = str(ROOT / "src")
    for entry in (runtime_dir, src_dir):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    import mobile_runtime

    return mobile_runtime


class SyncBundleTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-sync-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.db)
        self.access = Access("u", "s", "p", ALL_PERMS)
        self.now = time.time()

    def make(
        self,
        key: str,
        summary: str,
        *,
        access: Access | None = None,
        scope: str = "user",
        now: float | None = None,
        field_value: str | None = None,
        expires_at: float | None = None,
        permission: str | None = None,
        service: MemoryService | None = None,
        confirm: bool = False,
    ) -> str:
        acc = self.access if access is None else access
        svc = self.svc if service is None else service
        at = self.now if now is None else now
        point = svc.record_point(acc, key, summary, source_key=key, now=at)
        details = ()
        if field_value is not None:
            details = (Detail("secret", "secret", field_value),)
        admission = svc.consolidate(
            acc,
            point,
            Draft(
                summary,
                key,
                scope=scope,
                details=details,
                expires_at=expires_at,
                permission=permission,
            ),
            admission_score=1,
            now=at,
        )
        self.assertIsNotNone(admission.memory_id)
        memory_id = str(admission.memory_id)
        if confirm:
            confirmed = svc.confirm_memory(
                acc, memory_id, int(admission.version or 1), now=at
            )
            self.assertIsNotNone(confirmed)
        return memory_id

    def other_db(self) -> tuple[Path, MemoryService]:
        path = Path(self.temp.name) / f"other-{time.time_ns()}.db"
        return path, MemoryService(path)


class SyncBundleExportVerifyTests(SyncBundleTestCase):
    def test_export_verify_round_trip(self) -> None:
        memory_id = self.make("meal", "午饭选猪脚饭", field_value=SECRET_FIELD)
        bundle = export_sync_bundle(self.svc, self.access)
        self.assertEqual(bundle["format_version"], FORMAT_VERSION)
        self.assertEqual(bundle["schema_version"], 4)
        self.assertEqual(bundle["sha256"], items_sha256(bundle["items"]))
        self.assertEqual(len(bundle["source_fingerprint"]), 64)
        verified = verify_sync_bundle(bundle)
        self.assertTrue(verified["valid"], verified["errors"])
        self.assertEqual(verified["item_count"], 1)
        item = bundle["items"][0]
        self.assertEqual(item["memory_id"], memory_id)
        self.assertEqual(item["summary"], "午饭选猪脚饭")
        self.assertEqual(item["key"], "meal")
        blob = json.dumps(bundle, ensure_ascii=False)
        self.assertNotIn(SECRET_FIELD, blob)
        encoded = json.dumps(bundle, ensure_ascii=False)
        round_trip = verify_sync_bundle(encoded)
        self.assertTrue(round_trip["valid"], round_trip["errors"])

    def test_tamper_and_bad_sha256_are_rejected(self) -> None:
        self.make("meal", "午饭选猪脚饭")
        bundle = export_sync_bundle(self.svc, self.access)
        tampered = json.loads(json.dumps(bundle))
        tampered["items"][0]["summary"] = "tampered summary"
        verified = verify_sync_bundle(tampered)
        self.assertFalse(verified["valid"])
        self.assertTrue(any("sha256 mismatch" in error for error in verified["errors"]))

        bad_digest = json.loads(json.dumps(bundle))
        bad_digest["sha256"] = "0" * 64
        rejected = verify_sync_bundle(bad_digest)
        self.assertFalse(rejected["valid"])
        self.assertTrue(any("sha256 mismatch" in error for error in rejected["errors"]))

        malformed = verify_sync_bundle({"format_version": 1})
        self.assertFalse(malformed["valid"])
        self.assertTrue(malformed["errors"])

        wrong_schema = json.loads(json.dumps(bundle))
        wrong_schema["schema_version"] = 3
        schema_result = verify_sync_bundle(wrong_schema)
        self.assertFalse(schema_result["valid"])
        self.assertTrue(
            any("schema_version must be 4" in error for error in schema_result["errors"])
        )

        for field, bad_val in (("format_version", True), ("format_version", 1.0), ("schema_version", 4.0)):
            bad_ver = json.loads(json.dumps(bundle))
            bad_ver[field] = bad_val
            ver_res = verify_sync_bundle(bad_ver)
            self.assertFalse(ver_res["valid"], msg=f"{field}={bad_val!r} must be rejected")

        with self.assertRaises(ValueError):
            preview_sync_import(self.svc, self.access, tampered)

    def test_scope_permission_forgotten_and_expired_are_excluded(self) -> None:
        visible = self.make("meal", "visible pork rice", field_value=SECRET_FIELD)
        other_owner = Access("other", "s", "p", ALL_PERMS)
        self.make("secret-owner", "owner leak", access=other_owner)
        other_project = Access("u", "s", "other-p", ALL_PERMS)
        self.make("proj", "project leak", access=other_project, scope="project")
        other_session = Access("u", "other-s", "p", ALL_PERMS)
        self.make("sess", "session leak", access=other_session, scope="session")
        expired = self.make(
            "old",
            "expired meal",
            now=self.now - 20,
            expires_at=self.now - 5,
        )
        forgotten = self.make("gone", "forgotten meal")
        self.svc.forget_memory(self.access, forgotten, now=self.now)
        classified_access = Access(
            "u",
            "s",
            "p",
            ALL_PERMS | frozenset({"memory:classified"}),
        )
        classified = self.make(
            "secret-key",
            CLASSIFIED,
            access=classified_access,
            permission="memory:classified",
        )
        bundle = export_sync_bundle(self.svc, self.access)
        verified = verify_sync_bundle(bundle)
        self.assertTrue(verified["valid"], verified["errors"])
        ids = {item["memory_id"] for item in bundle["items"]}
        summaries = {item["summary"] for item in bundle["items"]}
        self.assertIn(visible, ids)
        self.assertNotIn(expired, ids)
        self.assertNotIn(forgotten, ids)
        self.assertNotIn(classified, ids)
        self.assertNotIn("owner leak", summaries)
        self.assertNotIn("project leak", summaries)
        self.assertNotIn("session leak", summaries)
        self.assertNotIn("expired meal", summaries)
        self.assertNotIn("forgotten meal", summaries)
        self.assertNotIn(CLASSIFIED, summaries)
        blob = json.dumps(bundle, ensure_ascii=False)
        self.assertNotIn(SECRET_FIELD, blob)

        limited = Access(
            "u",
            "s",
            "p",
            ALL_PERMS | frozenset({"memory:classified"}),
        )
        allowed = export_sync_bundle(self.svc, limited)
        allowed_ids = {item["memory_id"] for item in allowed["items"]}
        self.assertIn(classified, allowed_ids)

    def test_export_and_preview_are_read_only(self) -> None:
        self.make("meal", "午饭选猪脚饭")
        before_tables = _table_names(self.db)
        before_counts = _counts(self.db)
        bundle = export_sync_bundle(self.svc, self.access, limit=10)
        preview = preview_sync_import(self.svc, self.access, bundle)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["identical"], 1)
        self.assertEqual(_table_names(self.db), before_tables)
        self.assertEqual(_counts(self.db), before_counts)
        self.assertNotIn("memory_links", before_tables)
        self.assertNotIn("memory_audit_log", before_tables)

        fresh = Path(self.temp.name) / "fresh.db"
        MemoryService(fresh)
        fresh_tables = _table_names(fresh)
        empty = export_sync_bundle(MemoryService(fresh, read_only=True), self.access)
        self.assertEqual(empty["items"], [])
        preview_sync_import(MemoryService(fresh, read_only=True), self.access, empty)
        self.assertEqual(_table_names(fresh), fresh_tables)

    def test_since_and_limit_bounds(self) -> None:
        older = self.make("old-meal", "older meal", now=self.now - 50)
        newer = self.make("new-meal", "newer meal", now=self.now - 5)
        bundle = export_sync_bundle(self.svc, self.access, since=self.now - 10)
        ids = {item["memory_id"] for item in bundle["items"]}
        self.assertIn(newer, ids)
        self.assertNotIn(older, ids)
        capped = export_sync_bundle(self.svc, self.access, limit=1)
        self.assertEqual(len(capped["items"]), 1)
        with self.assertRaises(ValueError):
            export_sync_bundle(self.svc, self.access, limit=0)
        with self.assertRaises(ValueError):
            export_sync_bundle(self.svc, self.access, since=float("nan"))

    def test_dump_preserves_integral_floats_and_fits_size_limit(self) -> None:
        self.make("meal", "integral timestamp meal", now=1798565094.0)
        bundle = export_sync_bundle(self.svc, self.access)
        dumped = dump_sync_bundle(bundle)
        self.assertIn("1798565094.0", dumped)
        self.assertTrue(verify_sync_bundle(dumped)["valid"])
        self.assertLessEqual(len(dumped.encode("utf-8")), MAX_BUNDLE_BYTES)
        pretty_bytes = len(dumped.encode("utf-8"))
        compact = dump_sync_bundle(bundle, max_bytes=pretty_bytes - 1)
        self.assertNotEqual(compact, dumped)
        self.assertLessEqual(len(compact.encode("utf-8")), pretty_bytes - 1)
        self.assertTrue(verify_sync_bundle(compact)["valid"])
        self.assertEqual(
            json.loads(compact)["sha256"],
            bundle["sha256"],
        )


class SyncBundleImportTests(SyncBundleTestCase):
    def test_preview_classifies_identical_new_and_conflict(self) -> None:
        source_db, source = self.other_db()
        self.make("meal", "source pork rice", service=source)
        self.make("tea", "source milk tea", service=source)
        bundle = export_sync_bundle(source, self.access)

        dest_db, dest = self.other_db()
        self.make("meal", "local wonton noodles", service=dest, confirm=True)
        preview = preview_sync_import(dest, self.access, bundle)
        self.assertEqual(preview["conflict"], 1)
        self.assertEqual(preview["new"], 1)
        statuses = {row["key"]: row for row in preview["items"]}
        self.assertEqual(statuses["meal"]["status"], "conflict")
        self.assertTrue(statuses["meal"]["local_permanent"])
        self.assertTrue(statuses["meal"]["local_confirmed"])
        self.assertEqual(statuses["tea"]["status"], "new")
        self.assertEqual(_counts(dest_db)[0], 1)

        apply_sync_import(dest, self.access, bundle, conflict_policy="skip")
        again = preview_sync_import(dest, self.access, bundle)
        tea = {row["key"]: row for row in again["items"]}
        self.assertEqual(tea["tea"]["status"], "identical")
        self.assertEqual(tea["meal"]["status"], "conflict")

    def test_apply_is_idempotent_and_protects_permanent_memory(self) -> None:
        source_db, source = self.other_db()
        self.make("meal", "source pork rice", service=source)
        self.make("tea", "source milk tea", service=source)
        bundle = export_sync_bundle(source, self.access)

        dest_db, dest = self.other_db()
        local_id = self.make(
            "meal", "local wonton noodles", service=dest, confirm=True
        )
        first = apply_sync_import(dest, self.access, bundle, conflict_policy="skip")
        self.assertEqual(first["created"], 1)
        self.assertEqual(first["conflict"], 1)
        self.assertGreaterEqual(first["protected_permanent"], 1)
        hit = dest.get_memory(self.access, local_id)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit.summary, "local wonton noodles")
        self.assertTrue(hit.permanent)

        second = apply_sync_import(dest, self.access, bundle, conflict_policy="skip")
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["writes"], 0)
        hit_again = dest.get_memory(self.access, local_id)
        self.assertIsNotNone(hit_again)
        assert hit_again is not None
        self.assertEqual(hit_again.summary, "local wonton noodles")

        kept = apply_sync_import(
            dest, self.access, bundle, conflict_policy="keep_local"
        )
        self.assertEqual(kept["writes"], 0)
        self.assertGreaterEqual(kept["kept_local"], 1)
        self.assertEqual(
            dest.get_memory(self.access, local_id).summary,  # type: ignore[union-attr]
            "local wonton noodles",
        )

        recorded = apply_sync_import(
            dest, self.access, bundle, conflict_policy="record_as_point"
        )
        self.assertEqual(recorded["created"], 0)
        self.assertEqual(len(recorded["recorded_points"]), 1)
        self.assertEqual(
            dest.get_memory(self.access, local_id).summary,  # type: ignore[union-attr]
            "local wonton noodles",
        )
        replay = apply_sync_import(
            dest, self.access, bundle, conflict_policy="record_as_point"
        )
        self.assertEqual(replay["writes"], 0)
        self.assertEqual(
            dest.get_memory(self.access, local_id).summary,  # type: ignore[union-attr]
            "local wonton noodles",
        )

        with self.assertRaises(ValueError):
            apply_sync_import(dest, self.access, bundle, conflict_policy="overwrite")


class SyncBundleSurfaceTests(SyncBundleTestCase):
    def test_cli_export_sync_and_import_sync(self) -> None:
        self.make("meal", "CLI 猪脚饭")
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s", "--project", "p",
        ]
        dest = Path(self.temp.name) / "bundle.json"
        code, out, err = _cli(base + ["export-sync", "--out", str(dest)])
        self.assertEqual(code, 0, err)
        bundle = json.loads(dest.read_text(encoding="utf-8"))
        self.assertTrue(verify_sync_bundle(bundle)["valid"])
        code, stdout, err = _cli(base + ["export-sync"])
        self.assertEqual(code, 0, err)
        printed = json.loads(stdout)
        self.assertEqual(printed["sha256"], bundle["sha256"])

        other = Path(self.temp.name) / "dest.db"
        MemoryService(other)
        dest_base = [
            "--db", str(other), "--owner", "u", "--session", "s", "--project", "p",
        ]
        before = _counts(other)
        code, preview_out, err = _cli(
            dest_base + ["import-sync", "--input", str(dest), "--dry-run"]
        )
        self.assertEqual(code, 0, err)
        preview = json.loads(preview_out)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["new"], 1)
        self.assertEqual(_counts(other), before)

        code, applied_out, err = _cli(
            dest_base + ["import-sync", "--input", str(dest), "--apply"]
        )
        self.assertEqual(code, 0, err)
        applied = json.loads(applied_out)
        self.assertEqual(applied["created"], 1)
        code, replay_out, err = _cli(
            dest_base
            + [
                "import-sync",
                "--input",
                str(dest),
                "--apply",
                "--conflict-policy",
                "skip",
            ]
        )
        self.assertEqual(code, 0, err)
        replay = json.loads(replay_out)
        self.assertEqual(replay["writes"], 0)

        tampered = json.loads(dest.read_text(encoding="utf-8"))
        tampered["items"][0]["summary"] = "nope"
        bad = Path(self.temp.name) / "bad.json"
        bad.write_text(json.dumps(tampered), encoding="utf-8")
        code, _out, err = _cli(dest_base + ["import-sync", "--input", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("sha256 mismatch", err)

    def _server(self, *, read_only: bool = False) -> McpMemoryServer:
        bound = bind_access(
            owner=self.access.owner,
            session=self.access.session,
            project=self.access.project,
            permissions=tuple(self.access.permissions),
            read_only=read_only,
        )
        config = ServerConfig(
            db=str(self.svc.path),
            access=bound,
            read_only=read_only,
            max_message_bytes=1_048_576,
            now=None,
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

    def test_mcp_export_and_preview_are_read_only(self) -> None:
        self.make("mcp", "mcp sync memory about rice")
        writer = self._server()
        exported = _mcp_payload(
            self._call(writer, "memory_export_sync_bundle", {"limit": 10})
        )
        self.assertEqual(exported["format_version"], 1)
        self.assertTrue(verify_sync_bundle(exported)["valid"])
        preview = _mcp_payload(
            self._call(writer, "memory_preview_sync_import", {"bundle": exported})
        )
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["identical"], 1)

        reader = self._server(read_only=True)
        allowed = _mcp_payload(
            self._call(reader, "memory_export_sync_bundle", {})
        )
        self.assertTrue(verify_sync_bundle(allowed)["valid"])
        denied_path = self._call(
            writer, "memory_export_sync_bundle", {"path": "/tmp/x.json"}
        )
        self.assertTrue(denied_path["result"]["isError"])
        privilege = self._call(
            writer, "memory_preview_sync_import",
            {"bundle": exported, "owner": "other"},
        )
        self.assertTrue(privilege["result"]["isError"])

    def test_mobile_runtime_export_and_preview_wrappers(self) -> None:
        runtime = _load_runtime()
        db_path = Path(self.temp.name) / "android.db"
        self.addCleanup(runtime.stop_server)
        status = runtime.init_and_start_server(str(db_path), "127.0.0.1", 0)
        self.assertTrue(status["ok"], status)
        recorded = runtime.record_point("晚饭", "猪脚饭", "android-sync-meal")
        consolidated = runtime.consolidate_memory(
            recorded["point_id"],
            summary="猪脚饭 dinner",
            fact_key="meal",
        )
        self.assertTrue(consolidated["ok"], consolidated)
        exported = runtime.export_sync_bundle()
        self.assertTrue(exported["ok"], exported)
        self.assertTrue(verify_sync_bundle(exported)["valid"])
        preview = runtime.preview_sync_import(exported)
        self.assertTrue(preview["ok"], preview)
        self.assertEqual(preview["identical"], 1)
        preview_text = runtime.preview_sync_import(json.dumps(exported))
        self.assertEqual(preview_text["identical"], 1)
        source = RUNTIME.read_text(encoding="utf-8")
        self.assertIn("def export_sync_bundle", source)
        self.assertIn("def preview_sync_import", source)
        self.assertIn("def apply_sync_import", source)
        self.assertNotIn("pip install", source)

    def test_mobile_runtime_apply_sync_import_round_trip(self) -> None:
        runtime = _load_runtime()
        source_path = Path(self.temp.name) / "android-src.db"
        dest_path = Path(self.temp.name) / "android-dest.db"
        self.addCleanup(runtime.stop_server)

        status = runtime.init_and_start_server(str(source_path), "127.0.0.1", 0)
        self.assertTrue(status["ok"], status)
        recorded = runtime.record_point("午饭", "猪脚饭", "android-apply-meal")
        consolidated = runtime.consolidate_memory(
            recorded["point_id"],
            summary="猪脚饭 dinner",
            fact_key="meal",
        )
        self.assertTrue(consolidated["ok"], consolidated)
        exported = runtime.export_sync_bundle()
        self.assertTrue(exported["ok"], exported)
        self.assertTrue(verify_sync_bundle(exported)["valid"])
        runtime.stop_server()

        status = runtime.init_and_start_server(str(dest_path), "127.0.0.1", 0)
        self.assertTrue(status["ok"], status)
        preview = runtime.preview_sync_import(exported)
        self.assertTrue(preview["ok"], preview)
        self.assertEqual(preview["new"], 1)
        applied = runtime.apply_sync_import(exported, conflict_policy="skip")
        self.assertTrue(applied["ok"], applied)
        self.assertEqual(applied["created"], 1)
        self.assertEqual(applied["writes"], 1)
        again = runtime.apply_sync_import(json.dumps(exported), conflict_policy="skip")
        self.assertTrue(again["ok"], again)
        self.assertEqual(again["created"], 0)
        self.assertEqual(again["writes"], 0)
        replay_preview = runtime.preview_sync_import(exported)
        self.assertEqual(replay_preview["identical"], 1)
        source = RUNTIME.read_text(encoding="utf-8")
        self.assertIn("never logs bundle contents or operator tokens", source)
        self.assertNotIn("Log.d", source)
        self.assertNotIn("logcat", source.lower())

    def test_studyledger_http_two_db_sync_round_trip(self) -> None:
        import http.client
        import threading
        from http.server import ThreadingHTTPServer

        from layered_memory.study_web import StudyWebApp, make_study_handler

        def start(db_path: Path) -> tuple[Any, int, ThreadingHTTPServer]:
            app = StudyWebApp(db_path, initial_now=self.now)
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_study_handler(app))
            thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            self.addCleanup(server.server_close)
            self.addCleanup(thread.join, 2.0)
            self.addCleanup(server.shutdown)
            return app, int(server.server_address[1]), server

        def post(port: int, app: Any, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                raw = json.dumps(payload).encode("utf-8")
                conn.request(
                    "POST",
                    path,
                    body=raw,
                    headers={
                        "X-LM-Operator-Token": app.operator_token,
                        "Content-Type": "application/json",
                    },
                )
                resp = conn.getresponse()
                body = json.loads(resp.read().decode("utf-8"))
                return resp.status, body
            finally:
                conn.close()

        db_a = Path(self.temp.name) / "http-a.db"
        db_b = Path(self.temp.name) / "http-b.db"
        app_a, port_a, _ = start(db_a)
        app_b, port_b, _ = start(db_b)

        st_cap, cap = post(
            port_a,
            app_a,
            "/api/study/capture",
            {
                "question": "午饭吃什么",
                "raw_transcript": "午饭吃猪脚饭",
                "summary": "午饭吃猪脚饭",
                "canonical_key": "http-sync-meal",
                "source_key": "http-sync-meal",
            },
        )
        self.assertEqual(st_cap, 200, cap)
        memory_id = str(cap["result"]["memory_id"])
        version = int(cap["result"]["version"])
        app_a.svc.confirm_memory(
            app_a.build_access(), memory_id, version, include_summary=True, now=app_a.current_now
        )

        st_export, exported = post(port_a, app_a, "/api/study/sync/export", {})
        self.assertEqual(st_export, 200, exported)
        bundle = exported["result"]
        self.assertTrue(verify_sync_bundle(bundle)["valid"])

        st_preview, preview = post(
            port_b, app_b, "/api/study/sync/preview", {"bundle": bundle}
        )
        self.assertEqual(st_preview, 200, preview)
        self.assertEqual(preview["result"]["counts"]["new"], 1)

        st_apply, applied = post(
            port_b,
            app_b,
            "/api/study/sync/apply",
            {"bundle": bundle, "conflict_policy": "skip"},
        )
        self.assertEqual(st_apply, 200, applied)
        self.assertEqual(applied["result"]["created"], 1)

        st_again, again = post(
            port_b,
            app_b,
            "/api/study/sync/apply",
            {"bundle": bundle, "conflict_policy": "skip"},
        )
        self.assertEqual(st_again, 200, again)
        self.assertEqual(again["result"]["writes"], 0)

        st_local, local_cap = post(
            port_b,
            app_b,
            "/api/study/capture",
            {
                "question": "冲突午饭",
                "raw_transcript": "本地云吞面",
                "summary": "本地云吞面",
                "canonical_key": "http-sync-conflict",
                "source_key": "http-sync-conflict-local",
            },
        )
        self.assertEqual(st_local, 200, local_cap)
        local_id = str(local_cap["result"]["memory_id"])
        local_ver = int(local_cap["result"]["version"])
        app_b.svc.confirm_memory(
            app_b.build_access(), local_id, local_ver, include_summary=True, now=app_b.current_now
        )
        conflict_bundle = dict(bundle)
        conflict_items = [dict(item) for item in bundle["items"]]
        conflict_items[0] = dict(conflict_items[0])
        conflict_items[0]["key"] = "http-sync-conflict"
        conflict_items[0]["topic"] = "http-sync-conflict"
        conflict_items[0]["summary"] = "对端想覆盖成本地没有的摘要"
        conflict_bundle["items"] = conflict_items
        from layered_memory.sync_bundle import items_sha256

        conflict_bundle["sha256"] = items_sha256(conflict_items)
        st_conflict, conflict_apply = post(
            port_b,
            app_b,
            "/api/study/sync/apply",
            {"bundle": conflict_bundle, "conflict_policy": "skip"},
        )
        self.assertEqual(st_conflict, 200, conflict_apply)
        hit = app_b.svc.get_memory(app_b.build_access(), local_id)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit.summary, "本地云吞面")
        self.assertTrue(hit.permanent)


if __name__ == "__main__":
    unittest.main()
