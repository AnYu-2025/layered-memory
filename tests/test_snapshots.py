# SPDX-License-Identifier: MIT
"""Portable verified snapshot bundles: create, verify, restore, diff, and surfaces."""

from __future__ import annotations

import gzip
import hashlib
import http.client
import io
import json
import sqlite3
import tarfile
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from io import BytesIO, StringIO
from pathlib import Path
from typing import Any

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.audit import AuditLog
from layered_memory.cli import main as cli_main
from layered_memory.graph import MemoryGraph
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.snapshots import (
    SnapshotError,
    create_snapshot,
    diff_snapshots,
    restore_snapshot,
    snapshot_readiness,
    verify_snapshot,
)
from layered_memory.web import MemoryWebApp, make_handler


NOW = 100 * DAY
CANARY_SUMMARY = "CANARY_SUMMARY_SNAP_9f3a7c21"
CANARY_FIELD = "CANARY_FIELD_SNAP_7c21b81e"
CANARY_NOTE = "CANARY_NOTE_SNAP_44aa"
CANARY_SECRET = "CANARY_SECRET_SNAP_b81e90dd"
ALL_PERMS = (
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
)


def _cli(args: list[str]) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(args)
    return code, out.getvalue(), err.getvalue()


def _assert_no_canaries(test: unittest.TestCase, blob: str) -> None:
    for canary in (CANARY_SUMMARY, CANARY_FIELD, CANARY_NOTE, CANARY_SECRET):
        test.assertNotIn(canary, blob)


def _rewrite_bundle(src: Path, dest: Path, replacements: dict[str, bytes]) -> None:
    members: dict[str, bytes] = {}
    with tarfile.open(src, "r:gz") as tar:
        for info in tar.getmembers():
            extracted = tar.extractfile(info)
            members[info.name] = b"" if extracted is None else extracted.read()
    members.update(replacements)
    with dest.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for name, payload in members.items():
                    info = tarfile.TarInfo(name=name)
                    info.size = len(payload)
                    info.mtime = 0
                    info.mode = 0o644
                    tar.addfile(info, io.BytesIO(payload))


def _write_custom_tar(path: Path, members: list[tuple[tarfile.TarInfo, bytes | None]]) -> None:
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for info, payload in members:
                    if payload is None:
                        tar.addfile(info)
                    else:
                        info.size = len(payload)
                        tar.addfile(info, io.BytesIO(payload))


class SnapshotTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-snap-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "memory.db"
        self.bundle = self.root / "memory.tar.gz"

    def _seed(self) -> tuple[MemoryService, str, str]:
        svc = MemoryService(self.db)
        access = Access("u", "s", "p", frozenset(ALL_PERMS))
        first = svc.record_point(access, "meal", CANARY_SECRET, source_key="meal", now=NOW)
        adm_a = svc.consolidate(
            access,
            first,
            Draft(CANARY_SUMMARY, "meal", details=(Detail("address", "address", CANARY_FIELD),)),
            admission_score=1,
            now=NOW,
        )
        second = svc.record_point(access, "tea", "oolong", source_key="tea", now=NOW)
        adm_b = svc.consolidate(
            access,
            second,
            Draft("tea summary", "tea"),
            admission_score=1,
            now=NOW,
        )
        self.assertIsNotNone(adm_a.memory_id)
        self.assertIsNotNone(adm_b.memory_id)
        graph = MemoryGraph(svc)
        graph.link(
            access,
            str(adm_a.memory_id),
            str(adm_b.memory_id),
            "supports",
            note=CANARY_NOTE,
            now=NOW,
        )
        log = AuditLog(svc)
        log.record("u", "record", actor="s", surface="cli", target_id=str(adm_a.memory_id), now=NOW)
        return svc, str(adm_a.memory_id), str(adm_b.memory_id)


class SnapshotCoreTests(SnapshotTestCase):
    def test_live_wal_write_snapshot_is_consistent(self) -> None:
        self._seed()
        keeper = sqlite3.connect(self.db)
        self.addCleanup(keeper.close)
        keeper.execute("PRAGMA journal_mode=WAL")
        keeper.execute(
            "INSERT INTO tombstones(source_hash, forgotten_at) VALUES ('wal-live-canary', 1.0)"
        )
        keeper.commit()
        self.assertTrue(Path(str(self.db) + "-wal").is_file())
        manifest = create_snapshot(self.db, self.bundle, label="wal", now=NOW)
        verified = verify_snapshot(self.bundle)
        self.assertTrue(verified.ok)
        self.assertEqual(verified.manifest.db_sha256, manifest.db_sha256)
        restored = self.root / "from-wal.db"
        restore_snapshot(self.bundle, restored, now=NOW)
        check = sqlite3.connect(restored)
        try:
            row = check.execute(
                "SELECT forgotten_at FROM tombstones WHERE source_hash = 'wal-live-canary'"
            ).fetchone()
            self.assertIsNotNone(row)
            memories = check.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
            self.assertEqual(memories, 2)
        finally:
            check.close()

    def test_round_trip_create_verify_restore_diff(self) -> None:
        self._seed()
        first = create_snapshot(self.db, self.bundle, label="before", now=NOW)
        verified = verify_snapshot(self.bundle)
        self.assertTrue(verified.ok)
        self.assertEqual(first.schema_version, 4)
        self.assertIn("memory_links", first.companion_tables)
        self.assertIn("memory_audit_log", first.companion_tables)
        self.assertGreaterEqual(first.audit_count, 1)
        self.assertTrue(first.doctor_ok)
        target = self.root / "restored.db"
        result = restore_snapshot(self.bundle, target, now=NOW)
        self.assertTrue(result.ok)
        self.assertFalse(result.overwritten)
        svc = MemoryService(target)
        access = Access("u", "s", "p", frozenset(ALL_PERMS))
        hits = svc.search(access, "CANARY_SUMMARY_SNAP", now=NOW).hits
        self.assertEqual(len(hits), 1)

        svc.record_point(access, "extra", "more", source_key="extra", now=NOW + 1)
        second_bundle = self.root / "after.tar.gz"
        create_snapshot(target, second_bundle, label="after", now=NOW + 1)
        diff = diff_snapshots(self.bundle, second_bundle)
        self.assertTrue(diff.ok)
        self.assertGreaterEqual(diff.delta["audit_events"], 0)
        blob = json.dumps(diff.to_dict(), ensure_ascii=False)
        _assert_no_canaries(self, blob)

    def test_tamper_detection_db_byte_manifest_sha_and_audit_row(self) -> None:
        self._seed()
        create_snapshot(self.db, self.bundle, now=NOW)
        with tarfile.open(self.bundle, "r:gz") as tar:
            db_bytes = tar.extractfile("memory.sqlite").read()  # type: ignore[union-attr]
            manifest_bytes = tar.extractfile("manifest.json").read()  # type: ignore[union-attr]

        corrupted = bytearray(db_bytes)
        corrupted[-1] = (corrupted[-1] + 1) % 256
        bad_db = self.root / "bad-db.tar.gz"
        _rewrite_bundle(self.bundle, bad_db, {"memory.sqlite": bytes(corrupted)})
        with self.assertRaises(SnapshotError):
            verify_snapshot(bad_db)

        forged = json.loads(manifest_bytes.decode("utf-8"))
        forged["db_sha256"] = "0" * 64
        bad_manifest = self.root / "bad-manifest.tar.gz"
        _rewrite_bundle(
            self.bundle,
            bad_manifest,
            {"manifest.json": json.dumps(forged, allow_nan=False).encode("utf-8")},
        )
        with self.assertRaises(SnapshotError):
            verify_snapshot(bad_manifest)

        extracted = self.root / "tampered.sqlite"
        extracted.write_bytes(db_bytes)
        conn = sqlite3.connect(extracted)
        try:
            conn.execute("UPDATE memory_audit_log SET action = 'tampered' WHERE seq = 1")
            conn.commit()
        finally:
            conn.close()
        tampered_bytes = extracted.read_bytes()
        digest = hashlib.sha256(tampered_bytes).hexdigest()
        forged_ok_hash = json.loads(manifest_bytes.decode("utf-8"))
        forged_ok_hash["db_sha256"] = digest
        forged_ok_hash["db_bytes"] = len(tampered_bytes)
        bad_audit = self.root / "bad-audit.tar.gz"
        _rewrite_bundle(
            self.bundle,
            bad_audit,
            {
                "memory.sqlite": tampered_bytes,
                "manifest.json": json.dumps(forged_ok_hash, allow_nan=False).encode("utf-8"),
            },
        )
        with self.assertRaises(SnapshotError):
            verify_snapshot(bad_audit)

    def test_archive_security_rejects_traversal_absolute_symlink_extra_and_oversize(self) -> None:
        self._seed()
        create_snapshot(self.db, self.bundle, now=NOW)
        with tarfile.open(self.bundle, "r:gz") as tar:
            manifest = tar.extractfile("manifest.json").read()  # type: ignore[union-attr]
            db_bytes = tar.extractfile("memory.sqlite").read()  # type: ignore[union-attr]

        traversal = self.root / "traversal.tar.gz"
        info = tarfile.TarInfo(name="../evil")
        _write_custom_tar(
            traversal,
            [
                (tarfile.TarInfo(name="manifest.json"), manifest),
                (tarfile.TarInfo(name="memory.sqlite"), db_bytes),
                (info, b"nope"),
            ],
        )
        with self.assertRaises(SnapshotError):
            verify_snapshot(traversal)

        absolute = self.root / "absolute.tar.gz"
        _write_custom_tar(
            absolute,
            [
                (tarfile.TarInfo(name="manifest.json"), manifest),
                (tarfile.TarInfo(name="/tmp/memory.sqlite"), db_bytes),
            ],
        )
        with self.assertRaises(SnapshotError):
            verify_snapshot(absolute)

        symlink = self.root / "symlink.tar.gz"
        link = tarfile.TarInfo(name="memory.sqlite")
        link.type = tarfile.SYMTYPE
        link.linkname = "manifest.json"
        _write_custom_tar(
            symlink,
            [
                (tarfile.TarInfo(name="manifest.json"), manifest),
                (link, None),
            ],
        )
        with self.assertRaises(SnapshotError):
            verify_snapshot(symlink)

        extra = self.root / "extra.tar.gz"
        _write_custom_tar(
            extra,
            [
                (tarfile.TarInfo(name="manifest.json"), manifest),
                (tarfile.TarInfo(name="memory.sqlite"), db_bytes),
                (tarfile.TarInfo(name="notes.txt"), b"extra"),
            ],
        )
        with self.assertRaises(SnapshotError):
            verify_snapshot(extra)

        with self.assertRaises(SnapshotError):
            verify_snapshot(self.bundle, max_db_bytes=16)

        huge_manifest = self.root / "huge-manifest.tar.gz"
        oversized = b"{" + (b"a" * (1024 * 1024 + 8)) + b"}"
        _write_custom_tar(
            huge_manifest,
            [
                (tarfile.TarInfo(name="manifest.json"), oversized),
                (tarfile.TarInfo(name="memory.sqlite"), db_bytes),
            ],
        )
        with self.assertRaises(SnapshotError):
            verify_snapshot(huge_manifest)

    def test_restore_overwrite_guard_pre_restore_backup_and_sidecar_cleanup(self) -> None:
        self._seed()
        create_snapshot(self.db, self.bundle, now=NOW)
        existing = self.root / "live.db"
        existing.write_bytes(self.db.read_bytes())
        with self.assertRaises(SnapshotError):
            restore_snapshot(self.bundle, existing, overwrite=False, now=NOW)

        stale_wal = Path(str(existing) + "-wal")
        stale_shm = Path(str(existing) + "-shm")
        stale_wal.write_bytes(b"stale-wal")
        stale_shm.write_bytes(b"stale-shm")
        result = restore_snapshot(
            self.bundle, existing, overwrite=True, backup_existing=True, now=NOW
        )
        self.assertTrue(result.overwritten)
        self.assertIsNotNone(result.backup_path)
        backup = Path(str(result.backup_path))
        self.assertTrue(backup.is_file())
        self.assertTrue(backup.name.startswith("live.db.pre-restore."))
        self.assertFalse(stale_wal.exists())
        self.assertFalse(stale_shm.exists())
        verify_conn = sqlite3.connect(existing)
        try:
            self.assertEqual(verify_conn.execute("PRAGMA quick_check").fetchone()[0], "ok")
        finally:
            verify_conn.close()

    def test_privacy_canary_manifest_and_diff_omit_memory_text(self) -> None:
        self._seed()
        create_snapshot(self.db, self.bundle, label="safe", now=NOW)
        with tarfile.open(self.bundle, "r:gz") as tar:
            manifest_text = tar.extractfile("manifest.json").read().decode("utf-8")  # type: ignore[union-attr]
        _assert_no_canaries(self, manifest_text)
        self.assertNotIn("猪脚饭", manifest_text)
        second = self.root / "copy.tar.gz"
        create_snapshot(self.db, second, now=NOW + 1)
        diff_blob = json.dumps(diff_snapshots(self.bundle, second).to_dict(), ensure_ascii=False)
        _assert_no_canaries(self, diff_blob)

    def test_nonfinite_now_is_rejected(self) -> None:
        self._seed()
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                create_snapshot(self.db, self.bundle, now=bad)


class SnapshotSurfaceTests(SnapshotTestCase):
    def test_cli_create_verify_restore_diff_and_audit(self) -> None:
        self._seed()
        code, out, err = _cli(
            [
                "snapshot", "create",
                "--db", str(self.db),
                "--out", str(self.bundle),
                "--label", "cli",
                "--json",
                "--now", str(NOW),
            ]
        )
        self.assertEqual(code, 0, err)
        created = json.loads(out)
        self.assertTrue(created["ok"])
        _assert_no_canaries(self, out + err)

        code, verified, err = _cli(["snapshot", "verify", "--bundle", str(self.bundle), "--json"])
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(verified)["ok"])

        restored = self.root / "cli-restored.db"
        code, restore_out, err = _cli(
            [
                "--owner", "u", "--session", "s",
                "snapshot", "restore",
                "--bundle", str(self.bundle),
                "--db", str(restored),
                "--json",
                "--now", str(NOW),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(restore_out)["ok"])

        code, overwrite_err_out, err = _cli(
            [
                "snapshot", "restore",
                "--bundle", str(self.bundle),
                "--db", str(restored),
                "--json",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("overwrite", err)

        second = self.root / "cli-second.tar.gz"
        code, _, err = _cli(
            ["snapshot", "create", "--db", str(self.db), "--out", str(second), "--json", "--now", str(NOW)]
        )
        self.assertEqual(code, 0, err)
        code, diff_out, err = _cli(
            ["snapshot", "diff", "--a", str(self.bundle), "--b", str(second), "--json"]
        )
        self.assertEqual(code, 0, err)
        _assert_no_canaries(self, diff_out)

        code, listed, err = _cli(
            [
                "--db", str(self.db), "--owner", "u", "--session", "s",
                "audit", "list", "--action", "snapshot_create",
            ]
        )
        # parent flags before snapshot are intercepted; audit list still uses parent parser
        self.assertEqual(code, 0, err)
        payload = json.loads(listed)
        self.assertGreaterEqual(payload["count"], 0)

        code, _, err = _cli(["snapshot", "create", "--db", str(self.db), "--out", str(self.root / "nan.tar.gz"), "--now", "nan"])
        self.assertEqual(code, 2)
        self.assertIn("finite", err)

    def test_cli_audit_records_create_when_owner_session_present(self) -> None:
        self._seed()
        code, out, err = _cli(
            [
                "--owner", "u", "--session", "s", "--project", "p",
                "snapshot", "create",
                "--db", str(self.db),
                "--out", str(self.bundle),
                "--json",
                "--now", str(NOW),
            ]
        )
        self.assertEqual(code, 0, err)
        events = AuditLog(self.db).query(
            Access("u", "s", "p", frozenset(ALL_PERMS)),
            action="snapshot_create",
        )
        self.assertGreaterEqual(len(events), 1)
        self.assertEqual(events[-1].action, "snapshot_create")
        _assert_no_canaries(self, json.dumps(events[-1].to_dict(), ensure_ascii=False))

    def test_web_list_create_verify_and_path_traversal_rejection(self) -> None:
        self._seed()
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-snap",
            initial_now=NOW,
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        host, port = str(server.server_address[0]), int(server.server_address[1])

        def call(method: str, path: str, payload: dict[str, Any] | None = None, token: str | None = "tok-snap") -> tuple[int, dict[str, Any]]:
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
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw)
            finally:
                conn.close()

        status, denied = call("GET", "/api/snapshots", token=None)
        self.assertEqual(status, 403)
        status, created = call("POST", "/api/snapshots/create", {"label": "web", "now": NOW})
        self.assertEqual(status, 200, created)
        self.assertTrue(created["ok"])
        _assert_no_canaries(self, json.dumps(created, ensure_ascii=False))
        status, listed = call("GET", "/api/snapshots")
        self.assertEqual(status, 200, listed)
        self.assertGreaterEqual(listed["count"], 1)
        name = created["name"]
        status, verified = call("POST", "/api/snapshots/verify", {"bundle": name})
        self.assertEqual(status, 200, verified)
        self.assertTrue(verified["ok"])
        for evil in ("../evil.tar.gz", "..\\evil.tar.gz", "/tmp/x.tar.gz", "foo/bar.tar.gz"):
            status, rejected = call("POST", "/api/snapshots/verify", {"bundle": evil})
            self.assertEqual(status, 400, rejected)
        status, traversal_create = call(
            "POST", "/api/snapshots/create", {"label": "x", "path": "../outside.tar.gz"}
        )
        self.assertEqual(status, 400)

        events = AuditLog(self.db).query(
            Access("u", "s", "p", frozenset(ALL_PERMS)),
            action="snapshot_create",
        )
        self.assertGreaterEqual(len(events), 1)

    def test_mcp_snapshot_readiness_resource_is_privacy_safe(self) -> None:
        self._seed()
        access = bind_access(
            owner="u",
            session="s",
            project="p",
            permissions=ALL_PERMS,
            read_only=True,
        )
        server = McpMemoryServer(
            ServerConfig(
                db=str(self.db),
                access=access,
                read_only=True,
                max_message_bytes=1_048_576,
                now=NOW,
            )
        )
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "snap", "version": "0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": "memory://snapshot-readiness"},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "memory://snapshot-readiness", "db": "/tmp/evil.db"},
            },
        ]
        stdin = b"".join(
            json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
            for item in messages
        )
        stdout = BytesIO()
        self.assertEqual(server.serve(BytesIO(stdin), stdout), 0)
        raw = stdout.getvalue().decode("utf-8")
        _assert_no_canaries(self, raw)
        self.assertNotIn(str(self.db), raw)
        responses = [json.loads(line) for line in raw.splitlines() if line.strip()]
        listed = responses[1]["result"]["resources"]
        self.assertIn("memory://snapshot-readiness", [item["uri"] for item in listed])
        payload = json.loads(responses[2]["result"]["contents"][0]["text"])
        self.assertTrue(payload["ready"])
        self.assertIn("memory_links", payload["companion_tables"])
        self.assertIn("memory_audit_log", payload["companion_tables"])
        self.assertIsNotNone(payload["audit_head_hash"])
        self.assertNotIn("path", payload)
        self.assertNotIn("db_path", payload)
        self.assertEqual(responses[3]["error"]["code"], -32602)
        ready = snapshot_readiness(self.db)
        self.assertTrue(ready["ready"])
        _assert_no_canaries(self, json.dumps(ready, ensure_ascii=False))

    def test_restore_snapshot_uses_private_stage_and_retries_replace(self) -> None:
        from unittest import mock
        from layered_memory import batch as batch_mod

        bundle = self.root / "retry.tar.gz"
        target = self.root / "restored.db"
        MemoryService(self.db)
        create_snapshot(self.db, bundle, label="retry", now=NOW)
        attempts = 0
        real_replace = batch_mod.os.replace

        def flaky_replace(src: Path, dst: Path) -> None:
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise PermissionError("simulated AV lock")
            real_replace(src, dst)

        with mock.patch.object(batch_mod.sys, "platform", "win32"), mock.patch.object(
            batch_mod.os, "replace", side_effect=flaky_replace
        ):
            res = restore_snapshot(bundle, target, now=NOW)
        self.assertTrue(res.ok)
        self.assertEqual(attempts, 3)
        self.assertTrue(target.is_file())
        leftovers = list(self.root.glob(".lm-snap-restore-*"))
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
