# SPDX-License-Identifier: MIT
"""Read-only multi-database federation, fusion, packing, and surface integrations."""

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
from layered_memory.federation import (
    FederatedSource,
    federated_pack,
    federated_recall,
    parse_source_spec,
    render_federated_markdown,
)
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
from layered_memory.packer import estimate_tokens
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
SECRET_FIELD = "L2_SECRET_VALUE_FED_91c0"
CANARY_SUMMARY = "CANARY_SUMMARY_FED_77ab"
OTHER_OWNER_SUMMARY = "OTHER_OWNER_FED_CANARY_55aa"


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
    if not db.is_file():
        return set()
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


class FederationTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-fed-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "primary.db"
        self.svc = MemoryService(self.db)
        self.access = Access("u", "s", "p", ALL_PERMS)

    def make(
        self,
        key: str,
        summary: str,
        *,
        service: MemoryService | None = None,
        access: Access | None = None,
        at: float | None = None,
        scope: str = "user",
        details: tuple[Detail, ...] = (),
        **kwargs: Any,
    ) -> str:
        svc = self.svc if service is None else service
        access = self.access if access is None else access
        at = NOW if at is None else at
        point = svc.record_point(access, key, summary, source_key=key, now=at)
        admission = svc.consolidate(
            access,
            point,
            Draft(summary, key, scope=scope, details=details, **kwargs),
            admission_score=1,
            now=at,
        )
        self.assertEqual(admission.status, "created", admission)
        assert admission.memory_id is not None
        return admission.memory_id

    def _secondary(self, name: str) -> tuple[Path, MemoryService]:
        path = self.root / name
        return path, MemoryService(path)


class FederationCoreTests(FederationTestCase):
    def test_parse_source_spec_windows_and_weights(self) -> None:
        win_weighted = parse_source_spec(r"archive=C:\foo\bar.db:1.5")
        self.assertEqual(win_weighted.alias, "archive")
        self.assertEqual(str(win_weighted.db_path), r"C:\foo\bar.db")
        self.assertEqual(win_weighted.weight, 1.5)
        win_plain = parse_source_spec(r"archive=C:\foo\bar.db")
        self.assertEqual(str(win_plain.db_path), r"C:\foo\bar.db")
        self.assertEqual(win_plain.weight, 1.0)
        posix = parse_source_spec("notes=/tmp/notes.db:2")
        self.assertEqual(posix.alias, "notes")
        self.assertEqual(posix.db_path, Path("/tmp/notes.db"))
        self.assertEqual(posix.weight, 2.0)
        with self.assertRaises(ValueError):
            parse_source_spec("bad alias=/tmp/x.db")
        with self.assertRaises(ValueError):
            parse_source_spec("archive=/tmp/x.db:0")
        with self.assertRaises(ValueError):
            parse_source_spec("archive=/tmp/x.db:-1")
        with self.assertRaises(ValueError):
            parse_source_spec("archive=/tmp/x.db:nan")
        with self.assertRaises(ValueError):
            parse_source_spec("archive=/tmp/x.db:inf")
        with self.assertRaises(ValueError):
            FederatedSource(alias="primary", db_path=Path("/tmp/x.db"))

    def test_rrf_weighted_fusion_weights_ties_and_dedup(self) -> None:
        self.make("p1", "federated pork rice primary bowl")
        alpha_path, alpha_svc = self._secondary("alpha.db")
        beta_path, beta_svc = self._secondary("beta.db")
        self.make("a1", "federated pork rice alpha bowl", service=alpha_svc)
        self.make("b1", "federated pork rice beta bowl", service=beta_svc)
        sources = (
            FederatedSource("alpha", alpha_path, weight=1.0),
            FederatedSource("beta", beta_path, weight=3.0),
        )
        rrf = federated_recall(
            self.db,
            self.access,
            "pork rice",
            sources,
            fusion="rrf",
            limit=10,
            now=NOW,
            dedup=False,
        )
        self.assertEqual(rrf["fusion"], "rrf")
        self.assertGreaterEqual(rrf["total_merged"], 3)
        aliases = [item["source_alias"] for item in rrf["results"]]
        self.assertEqual(aliases[0], "beta")
        self.assertAlmostEqual(rrf["results"][0]["fused_score"], 3.0 / 61.0)
        weighted = federated_recall(
            self.db,
            self.access,
            "pork rice",
            sources,
            fusion="weighted",
            limit=10,
            now=NOW,
            dedup=False,
        )
        self.assertEqual(weighted["fusion"], "weighted")
        self.assertEqual(weighted["results"][0]["source_alias"], "beta")
        self.assertGreater(
            weighted["results"][0]["fused_score"],
            weighted["results"][-1]["fused_score"],
        )

        tie_a, tie_a_svc = self._secondary("tie-a.db")
        tie_b, tie_b_svc = self._secondary("tie-b.db")
        self.make("ta", "tie pork rice unique alpha", service=tie_a_svc)
        self.make("tb", "tie pork rice unique beta", service=tie_b_svc)
        tied = federated_recall(
            self.db,
            self.access,
            "tie pork rice",
            (
                FederatedSource("zeta", tie_b, weight=1.0),
                FederatedSource("able", tie_a, weight=1.0),
            ),
            include_primary=False,
            fusion="rrf",
            now=NOW,
            dedup=False,
        )
        self.assertEqual(
            [item["source_alias"] for item in tied["results"][:2]],
            ["able", "zeta"],
        )

        dup_path, dup_svc = self._secondary("dup.db")
        self.make("dup", "federated pork rice primary bowl", service=dup_svc)
        deduped = federated_recall(
            self.db,
            self.access,
            "pork rice",
            (FederatedSource("mirror", dup_path, weight=1.0),),
            fusion="rrf",
            now=NOW,
            dedup=True,
        )
        winners = [
            item for item in deduped["results"]
            if item["summary"] == "federated pork rice primary bowl"
        ]
        self.assertEqual(len(winners), 1)
        self.assertIn("mirror", winners[0]["also_in_sources"] + [winners[0]["source_alias"]])
        self.assertTrue(winners[0]["also_in_sources"])

    def test_read_only_fingerprint_missing_db_never_created(self) -> None:
        self.make("meal", "pork rice fingerprint")
        secondary, sec_svc = self._secondary("sec.db")
        self.make("sec", "pork rice secondary fingerprint", service=sec_svc)
        missing = self.root / "missing-secondary.db"
        before_primary = _db_fingerprint(self.db)
        before_secondary = _db_fingerprint(secondary)
        report = federated_recall(
            self.db,
            self.access,
            "pork rice",
            (
                FederatedSource("sec", secondary, weight=1.0),
                FederatedSource("gone", missing, weight=1.0),
            ),
            now=NOW,
        )
        self.assertTrue(any(item["alias"] == "gone" and not item["available"] for item in report["sources"]))
        self.assertFalse(missing.exists())
        self.assertEqual(_db_fingerprint(self.db), before_primary)
        self.assertEqual(_db_fingerprint(secondary), before_secondary)
        packed = federated_pack(
            self.db,
            self.access,
            "pork rice",
            (FederatedSource("sec", secondary),),
            budget_tokens=800,
            now=NOW,
        )
        self.assertLessEqual(packed["used_tokens"], packed["budget_tokens"])
        self.assertEqual(_db_fingerprint(self.db), before_primary)
        self.assertEqual(_db_fingerprint(secondary), before_secondary)
        self.assertNotIn("memory_audit_log", _table_names(self.db))

    def test_graceful_and_strict_missing_or_corrupt_source(self) -> None:
        self.make("meal", "pork rice healthy primary")
        missing = self.root / "absent.db"
        corrupt = self.root / "corrupt.db"
        corrupt.write_bytes(b"this is not a sqlite database")
        soft = federated_recall(
            self.db,
            self.access,
            "pork rice",
            (
                FederatedSource("absent", missing),
                FederatedSource("corrupt", corrupt),
            ),
            strict=False,
            now=NOW,
        )
        self.assertTrue(soft["results"])
        errors = {item["alias"]: item for item in soft["source_statuses"]}
        self.assertFalse(errors["absent"]["available"])
        self.assertFalse(errors["corrupt"]["available"])
        self.assertIn("error", errors["absent"])
        self.assertNotIn(str(missing), json.dumps(soft))
        self.assertFalse(missing.exists())
        with self.assertRaises(ValueError):
            federated_recall(
                self.db,
                self.access,
                "pork rice",
                (FederatedSource("absent", missing),),
                strict=True,
                now=NOW,
            )
        with self.assertRaises(ValueError):
            federated_recall(
                self.db,
                self.access,
                "pork rice",
                (FederatedSource("corrupt", corrupt),),
                strict=True,
                now=NOW,
            )

    def test_isolation_across_every_federated_source(self) -> None:
        visible = self.make(
            "vis",
            CANARY_SUMMARY + " pork rice",
            details=(Detail("secret", "Secret", SECRET_FIELD),),
        )
        other_owner = Access("other", "s", "p", ALL_PERMS)
        foreign = self.make("own", OTHER_OWNER_SUMMARY + " pork rice", access=other_owner)
        project_only = self.make("proj", "project scoped pork rice", scope="project")
        session_only = self.make("sess", "session scoped pork rice", scope="session")
        expired = self.make("exp", "expired pork rice canary", expires_at=NOW + 10)
        forgotten = self.make("forg", "forgotten pork rice canary")
        self.svc.forget_memory(self.access, forgotten, now=NOW)

        secondary, sec_svc = self._secondary("iso.db")
        sec_visible = self.make(
            "svis",
            "secondary pork rice visible",
            service=sec_svc,
            details=(Detail("secret", "Secret", SECRET_FIELD),),
        )
        self.make("sown", OTHER_OWNER_SUMMARY + " pork rice", service=sec_svc, access=other_owner)
        sec_project = self.make(
            "sproj", "secondary project pork rice", service=sec_svc, scope="project"
        )
        sec_session = self.make(
            "ssess", "secondary session pork rice", service=sec_svc, scope="session"
        )
        sec_expired = self.make(
            "sexp", "secondary expired pork rice", service=sec_svc, expires_at=NOW + 10
        )
        sec_forgotten = self.make("sforg", "secondary forgotten pork rice", service=sec_svc)
        sec_svc.forget_memory(self.access, sec_forgotten, now=NOW)

        sources = (FederatedSource("iso", secondary),)
        report = federated_recall(
            self.db, self.access, "pork rice", sources, now=NOW, limit=50
        )
        blob = json.dumps(report, ensure_ascii=False)
        ids = {item["memory_id"] for item in report["results"]}
        self.assertIn(visible, ids)
        self.assertIn(sec_visible, ids)
        self.assertNotIn(foreign, ids)
        self.assertNotIn(SECRET_FIELD, blob)
        self.assertNotIn(OTHER_OWNER_SUMMARY, blob)
        self.assertIn(expired, ids)
        self.assertIn(sec_expired, ids)
        self.assertNotIn(forgotten, ids)
        self.assertNotIn(sec_forgotten, ids)
        self.assertIn(project_only, ids)
        self.assertIn(session_only, ids)
        self.assertIn(sec_project, ids)
        self.assertIn(sec_session, ids)

        other_project = Access("u", "s", "other-p", ALL_PERMS)
        proj = federated_recall(
            self.db, other_project, "pork rice", sources, now=NOW, limit=50
        )
        proj_ids = {item["memory_id"] for item in proj["results"]}
        self.assertNotIn(project_only, proj_ids)
        self.assertNotIn(session_only, proj_ids)
        self.assertNotIn(sec_project, proj_ids)
        self.assertNotIn(sec_session, proj_ids)
        self.assertIn(visible, proj_ids)

        other_session = Access("u", "other-s", "p", ALL_PERMS)
        sess = federated_recall(
            self.db, other_session, "pork rice", sources, now=NOW, limit=50
        )
        sess_ids = {item["memory_id"] for item in sess["results"]}
        self.assertNotIn(session_only, sess_ids)
        self.assertNotIn(sec_session, sess_ids)

        later = federated_recall(
            self.db, self.access, "pork rice", sources, now=NOW + 20, limit=50
        )
        later_ids = {item["memory_id"] for item in later["results"]}
        self.assertNotIn(expired, later_ids)
        self.assertNotIn(sec_expired, later_ids)
        self.assertNotIn("expired pork rice canary", json.dumps(later))

        for item in report["results"]:
            self.assertNotIn("fields", item)
            self.assertNotIn("details", item)
            self.assertIn("summary", item)

    def test_federated_pack_budget_formats_xml_and_attribution(self) -> None:
        self.make("meal", "pack pork rice primary <script>alert(1)</script>")
        secondary, sec_svc = self._secondary("pack.db")
        self.make("sec", "pack pork rice secondary bowl", service=sec_svc)
        sources = (FederatedSource("kitchen", secondary, weight=1.2),)
        for fmt in ("markdown", "xml", "json"):
            packed = federated_pack(
                self.db,
                self.access,
                "pork rice",
                sources,
                budget_tokens=800,
                format=fmt,
                now=NOW,
            )
            self.assertLessEqual(packed["used_tokens"], packed["budget_tokens"])
            self.assertEqual(packed["used_tokens"], estimate_tokens(packed["rendered"]))
            self.assertTrue(packed["included"])
            rendered = packed["rendered"]
            self.assertTrue(
                any(item["source_alias"] in rendered or f"[{item['source_alias']}]" in rendered
                    for item in packed["included"])
            )
            if fmt == "markdown":
                self.assertIn("[primary]", rendered)
                self.assertIn("[kitchen]", rendered)
            if fmt == "xml":
                self.assertIn('source_alias="primary"', rendered)
                self.assertIn("&lt;script&gt;", rendered)
                self.assertNotIn("<script>", rendered)
            if fmt == "json":
                payload = json.loads(rendered)
                self.assertTrue(payload["memories"])
                self.assertIn("source_alias", payload["memories"][0])
        tiny = federated_pack(
            self.db,
            self.access,
            "pork rice",
            sources,
            budget_tokens=32,
            format="markdown",
            now=NOW,
        )
        self.assertLessEqual(tiny["used_tokens"], 32)

    def test_nonfinite_now_and_invalid_weight_rejected(self) -> None:
        self.make("meal", "pork rice clock")
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                federated_recall(self.db, self.access, "pork rice", now=bad)
            with self.assertRaises(ValueError):
                federated_pack(self.db, self.access, "pork rice", now=bad)
        with self.assertRaises(ValueError):
            FederatedSource("bad", self.db, weight=0)
        with self.assertRaises(ValueError):
            FederatedSource("bad", self.db, weight=math.nan)
        with self.assertRaises(ValueError):
            FederatedSource("bad", self.db, weight=math.inf)
        markdown = render_federated_markdown(
            federated_recall(self.db, self.access, "pork rice", now=NOW)
        )
        self.assertIn("# Federated recall", markdown)

    def test_l1_redacted_summary_preserved_across_recall_dedup_pack_markdown(self) -> None:
        # Score = 0.70 * r + 0.15 * 0.2 + 0.15. With r = 0.3333 (1/3 token overlap),
        # score = 0.4133 < 0.50 -> level == "L1" and Hit.summary is None.
        self.make("l1-a", "alpha beta pork")
        secondary, sec_svc = self._secondary("l1-sec.db")
        self.make("l1-b", "gamma delta pork", service=sec_svc)
        aged_now = NOW + 80 * DAY
        direct = self.svc.search(self.access, "pork rice noodle", now=aged_now)
        self.assertTrue(direct.hits)
        self.assertEqual(direct.hits[0].level, "L1")
        self.assertIsNone(direct.hits[0].summary)

        sources = (FederatedSource("sec", secondary, weight=1.0),)
        recalled = federated_recall(
            self.db,
            self.access,
            "pork rice noodle",
            sources,
            dedup=True,
            now=aged_now,
        )
        self.assertEqual(len(recalled["results"]), 2)
        for item in recalled["results"]:
            self.assertEqual(item["level"], "L1")
            self.assertIsNone(item["summary"])
            self.assertEqual(item["also_in_sources"], [])

        packed = federated_pack(
            self.db,
            self.access,
            "pork rice noodle",
            sources,
            budget_tokens=800,
            format="markdown",
            now=aged_now,
        )
        self.assertEqual(packed["included"], [])
        self.assertNotIn("alpha beta pork", packed["rendered"])
        self.assertNotIn("gamma delta pork", packed["rendered"])

        md = render_federated_markdown(recalled)
        self.assertEqual(md.count("[L1 summary redacted]"), 2)
        self.assertNotIn("alpha beta pork", md)
        self.assertNotIn("gamma delta pork", md)


class FederationSurfaceTests(FederationTestCase):
    def test_cli_federated_recall_and_pack_read_only(self) -> None:
        mid = self.make("cli", "cli pork rice federation")
        secondary, sec_svc = self._secondary("cli-sec.db")
        sec_id = self.make("cli-sec", "cli pork rice secondary", service=sec_svc)
        missing = self.root / "cli-missing.db"
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s", "--project", "p",
            "--now", str(NOW), "--read-only",
        ]
        before_p = _db_fingerprint(self.db)
        before_s = _db_fingerprint(secondary)
        code, out, err = _cli(
            base
            + [
                "federated-recall",
                "--query", "pork rice",
                "--source", f"kitchen={secondary}:1.5",
                "--json",
                "--read-only",
            ]
        )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        ids = {item["memory_id"] for item in report["results"]}
        self.assertIn(mid, ids)
        self.assertIn(sec_id, ids)
        self.assertNotIn(str(secondary), out)
        code, md, err = _cli(
            base
            + [
                "federated-recall",
                "--query", "pork rice",
                "--source", f"kitchen={secondary}",
                "--markdown",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("# Federated recall", md)
        code, packed, err = _cli(
            base
            + [
                "federated-pack",
                "--query", "pork rice",
                "--source", f"kitchen={secondary}",
                "--budget-tokens", "800",
                "--format", "xml",
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(packed)
        self.assertLessEqual(payload["used_tokens"], payload["budget_tokens"])
        self.assertIn("source_alias", payload["rendered"])
        code, _out, err = _cli(
            base + ["federated-recall", "--query", "pork rice", "--now", "nan"]
        )
        self.assertEqual(code, 2)
        self.assertIn("finite", err)
        code, _out, err = _cli(
            base
            + [
                "federated-recall",
                "--query", "pork rice",
                "--source", f"gone={missing}",
                "--strict",
            ]
        )
        self.assertEqual(code, 2)
        self.assertFalse(missing.exists())
        self.assertEqual(_db_fingerprint(self.db), before_p)
        self.assertEqual(_db_fingerprint(secondary), before_s)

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

    def test_web_federation_aliases_only_and_unknown_rejected(self) -> None:
        mid = self.make("web", "web pork rice federation")
        secondary, sec_svc = self._secondary("web-sec.db")
        sec_id = self.make("web-sec", "web pork rice secondary", service=sec_svc)
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-fed",
            initial_now=NOW,
            federated_sources=[f"kitchen={secondary}:1.25"],
        )
        host, port = self._start(app)
        before = _db_fingerprint(self.db)
        before_s = _db_fingerprint(secondary)
        status, denied = self._json(host, port, "GET", "/api/federation/sources")
        self.assertEqual(status, 403)
        status, listed = self._json(
            host, port, "GET", "/api/federation/sources", token="tok-fed"
        )
        self.assertEqual(status, 200, listed)
        blob = json.dumps(listed)
        self.assertNotIn(str(secondary), blob)
        self.assertNotIn(str(self.db), blob)
        aliases = {item["alias"] for item in listed["sources"]}
        self.assertEqual(aliases, {"primary", "kitchen"})
        kitchen = next(item for item in listed["sources"] if item["alias"] == "kitchen")
        self.assertEqual(kitchen["weight"], 1.25)
        self.assertTrue(kitchen["available"])
        self.assertNotIn("db_path", kitchen)
        status, report = self._json(
            host,
            port,
            "GET",
            "/api/federation/recall?query=pork%20rice&sources=kitchen",
            token="tok-fed",
        )
        self.assertEqual(status, 200, report)
        ids = {item["memory_id"] for item in report["results"]}
        self.assertIn(sec_id, ids)
        self.assertNotIn(mid, ids)
        self.assertNotIn(str(secondary), json.dumps(report))
        status, unknown = self._json(
            host,
            port,
            "GET",
            "/api/federation/recall?query=pork&sources=not-registered",
            token="tok-fed",
        )
        self.assertEqual(status, 400)
        status, path_leak = self._json(
            host,
            port,
            "GET",
            "/api/federation/recall?query=pork&path=/tmp/evil.db",
            token="tok-fed",
        )
        self.assertEqual(status, 400)
        status, owner = self._json(
            host,
            port,
            "GET",
            "/api/federation/recall?query=pork&owner=other",
            token="tok-fed",
        )
        self.assertEqual(status, 400)
        status, bad_now = self._json(
            host,
            port,
            "GET",
            "/api/federation/recall?query=pork&now=nan",
            token="tok-fed",
        )
        self.assertEqual(status, 400)
        status, packed = self._json(
            host,
            port,
            "POST",
            "/api/federation/pack",
            payload={"query": "pork rice", "budget_tokens": 800, "format": "markdown"},
            token="tok-fed",
        )
        self.assertEqual(status, 200, packed)
        self.assertLessEqual(packed["used_tokens"], packed["budget_tokens"])
        self.assertIn("[", packed["rendered"])
        status, pack_path = self._json(
            host,
            port,
            "POST",
            "/api/federation/pack",
            payload={"query": "pork rice", "path": str(secondary)},
            token="tok-fed",
        )
        self.assertEqual(status, 400)
        status, caps = self._json(
            host, port, "GET", "/api/workbench/capabilities", token="tok-fed"
        )
        self.assertEqual(status, 200, caps)
        self.assertIn("federation", [item["id"] for item in caps["modules"]])
        self.assertEqual(caps, workbench_capabilities(federated_sources=1))
        self.assertEqual(caps["federated_sources"], 1)
        self.assertFalse(caps["read_only"])
        self.assertEqual(_db_fingerprint(self.db), before)
        self.assertEqual(_db_fingerprint(secondary), before_s)

    def _server(
        self,
        *,
        read_only: bool = False,
        sources: tuple[FederatedSource, ...] = (),
    ) -> McpMemoryServer:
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
            federated_sources=sources,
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

    def test_mcp_federation_read_only_and_privilege_rejection(self) -> None:
        mid = self.make("mcp", "mcp pork rice federation")
        secondary, sec_svc = self._secondary("mcp-sec.db")
        sec_id = self.make("mcp-sec", "mcp pork rice secondary", service=sec_svc)
        sources = (FederatedSource("kitchen", secondary, weight=1.1),)
        writer = self._server(sources=sources)
        listed = _mcp_payload(self._call(writer, "memory_federated_sources", {}))
        self.assertNotIn(str(secondary), json.dumps(listed))
        recalled = _mcp_payload(
            self._call(writer, "memory_federated_recall", {"query": "pork rice"})
        )
        ids = {item["memory_id"] for item in recalled["results"]}
        self.assertIn(mid, ids)
        self.assertIn(sec_id, ids)
        packed = _mcp_payload(
            self._call(
                writer,
                "memory_federated_pack",
                {"query": "pork rice", "budget_tokens": 800, "format": "json"},
            )
        )
        self.assertLessEqual(packed["used_tokens"], packed["budget_tokens"])

        reader = self._server(read_only=True, sources=sources)
        allowed = self._call(reader, "memory_federated_recall", {"query": "pork rice"})
        self.assertFalse(allowed["result"]["isError"])
        allowed_pack = self._call(
            reader, "memory_federated_pack", {"query": "pork rice"}
        )
        self.assertFalse(allowed_pack["result"]["isError"])
        allowed_sources = self._call(reader, "memory_federated_sources", {})
        self.assertFalse(allowed_sources["result"]["isError"])

        for tool, args in (
            ("memory_federated_recall", {"query": "pork rice", "owner": "other"}),
            ("memory_federated_recall", {"query": "pork rice", "permissions": ["memory:write"]}),
            ("memory_federated_recall", {"query": "pork rice", "now": NOW}),
            ("memory_federated_pack", {"query": "pork rice", "owner": "other"}),
            ("memory_federated_sources", {"now": NOW}),
        ):
            denied = self._call(writer, tool, args)
            self.assertTrue(denied["result"]["isError"])
            self.assertIn("cannot override", denied["result"]["content"][0]["text"])

        path_denied = self._call(
            writer,
            "memory_federated_recall",
            {"query": "pork rice", "path": str(secondary)},
        )
        self.assertTrue(path_denied["result"]["isError"])
        unknown = self._call(
            writer,
            "memory_federated_recall",
            {"query": "pork rice", "sources": ["not-registered"]},
        )
        self.assertTrue(unknown["result"]["isError"])
