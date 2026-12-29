# SPDX-License-Identifier: MIT
"""Deterministic claim grounding, provenance, and surface integrations."""

from __future__ import annotations

import ast
import hashlib
import http.client
import json
import math
import sqlite3
import sys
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
from layered_memory.graph import GRAPH_TABLE, MemoryGraph
from layered_memory.grounding import (
    ground_claim,
    ground_claims,
    memory_provenance,
    split_claims,
)
from layered_memory.mcp_stdio import McpMemoryServer, ServerConfig, bind_access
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
SECRET_FIELD = "L2_SECRET_VALUE_GROUND_91c0"
OTHER_OWNER_SUMMARY = "OTHER_OWNER_GROUND_CANARY_55aa"
LAZY_TABLES = (
    GRAPH_TABLE,
    AUDIT_TABLE,
    "memory_proposals",
    "memory_watches",
)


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


class GroundingTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-ground-")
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

    def confirm(self, memory_id: str, *, access: Access | None = None) -> None:
        access = self.access if access is None else access
        hit = self.svc.get_memory(access, memory_id, now=NOW)
        assert hit is not None
        self.svc.confirm_memory(
            access, memory_id, hit.version, include_summary=True, now=NOW
        )


class GroundingCoreTests(GroundingTestCase):
    def test_verdicts_cover_supported_weak_contradicted_and_ungrounded(self) -> None:
        meal = self.make(
            "meal",
            "lunch special is pork rice",
            details=(Detail("secret", "secret", SECRET_FIELD),),
        )
        self.confirm(meal)
        partial = ground_claim(
            self.svc, "pork rice lunch dessert", self.access, now=NOW
        )
        self.assertEqual(partial["verdict"], "weakly_supported")
        self.assertIn("dessert", partial["missing_terms"])
        supported = ground_claim(
            self.svc, "lunch special is pork rice", self.access, now=NOW
        )
        self.assertEqual(supported["verdict"], "supported")
        self.assertGreaterEqual(supported["confidence"], 0.7)
        self.assertEqual(supported["citations"][0]["memory_id"], meal)
        self.assertEqual(supported["citations"][0]["summary"], "lunch special is pork rice")
        self.assertNotIn(SECRET_FIELD, json.dumps(supported, ensure_ascii=False))

        tea = self.make("tea", "oolong tea is served cold")
        self.assertEqual(
            ground_claim(self.svc, "oolong tea is served cold", self.access, now=NOW)["verdict"],
            "ungrounded",
        )
        weak_unconfirmed = ground_claim(
            self.svc,
            "oolong tea is served cold",
            self.access,
            now=NOW,
            include_unconfirmed=True,
        )
        self.assertEqual(weak_unconfirmed["verdict"], "weakly_supported")
        self.assertEqual(weak_unconfirmed["citations"][0]["memory_id"], tea)
        self.assertFalse(weak_unconfirmed["citations"][0]["confirmed"])

        flag = self.make("flag", "feature flag is enabled")
        self.confirm(flag)
        contra_en = ground_claim(
            self.svc, "feature flag is disabled", self.access, now=NOW
        )
        self.assertEqual(contra_en["verdict"], "contradicted")
        self.assertIn("polarity_conflict", contra_en["citations"][0]["conflict_signals"])

        cjk = self.make("feat", "该功能已经启用")
        self.confirm(cjk)
        contra_cjk = ground_claim(self.svc, "该功能已经禁止", self.access, now=NOW)
        self.assertEqual(contra_cjk["verdict"], "contradicted")
        self.assertTrue(
            any(item["code"] == "polarity_conflict" for item in contra_cjk["reasons"])
        )

        port = self.make("api", "api server listens on port 8080")
        self.confirm(port)
        numeric = ground_claim(
            self.svc, "api server listens on port 9090", self.access, now=NOW
        )
        self.assertEqual(numeric["verdict"], "contradicted")
        self.assertIn("numeric_conflict", numeric["citations"][0]["conflict_signals"])

        version = self.make("rel", "package version is 1.2.3")
        self.confirm(version)
        version_conflict = ground_claim(
            self.svc, "package version is 1.2.4", self.access, now=NOW
        )
        self.assertEqual(version_conflict["verdict"], "contradicted")

        missing = ground_claim(
            self.svc, "quantum bananas orbit pluto", self.access, now=NOW
        )
        self.assertEqual(missing["verdict"], "ungrounded")
        self.assertEqual(missing["citations"], [])

    def test_cjk_english_negation_numeric_version_edge_cases(self) -> None:
        fixtures = (
            ("en-not", "cache writes are allowed", "cache writes are not allowed", "polarity_conflict"),
            ("en-never", "retries never happen", "retries happen daily", "polarity_conflict"),
            ("en-no", "guest login is permitted", "guest login is no longer permitted", "polarity_conflict"),
            ("cjk-bushi", "会议室可以使用", "会议室不是可以使用", "polarity_conflict"),
            ("cjk-buyao", "请保留备份策略", "请不要保留备份策略", "polarity_conflict"),
            ("cjk-jinzhi", "导出接口保持开放", "导出接口已经禁止", "polarity_conflict"),
            ("cjk-quxiao", "导出功能已经开放", "导出功能已经取消", "polarity_conflict"),
            ("cjk-port", "服务监听端口 443", "服务监听端口 8443", "numeric_conflict"),
            ("cjk-version", "客户端版本是 2.0.1", "客户端版本是 2.1.0", "numeric_conflict"),
            ("cjk-date", "发布日期是 2026-01-15", "发布日期是 2026-02-01", "numeric_conflict"),
            ("en-date", "release date is 2026-01-15", "release date is 2026-03-01", "numeric_conflict"),
        )
        for key, summary, claim, signal in fixtures:
            memory_id = self.make(key, summary)
            self.confirm(memory_id)
            report = ground_claim(self.svc, claim, self.access, now=NOW)
            self.assertEqual(report["verdict"], "contradicted", (claim, report))
            self.assertTrue(report["citations"], claim)
            self.assertIn(signal, report["citations"][0]["conflict_signals"], claim)
            self.assertTrue(
                any(item["code"] == signal for item in report["reasons"]),
                claim,
            )

        aligned = self.make("aligned", "feature flag is enabled")
        self.confirm(aligned)
        same = ground_claim(self.svc, "feature flag is enabled", self.access, now=NOW)
        self.assertEqual(same["verdict"], "supported")
        self.assertEqual(same["citations"][0]["conflict_signals"], [])

    def test_bilingual_dates_percentages_and_cjk_cues(self) -> None:
        month = self.make("month", "发布日期是 2026-12")
        self.confirm(month)
        month_claim = ground_claim(
            self.svc, "发布日期是 2026年12月", self.access, now=NOW
        )
        self.assertEqual(month_claim["verdict"], "supported")
        self.assertEqual(month_claim["citations"][0]["memory_id"], month)
        self.assertEqual(month_claim["citations"][0]["conflict_signals"], [])

        day = self.make("day", "发布日期是 2026-12-15")
        self.confirm(day)
        day_claim = ground_claim(
            self.svc, "发布日期是 2026年12月15日", self.access, now=NOW
        )
        self.assertEqual(day_claim["verdict"], "supported")
        self.assertEqual(day_claim["citations"][0]["conflict_signals"], [])

        slash = self.make("slash", "release date is 2026/12/15")
        self.confirm(slash)
        slash_claim = ground_claim(
            self.svc, "release date is 2026-12-15", self.access, now=NOW
        )
        self.assertEqual(slash_claim["verdict"], "supported")

        month_conflict = self.make("month-conflict", "截止日期是 2026-01")
        self.confirm(month_conflict)
        bad_month = ground_claim(
            self.svc, "截止日期是 2026年12月", self.access, now=NOW
        )
        self.assertEqual(bad_month["verdict"], "contradicted")
        self.assertIn("numeric_conflict", bad_month["citations"][0]["conflict_signals"])

        ratio = self.make("ratio", "成功率是 0.5")
        self.confirm(ratio)
        percent = ground_claim(self.svc, "成功率是 50%", self.access, now=NOW)
        self.assertEqual(percent["verdict"], "supported")
        self.assertEqual(percent["citations"][0]["conflict_signals"], [])

        cn_percent = self.make("cn-percent", "合格率是 50%")
        self.confirm(cn_percent)
        spoken = ground_claim(
            self.svc, "合格率是百分之五十", self.access, now=NOW
        )
        self.assertEqual(spoken["verdict"], "supported")

        wide = self.make("wide", "覆盖率是 80％")
        self.confirm(wide)
        pct_conflict = ground_claim(self.svc, "覆盖率是 50%", self.access, now=NOW)
        self.assertEqual(pct_conflict["verdict"], "contradicted")
        self.assertIn("numeric_conflict", pct_conflict["citations"][0]["conflict_signals"])

        cues = (
            ("bingfei", "该功能已经启用", "该功能并非启用"),
            ("buzai", "导出仍然开放", "导出不再开放"),
            ("jinyong", "接口保持开放", "接口已经禁用"),
            ("tingyong", "服务继续运行", "服务已经停用"),
            ("gaiyong", "缓存使用 Redis", "缓存改用 Memcached"),
            ("gawei", "队列改为本地盘", "队列使用内存盘"),
        )
        for key, summary, claim in cues:
            memory_id = self.make(key, summary)
            self.confirm(memory_id)
            report = ground_claim(self.svc, claim, self.access, now=NOW)
            self.assertEqual(report["verdict"], "contradicted", (claim, report))
            self.assertTrue(report["citations"], claim)
            self.assertIn(
                "polarity_conflict",
                report["citations"][0]["conflict_signals"],
                claim,
            )

    def test_cjk_bigram_disambiguation_rejects_near_university_names(self) -> None:
        peking = self.make("pku", "北京大学录取分数已经公布")
        self.confirm(peking)
        nearby = ground_claim(
            self.svc, "南京大学录取分数已经公布", self.access, now=NOW
        )
        self.assertNotEqual(nearby["verdict"], "supported")
        self.assertNotIn(peking, json.dumps(nearby["citations"], ensure_ascii=False))
        exact = ground_claim(
            self.svc, "北京大学录取分数已经公布", self.access, now=NOW
        )
        self.assertEqual(exact["verdict"], "supported")
        self.assertEqual(exact["citations"][0]["memory_id"], peking)

        scheme = self.make("scheme", "项目使用北京大学方案")
        self.confirm(scheme)
        other = ground_claim(
            self.svc, "项目使用南京大学方案", self.access, now=NOW
        )
        self.assertNotEqual(other["verdict"], "supported")
        self.assertTrue(
            all(item["memory_id"] != scheme for item in other["citations"])
            or other["verdict"] != "supported"
        )

    def test_grounding_module_imports_with_stdlib_only(self) -> None:
        source = Path("src/layered_memory/grounding.py")
        if not source.is_file():
            source = Path(__file__).resolve().parents[1] / "src" / "layered_memory" / "grounding.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        allowed_roots = set(sys.stdlib_module_names) | {"layered_memory"}
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
        unexpected = sorted(name for name in imported if name not in allowed_roots)
        self.assertEqual(unexpected, [])
        self.assertNotIn("cryptography", imported)

        before = set(sys.modules)
        import layered_memory.grounding as grounding_mod

        self.assertTrue(callable(grounding_mod.ground_claim))
        self.assertTrue(callable(grounding_mod.ground_claims))
        self.assertTrue(callable(grounding_mod.memory_provenance))
        loaded = set(sys.modules) - before
        third_party = sorted(
            name.split(".", 1)[0]
            for name in loaded
            if name.split(".", 1)[0] not in allowed_roots
            and not name.startswith("_")
        )
        self.assertEqual(third_party, [])

    def test_batch_text_split_and_grounded_ratio(self) -> None:
        meal = self.make("meal", "lunch special is pork rice")
        self.confirm(meal)
        dinner = self.make("dinner", "晚饭是猪脚饭")
        self.confirm(dinner)
        self.assertEqual(
            split_claims("Lunch is pork rice. Tea is later!\n晚饭是猪脚饭。不要取消会议！"),
            ["Lunch is pork rice", "Tea is later", "晚饭是猪脚饭", "不要取消会议"],
        )
        report = ground_claims(
            self.svc,
            text="lunch special is pork rice. quantum bananas orbit pluto.\n晚饭是猪脚饭。",
            access=self.access,
            now=NOW,
        )
        self.assertEqual(report["summary"]["total"], 3)
        self.assertEqual(report["summary"]["supported"], 2)
        self.assertEqual(report["summary"]["ungrounded"], 1)
        self.assertEqual(report["summary"]["grounded_ratio"], 0.6667)
        self.assertEqual(report["claims"][0]["verdict"], "supported")
        self.assertEqual(report["claims"][2]["verdict"], "supported")
        listed = ground_claims(
            self.svc,
            claims=["lunch special is pork rice", "quantum bananas orbit pluto"],
            access=self.access,
            now=NOW,
        )
        self.assertEqual(listed["summary"]["grounded_ratio"], 0.5)

        with self.assertRaises(ValueError):
            ground_claims(self.svc, access=self.access, now=NOW)
        with self.assertRaises(ValueError):
            ground_claims(
                self.svc,
                claims=["lunch"],
                text="lunch.",
                access=self.access,
                now=NOW,
            )
        with self.assertRaises(ValueError):
            ground_claim(self.svc, "   ", self.access, now=NOW)
        with self.assertRaises(ValueError):
            ground_claim(self.svc, "x" * 5000, self.access, now=NOW)
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                ground_claim(self.svc, "lunch special is pork rice", self.access, now=bad)
            with self.assertRaises(ValueError):
                ground_claims(
                    self.svc, text="lunch special is pork rice.", access=self.access, now=bad
                )

    def test_access_isolation_forgotten_expired_and_l2(self) -> None:
        visible = self.make(
            "keep",
            "visible pork rice memory",
            details=(Detail("secret", "secret", SECRET_FIELD),),
        )
        self.confirm(visible)
        expired = self.make("exp", "expired pork rice memory", expires_at=NOW + 10)
        self.confirm(expired)
        forgotten = self.make("gone", "forgotten pork rice memory")
        self.confirm(forgotten)
        self.svc.forget_memory(self.access, forgotten, now=NOW)
        other_project = Access("u", "s", "other-project", ALL_PERMS)
        project_id = self.make(
            "proj",
            "project pork rice memory",
            access=other_project,
            scope="project",
        )
        self.confirm(project_id, access=other_project)
        other_session = Access("u", "other-session", "p", ALL_PERMS)
        session_id = self.make(
            "sess",
            "session pork rice memory",
            access=other_session,
            scope="session",
        )
        self.confirm(session_id, access=other_session)
        other_owner = Access("intruder", "s", "p", ALL_PERMS)
        foreign = self.make("foreign", OTHER_OWNER_SUMMARY, access=other_owner)
        self.confirm(foreign, access=other_owner)

        later = NOW + 20
        report = ground_claim(
            self.svc, "visible pork rice memory", self.access, now=later
        )
        blob = json.dumps(report, ensure_ascii=False)
        self.assertEqual(report["verdict"], "supported")
        self.assertEqual(report["citations"][0]["memory_id"], visible)
        self.assertNotIn(SECRET_FIELD, blob)
        self.assertNotIn(expired, blob)
        self.assertNotIn(forgotten, blob)
        self.assertNotIn(project_id, blob)
        self.assertNotIn(session_id, blob)
        self.assertNotIn(foreign, blob)
        self.assertNotIn(OTHER_OWNER_SUMMARY, blob)

        isolated = ground_claim(
            self.svc, OTHER_OWNER_SUMMARY, self.access, now=NOW
        )
        self.assertEqual(isolated["verdict"], "ungrounded")
        self.assertNotIn(foreign, json.dumps(isolated, ensure_ascii=False))

    def test_provenance_scope_optional_tables_and_no_lazy_create(self) -> None:
        mid = self.make(
            "prov",
            "provenance pork rice memory",
            details=(Detail("secret", "secret", SECRET_FIELD),),
        )
        self.confirm(mid)
        hit = self.svc.get_memory(self.access, mid, now=NOW)
        assert hit is not None
        self.svc.attest(
            self.access,
            mid,
            hit.version,
            evidence_key="lab-note",
            observed_at=NOW,
            now=NOW,
        )
        before_tables = _table_names(self.db)
        found = memory_provenance(self.svc, mid, self.access, now=NOW)
        self.assertTrue(found["found"])
        self.assertEqual(found["summary"], "provenance pork rice memory")
        self.assertTrue(found["confirmed"])
        self.assertEqual(found["evidence_count"], 1)
        self.assertEqual(found["evidence"][0]["type"], "attestation")
        self.assertEqual(found["graph_links"]["incoming_count"], 0)
        self.assertIsNone(found["audit_event_count"])
        self.assertNotIn(SECRET_FIELD, json.dumps(found, ensure_ascii=False))
        self.assertEqual(_table_names(self.db), before_tables)

        other = self.make("peer", "peer pork rice memory")
        self.confirm(other)
        self.graph.link(self.access, mid, other, "supports", now=NOW)
        AuditLog(self.db).record(
            "u",
            "record",
            actor="s",
            surface="cli",
            target_id=mid,
            now=NOW,
        )
        linked = memory_provenance(self.svc, mid, self.access, now=NOW)
        self.assertEqual(linked["graph_links"]["outgoing_count"], 1)
        self.assertEqual(linked["graph_links"]["links"][0]["memory_id"], other)
        self.assertGreaterEqual(linked["audit_event_count"], 1)

        forgotten = self.make("gone", "forgotten provenance memory")
        self.svc.forget_memory(self.access, forgotten, now=NOW)
        expired = self.make("exp", "expired provenance memory", expires_at=NOW + 5)
        other_owner = Access("intruder", "s", "p", ALL_PERMS)
        foreign = self.make("foreign", OTHER_OWNER_SUMMARY, access=other_owner)
        other_project = Access("u", "s", "other-project", ALL_PERMS)
        project_id = self.make(
            "proj", "project provenance memory", access=other_project, scope="project"
        )
        other_session = Access("u", "other-session", "p", ALL_PERMS)
        session_id = self.make(
            "sess", "session provenance memory", access=other_session, scope="session"
        )
        for missing_id in (
            "missing-id",
            forgotten,
            expired,
            foreign,
            project_id,
            session_id,
        ):
            at = NOW + 10 if missing_id == expired else NOW
            payload = memory_provenance(self.svc, missing_id, self.access, now=at)
            self.assertEqual(payload, {"found": False, "memory_id": missing_id})
            blob = json.dumps(payload, ensure_ascii=False)
            self.assertNotIn(OTHER_OWNER_SUMMARY, blob)
            self.assertNotIn(SECRET_FIELD, blob)
            self.assertNotIn("summary", payload)

        fresh = Path(self.temp.name) / "fresh.db"
        fresh_svc = MemoryService(fresh)
        fresh_tables = _table_names(fresh)
        empty = ground_claim(
            MemoryService(fresh, read_only=True),
            "anything at all",
            self.access,
            now=NOW,
        )
        self.assertEqual(empty["verdict"], "ungrounded")
        missing = memory_provenance(
            MemoryService(fresh, read_only=True), "nope", self.access, now=NOW
        )
        self.assertEqual(missing, {"found": False, "memory_id": "nope"})
        self.assertEqual(_table_names(fresh), fresh_tables)
        for name in LAZY_TABLES:
            self.assertNotIn(name, _table_names(fresh))
        del fresh_svc

        before = _db_fingerprint(self.db)
        ground_claim(self.svc, "provenance pork rice memory", self.access, now=NOW)
        memory_provenance(self.svc, mid, self.access, now=NOW)
        self.assertEqual(_db_fingerprint(self.db)[0], before[0])


class GroundingSurfaceTests(GroundingTestCase):
    def test_cli_ground_claim_and_provenance_read_only(self) -> None:
        mid = self.make("cli", "cli pork rice memory")
        self.confirm(mid)
        base = [
            "--db", str(self.db), "--owner", "u", "--session", "s", "--project", "p",
            "--now", str(NOW),
        ]
        before = _db_fingerprint(self.db)
        code, out, err = _cli(
            base + ["ground-claim", "--claim", "cli pork rice memory", "--json", "--read-only"]
        )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["verdict"], "supported")
        code, batch_out, err = _cli(
            base
            + [
                "ground-claim",
                "--text",
                "cli pork rice memory. quantum bananas orbit pluto.",
                "--json",
                "--read-only",
            ]
        )
        self.assertEqual(code, 0, err)
        batch = json.loads(batch_out)
        self.assertEqual(batch["summary"]["total"], 2)
        code, prov_out, err = _cli(
            base + ["provenance", "--id", mid, "--json", "--read-only"]
        )
        self.assertEqual(code, 0, err)
        provenance = json.loads(prov_out)
        self.assertTrue(provenance["found"])
        self.assertEqual(provenance["memory_id"], mid)
        code, pos_out, err = _cli(base + ["provenance", mid, "--json"])
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(pos_out)["found"])
        code, miss_out, err = _cli(
            base + ["provenance", "--id", "missing-id", "--json", "--read-only"]
        )
        self.assertEqual(code, 1, err)
        self.assertEqual(json.loads(miss_out), {"found": False, "memory_id": "missing-id"})
        code, _out, err = _cli(
            base + ["ground-claim", "--claim", "cli pork rice memory", "--now", "nan"]
        )
        self.assertEqual(code, 2)
        self.assertIn("finite", err)
        self.assertEqual(_db_fingerprint(self.db), before)
        for name in LAZY_TABLES:
            self.assertNotIn(name, _table_names(self.db))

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
        body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            headers = {"Accept": "application/json"}
            payload = None
            if token is not None:
                headers["X-LM-Operator-Token"] = token
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
                headers["Content-Length"] = str(len(raw))
                payload = raw
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def test_web_grounding_verify_and_provenance(self) -> None:
        mid = self.make("web", "web pork rice memory")
        self.confirm(mid)
        app = MemoryWebApp(
            self.db,
            owner="u",
            default_session="s",
            default_project="p",
            operator_token="tok-ground",
            initial_now=NOW,
            read_only=True,
        )
        host, port = self._start(app)
        before = _table_names(self.db)
        status, denied = self._json(
            host, port, "POST", "/api/grounding/verify", body={"claim": "web pork rice memory"}
        )
        self.assertEqual(status, 403)
        status, verified = self._json(
            host,
            port,
            "POST",
            "/api/grounding/verify",
            token="tok-ground",
            body={"claim": "web pork rice memory"},
        )
        self.assertEqual(status, 200, verified)
        self.assertTrue(verified["ok"])
        self.assertEqual(verified["verdict"], "supported")
        status, batch = self._json(
            host,
            port,
            "POST",
            "/api/grounding/verify",
            token="tok-ground",
            body={"text": "web pork rice memory. quantum bananas orbit pluto."},
        )
        self.assertEqual(status, 200, batch)
        self.assertEqual(batch["summary"]["total"], 2)
        status, provenance = self._json(
            host,
            port,
            "GET",
            f"/api/grounding/provenance?memory_id={mid}",
            token="tok-ground",
        )
        self.assertEqual(status, 200, provenance)
        self.assertTrue(provenance["found"])
        status, missing = self._json(
            host,
            port,
            "GET",
            "/api/grounding/provenance?memory_id=missing-id",
            token="tok-ground",
        )
        self.assertEqual(status, 200, missing)
        self.assertEqual(missing["found"], False)
        self.assertEqual(set(missing) - {"ok", "dropped_permissions"}, {"found", "memory_id"})
        status, bad_now = self._json(
            host,
            port,
            "GET",
            f"/api/grounding/provenance?memory_id={mid}&now=nan",
            token="tok-ground",
        )
        self.assertEqual(status, 400)
        status, owner = self._json(
            host,
            port,
            "POST",
            "/api/grounding/verify",
            token="tok-ground",
            body={"claim": "web pork rice memory", "owner": "other"},
        )
        self.assertEqual(status, 400)
        status, caps = self._json(
            host, port, "GET", "/api/workbench/capabilities", token="tok-ground"
        )
        self.assertEqual(status, 200, caps)
        self.assertTrue(caps["grounding"])
        self.assertEqual(len(caps["modules"]), 10)
        self.assertEqual(
            caps,
            workbench_capabilities(read_only=True, federated_sources=0),
        )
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

    def test_mcp_grounding_read_only_and_privilege_rejection(self) -> None:
        mid = self.make("mcp", "mcp pork rice memory")
        self.confirm(mid)
        writer = self._server()
        grounded = _mcp_payload(
            self._call(writer, "memory_ground_claim", {"claim": "mcp pork rice memory"})
        )
        self.assertEqual(grounded["verdict"], "supported")
        provenance = _mcp_payload(
            self._call(writer, "memory_provenance", {"memory_id": mid})
        )
        self.assertTrue(provenance["found"])
        missing = _mcp_payload(
            self._call(writer, "memory_provenance", {"memory_id": "missing-id"})
        )
        self.assertEqual(missing, {"found": False, "memory_id": "missing-id"})

        reader = self._server(read_only=True)
        allowed = self._call(reader, "memory_ground_claim", {"claim": "mcp pork rice memory"})
        self.assertFalse(allowed["result"]["isError"])
        allowed_prov = self._call(reader, "memory_provenance", {"memory_id": mid})
        self.assertFalse(allowed_prov["result"]["isError"])

        for tool, args in (
            ("memory_ground_claim", {"claim": "mcp pork rice memory", "owner": "other"}),
            ("memory_ground_claim", {"claim": "mcp pork rice memory", "now": NOW}),
            ("memory_provenance", {"memory_id": mid, "owner": "other"}),
            ("memory_provenance", {"memory_id": mid, "permissions": ["memory:write"]}),
        ):
            denied = self._call(writer, tool, args)
            self.assertTrue(denied["result"]["isError"])
            self.assertIn("cannot override", denied["result"]["content"][0]["text"])
