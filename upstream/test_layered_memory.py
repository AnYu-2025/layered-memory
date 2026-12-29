import tempfile
import unittest
import sqlite3
from dataclasses import replace
from pathlib import Path

from layered_memory import Access, DAY, Detail, Draft, MemoryService, SCHEMA


class MemoryRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.svc = MemoryService(Path(self.temp.name) / "memory.db")
        self.access = Access("u", "s", "p", frozenset({
            "conversation:read", "conversation:write", "conversation:erase",
            "memory:write", "memory:confirm", "memory:read_pinned",
            "memory:forget", "memory:decay_owner", "memory:evidence", "memory:attest",
        }))
        self.t = 100 * DAY

    def make(self, key, summary, *, at=None, **kwargs):
        at = self.t if at is None else at
        point = self.svc.record_point(
            self.access, key, summary, source_key=key, now=at
        )
        result = self.svc.consolidate(
            self.access, point, Draft(summary, key, **kwargs),
            admission_score=1, now=at,
        )
        self.assertEqual(result.status, "created")
        return point, result

    def test_permanent_field_after_summary_decay(self):
        _, m = self.make(
            "meal", "猪脚饭", details=(Detail("address", "地址", "新港西路"),)
        )
        hits = self.svc.search(self.access, "猪脚饭", now=self.t).hits
        self.assertEqual(hits[0].memory_id, m.memory_id)
        self.assertFalse(self.svc.search(self.access, "新港西路", now=self.t).hits)

        _, token = self.svc.field_catalog(
            self.access, "猪脚饭", m.memory_id, m.version, now=self.t
        )
        self.assertEqual(
            self.svc.open_details(self.access, token, ["address"], now=self.t),
            {"address": "新港西路"},
        )

        version = self.svc.confirm_memory(
            self.access, m.memory_id, m.version,
            include_summary=False, field_keys=("address",), now=self.t,
        )
        self.assertIsNone(
            self.svc.open_details(self.access, token, ["address"], now=self.t)
        )
        later = self.t + 91 * DAY
        self.assertFalse(self.svc.search(self.access, "猪脚饭", now=later).hits)
        self.assertEqual(
            self.svc.read_permanent_details(
                self.access, m.memory_id, version, ["address"], now=later
            ),
            {"address": "新港西路"},
        )
        self.assertTrue(self.svc.run_decay(self.access, now=later))
        self.assertEqual(self.svc.run_decay(self.access, now=later), ())

        current_version, catalog = self.svc.permanent_field_catalog(
            self.access, m.memory_id, now=later
        )
        self.assertEqual(catalog, (("address", "地址", 1),))
        self.assertEqual(
            self.svc.read_permanent_details(
                self.access, m.memory_id, current_version, ["address"], now=later
            ),
            {"address": "新港西路"},
        )

    def test_forget_a_keeps_b_source_relationship(self):
        _, a = self.make("a", "地址甲")
        point_b, b = self.make("b", "地址乙")
        self.assertTrue(self.svc.record_adoption(
            self.access, a.memory_id, a.version, point_b, now=self.t
        ))
        self.assertTrue(self.svc.forget_memory(self.access, a.memory_id, now=self.t))
        self.assertFalse(self.svc.forget_memory(self.access, a.memory_id, now=self.t))
        self.assertIsNone(self.svc.read_point(self.access, point_b, now=self.t))

        # 白盒检查：B 的来源关系还在，不只是 B 的摘要碰巧没被删。
        with self.svc._transaction() as db:
            linked = db.execute(
                "SELECT memory_id FROM membership WHERE point_id = ?", (point_b,)
            ).fetchone()
            self.assertEqual(linked[0], b.memory_id)

        self.assertEqual(
            self.svc.search(self.access, "地址乙", now=self.t).hits[0].memory_id,
            b.memory_id,
        )
        with self.assertRaises(ValueError):
            self.svc.record_point(
                self.access, "b", "地址乙", source_key="b", now=self.t
            )
        self.assertTrue(self.svc.erase_point_text(self.access, point_b, now=self.t))

    def test_late_ingest_is_not_a_new_observation(self):
        _, old = self.make(
            "old", "项目状态：未开始", canonical_key="project.status",
            observed_at=self.t - 10 * DAY,
        )
        self.svc.confirm_memory(
            self.access, old.memory_id, old.version, now=self.t
        )
        _, new = self.make("new", "项目状态：完成", canonical_key="project.status")
        self.assertEqual(
            self.svc.search(self.access, "项目状态", now=self.t).hits[0].memory_id,
            old.memory_id,
        )
        self.assertTrue(self.svc.attest(
            self.access, new.memory_id, new.version, evidence_key="tracker-event-42",
            observed_at=self.t - 5 * DAY, now=self.t,
        ))
        self.assertEqual(
            self.svc.search(self.access, "项目状态", now=self.t).hits[0].memory_id,
            new.memory_id,
        )

    def test_deleted_highest_point_id_is_not_reused(self):
        p = self.svc.record_point(self.access, "q", "a", source_key="p", now=self.t)
        # 模拟授权的离线清理，验证数据库的 ID 分配规则。
        with self.svc._transaction(write=True) as db:
            db.execute("DELETE FROM points WHERE id = ?", (p,))
        new = self.svc.record_point(self.access, "q", "b", source_key="q", now=self.t)
        self.assertGreater(new, p)
        self.assertIsNone(self.svc.read_point(self.access, p, now=self.t))

    def test_correcting_old_constraint_does_not_make_it_win(self):
        _, a = self.make(
            "zh", "用中文回答", kind="constraint", canonical_key="response.language"
        )
        va = self.svc.confirm_memory(self.access, a.memory_id, a.version, now=self.t)
        _, b = self.make(
            "en", "用英文回答", kind="constraint", canonical_key="response.language"
        )
        self.svc.confirm_memory(self.access, b.memory_id, b.version, now=self.t)
        self.svc.correct_summary(
            self.access, a.memory_id, va, "用简体中文回答", now=self.t + 1
        )
        result, values = self.svc.retrieve_locked(
            self.access, "invalid-ticket", ["address"], now=self.t + 1
        )
        self.assertIsNone(values)
        self.assertEqual([h.memory_id for h in result.constraints], [b.memory_id])

    def test_legacy_decay_permission_does_not_grant_owner_decay(self):
        limited = replace(
            self.access,
            permissions=(
                (self.access.permissions - {"memory:decay_owner"})
                | {"memory:decay"}
            ),
        )
        with self.assertRaises(PermissionError):
            self.svc.run_decay(limited, now=self.t)

    def test_field_expiry_does_not_invalidate_summary_evidence(self):
        _, old = self.make("old-state", "status pending", canonical_key="status")
        self.svc.confirm_memory(
            self.access, old.memory_id, old.version, now=self.t
        )
        _, new = self.make(
            "new-state",
            "status complete",
            canonical_key="status",
            details=(
                Detail(
                    "note",
                    "Note",
                    "temp",
                    expires_at=self.t + 1,
                ),
            ),
        )
        self.assertTrue(
            self.svc.attest(
                self.access,
                new.memory_id,
                new.version,
                evidence_key="tracker-update",
                observed_at=self.t,
                now=self.t,
            )
        )
        self.assertIn(
            (new.memory_id, "expire", "field", "note"),
            self.svc.run_decay(self.access, now=self.t + 1),
        )
        self.assertEqual(
            self.svc.search(self.access, "status", now=self.t + 1).hits[0].memory_id,
            new.memory_id,
        )

    def test_same_fact_key_in_distinct_scopes_does_not_merge(self):
        _, user = self.make(
            "user-mode", "mode personal", canonical_key="mode", scope="user"
        )
        _, project = self.make(
            "project-mode", "mode team", canonical_key="mode", scope="project"
        )
        self.assertEqual(
            {h.memory_id for h in self.svc.search(self.access, "mode", now=self.t).hits},
            {user.memory_id, project.memory_id},
        )
        other_project = replace(self.access, project="other")
        self.assertEqual(
            {
                h.memory_id
                for h in self.svc.search(other_project, "mode", now=self.t).hits
            },
            {user.memory_id},
        )

    def test_v3_to_v4_migration_preserves_current_summary_revision(self):
        path = Path(self.temp.name) / "legacy.db"
        legacy_schema = SCHEMA.replace(
            ",\n    summary_revision INTEGER NOT NULL DEFAULT 1",
            "",
        )
        db = sqlite3.connect(path)
        db.executescript(legacy_schema)
        db.execute("PRAGMA application_id = 0x4D454D33")
        db.execute("PRAGMA user_version = 3")
        db.execute(
            """INSERT INTO memories(
                id, owner, scope, scope_ref, session_project, kind,
                summary, started, observed, permanent, forgotten,
                version, revision
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 1, 5)""",
            ("legacy", "u", "user", "u", "", "fact", "legacy", self.t, None),
        )
        db.commit()
        db.close()

        migrated = MemoryService(path)
        db = sqlite3.connect(path)
        try:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 4)
            self.assertEqual(
                db.execute(
                    "SELECT summary_revision FROM memories WHERE id = 'legacy'"
                ).fetchone()[0],
                5,
            )
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
