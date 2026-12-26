# SPDX-License-Identifier: MIT
"""Operator restore planning and guarded publication through the API and CLI."""

import json
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import Access, Detail, Draft, MemoryService, backup, recovery
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None


class RestorePlanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "现用 #1%.db"
        self.archive = self.root / "snapshot.lmb"
        self.target = self.root / "restored"
        self.svc = MemoryService(self.db)
        self.access = Access("PRIVATE-owner", "PRIVATE-session", "PRIVATE-course", frozenset(DEFAULT_PERMS))
        self.mid = self.add_fact("first")

    def add_fact(self, key, **kwargs):
        point = self.svc.record_point(
            self.access, "PRIVATE-question", "PRIVATE-answer", source_key="PRIVATE-" + key, now=1,
        )
        admission = self.svc.consolidate(
            self.access, point, Draft("PRIVATE-summary-" + key, "PRIVATE-" + key, **kwargs),
            admission_score=1, now=1,
        )
        self.assertIsNotNone(admission.memory_id)
        return admission.memory_id

    def capture(self, study):
        return study.capture_note(
            self.access, question="PRIVATE-quiz", raw_transcript="PRIVATE-notes",
            source_key="PRIVATE-card", canonical_key="PRIVATE-topic", summary="PRIVATE-lesson",
            reflection="PRIVATE-reflection", now=1,
        )["memory_id"]

    def assert_private(self, text):
        self.assertNotIn("PRIVATE-", text)
        self.assertNotIn(self.mid, text)
        self.assertNotIn("Traceback", text)

    def invoke(self, *args, expected=0):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            status = backup.main([str(arg) for arg in args])
        self.assert_private(out.getvalue() + err.getvalue())
        self.assertEqual(status, expected, err.getvalue())
        if expected:
            self.assertTrue(err.getvalue().strip())
            self.assertEqual(out.getvalue(), "")
            return None
        return json.loads(out.getvalue())

    def reject(self, **kwargs):
        before = set(self.root.iterdir())
        with self.assertRaises(backup.BackupError) as caught:
            backup.restore_backup(self.archive, self.target, **kwargs)
        self.assert_private(str(caught.exception))
        self.assertFalse(self.target.exists())
        self.assertEqual(set(self.root.iterdir()), before)

    def assert_blocked(self, risk):
        plan = backup.plan_restore(self.archive, against=self.db)
        self.assert_private(json.dumps(plan, ensure_ascii=False))
        self.assertIs(plan["blocked"], True)
        self.assertTrue(plan["blockers"])
        self.assertGreater(plan["risks"][risk], 0)
        self.reject(against=self.db, expected_plan_id=plan["plan_id"])

    def test_preview_is_repeatable_aggregate_only_and_read_only(self):
        study = StudyLedgerService(self.svc)
        mid = self.capture(study)
        backup.create_backup(self.db, self.archive)
        before = {path: path.read_bytes() for path in self.root.iterdir()}
        plan = backup.plan_restore(self.archive, against=self.db)
        self.assertIs(plan["blocked"], False)
        self.assertEqual(plan["blockers"], [])
        self.assertEqual(plan["files_changed"], [])
        self.assertIsInstance(plan["plan_id"], str)
        self.assertTrue(plan["plan_id"].strip())
        for section in ("risks", "changes"):
            self.assertTrue(plan[section])
            for value in plan[section].values():
                self.assertIs(type(value), int)
                self.assertEqual(value, 0)
        report = json.dumps(plan, ensure_ascii=False)
        self.assert_private(report)
        self.assertNotIn(mid, report)
        self.assertEqual(self.invoke("plan", self.archive, "--against", self.db)["plan_id"], plan["plan_id"])
        self.assertEqual({path: path.read_bytes() for path in self.root.iterdir()}, before)

    def test_invalid_or_absent_inputs_never_create_missing_files(self):
        backup.create_backup(self.db, self.archive)
        missing = self.root / "absent.db"
        invalid = self.root / "corrupt"
        invalid.write_bytes(b"bad data")
        for archive, reference in ((self.archive, missing), (self.archive, invalid),
                                   (missing, self.db), (invalid, self.db)):
            with self.subTest(archive=archive, reference=reference):
                with self.assertRaises(backup.BackupError):
                    backup.plan_restore(archive, against=reference)
                self.invoke("plan", archive, "--against", reference, expected=2)
                self.assertFalse(missing.exists())
                self.assertFalse(self.target.exists())

    def test_guard_must_be_complete_and_nonempty_but_plain_restore_still_works(self):
        manifest = backup.create_backup(self.db, self.archive)
        token = backup.plan_restore(self.archive, against=self.db)["plan_id"]
        self.reject(against=self.db)
        self.reject(expected_plan_id=token)
        self.reject(sidecar_path=self.root / "other.db")
        for option in (("--against", self.db), ("--expect-plan", token),
                       ("--against", self.db, "--expect-plan", "")):
            self.invoke("restore", self.archive, "--to", self.target, *option, expected=2)
            self.assertFalse(self.target.exists())
        for invalid in ("", "  ", "not-the-reviewed-plan"):
            with self.subTest(invalid=invalid):
                self.reject(against=self.db, expected_plan_id=invalid)
        self.assertEqual(backup.restore_backup(self.archive, self.target), manifest)

    def test_new_live_note_is_reported_and_approved_restore_is_exact(self):
        manifest = backup.create_backup(self.db, self.archive)
        new_mid = self.add_fact("second")
        plan = backup.plan_restore(self.archive, against=self.db)
        self.assertIs(plan["blocked"], False)
        self.assertEqual(plan["changes"]["memories_missing"], 1)
        self.assertNotIn(new_mid, json.dumps(plan))
        result = backup.restore_backup(
            self.archive, self.target, against=self.db, expected_plan_id=plan["plan_id"],
        )
        self.assertEqual(result, manifest)
        replica = self.target / "memory.db"
        with zipfile.ZipFile(self.archive) as archive:
            self.assertEqual(replica.read_bytes(), archive.read("memory.db"))
        restored = MemoryService(replica, read_only=True)
        self.assertIsNotNone(restored.get_memory(self.access, self.mid, now=2))
        self.assertIsNone(restored.get_memory(self.access, new_mid, now=2))
        self.assertIsNotNone(self.svc.get_memory(self.access, new_mid, now=2))

    def test_attestation_invalidates_review_without_bumping_the_memory_version(self):
        backup.create_backup(self.db, self.archive)
        old = backup.plan_restore(self.archive, against=self.db)
        self.assertTrue(self.svc.attest(
            self.access, self.mid, 1, evidence_key="PRIVATE-reference", observed_at=2, now=2,
        ))
        self.assertEqual(self.svc.get_memory(self.access, self.mid, now=3).version, 1)
        current = backup.plan_restore(self.archive, against=self.db)
        self.assertEqual(old["changes"], current["changes"])
        self.assertEqual(old["risks"], current["risks"])
        self.assertNotEqual(old["plan_id"], current["plan_id"])
        self.assertEqual(current["files_changed"], ["memory.db"])
        self.reject(against=self.db, expected_plan_id=old["plan_id"])

    def test_commit_during_guarded_comparison_prevents_publication(self):
        backup.create_backup(self.db, self.archive)
        token = backup.plan_restore(self.archive, against=self.db)["plan_id"]
        compare = recovery.compare_snapshots
        writes = []

        def edit_during_comparison(*args, **kwargs):
            outcome = compare(*args, **kwargs)
            writes.append(self.svc.record_point(
                self.access, "PRIVATE-write", "PRIVATE-late", source_key="PRIVATE-late", now=2,
            ))
            return outcome

        with patch.object(recovery, "compare_snapshots", side_effect=edit_during_comparison):
            self.reject(against=self.db, expected_plan_id=token)
        self.assertTrue(writes)
        self.assertEqual(self.svc.read_point(self.access, writes[0], now=2), ("PRIVATE-write", "PRIVATE-late"))

    def test_replacing_archive_with_another_valid_snapshot_invalidates_review(self):
        backup.create_backup(self.db, self.archive)
        self.svc.record_point(self.access, "PRIVATE-new", "PRIVATE-data", source_key="PRIVATE-new", now=2)
        alternate = self.root / "other.lmb"
        backup.create_backup(self.db, alternate)
        old = backup.plan_restore(self.archive, against=self.db)
        self.assertFalse(old["blocked"])
        alternate.replace(self.archive)
        current = backup.plan_restore(self.archive, against=self.db)
        self.assertFalse(current["blocked"])
        self.assertNotEqual(current["plan_id"], old["plan_id"])
        self.reject(against=self.db, expected_plan_id=old["plan_id"])

    def test_dual_wal_includes_uncheckpointed_sidecar_writes_in_plan(self):
        study = StudyLedgerService(self.svc)
        with ExitStack() as stack:
            for path in (self.db, study.sidecar_path):
                reader = stack.enter_context(closing(sqlite3.connect(path)))
                self.assertEqual(reader.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
                reader.execute("BEGIN")
                reader.execute("SELECT count(*) FROM sqlite_master").fetchone()
            self.capture(study)
            study.update_preferences(self.access.owner, {"theme": "sepia"}, now=2)
            backup.create_backup(self.db, self.archive)
            old = backup.plan_restore(self.archive, against=self.db)
            self.assertFalse(old["blocked"])
            # Preferences change only the sidecar, without rotating the paired commit ID.
            study.update_preferences(self.access.owner, {"theme": "dark"}, now=3)
            for path in (self.db, study.sidecar_path):
                self.assertGreater(Path(str(path) + "-wal").stat().st_size, 32)
            self.reject(against=self.db, expected_plan_id=old["plan_id"])
            current = backup.plan_restore(self.archive, against=self.db)
            self.assertFalse(current["blocked"])
            self.assertNotEqual(current["plan_id"], old["plan_id"])
            backup.restore_backup(self.archive, self.target, against=self.db, expected_plan_id=current["plan_id"])
        with zipfile.ZipFile(self.archive) as archive:
            for name in ("memory.db", "memory.study.db"):
                self.assertEqual((self.target / name).read_bytes(), archive.read(name))
        restored = StudyLedgerService(MemoryService(self.target / "memory.db"))
        self.assertEqual(restored.get_preferences(self.access.owner)["theme"], "sepia")
        self.assertEqual(study.get_preferences(self.access.owner)["theme"], "dark")

    def test_missing_or_mismatched_sidecar_rejected(self):
        study = StudyLedgerService(self.svc)
        mid = self.capture(study)
        backup.create_backup(self.db, self.archive, include_study=False)
        self.assert_blocked("study_presence_mismatch")
        full = self.root / "paired.lmb"
        backup.create_backup(self.db, full)
        stale = self.root / "prior.db"
        with closing(sqlite3.connect(study.sidecar_path)) as src, closing(sqlite3.connect(stale)) as dest:
            src.backup(dest)
        study.correct_note(self.access, mid, 1, new_summary="PRIVATE-revision", now=2)
        missing = self.root / "missing.db"
        for sidecar in (stale, missing, self.db):
            with self.subTest(sidecar=sidecar), self.assertRaises(backup.BackupError):
                backup.plan_restore(full, against=self.db, sidecar_path=sidecar)
        self.assertFalse(missing.exists())

    def test_cli_reports_erasure_without_revealing_private_records(self):
        study = StudyLedgerService(self.svc)
        mid = self.capture(study)
        backup.create_backup(self.db, self.archive)
        self.assertTrue(study.forget_note(self.access, mid, erase_text=True, now=2)["sidecar_erased"])
        plan = self.invoke("plan", self.archive, "--against", self.db)
        self.assertNotIn(mid, json.dumps(plan))
        self.assertTrue(plan["blocked"])
        for risk in ("forgotten_memories", "erased_points", "missing_tombstones", "erased_study_cards"):
            self.assertEqual(plan["risks"][risk], 1, risk)
        self.invoke("restore", self.archive, "--to", self.target, "--against", self.db,
                    "--expect-plan", plan["plan_id"], expected=2)
        self.assertFalse(self.target.exists())
        self.assertIsNone(self.svc.get_memory(self.access, mid, now=3))

    def test_expired_field_and_summary_block_restoration_independently(self):
        detail = Detail("PRIVATE-key", "PRIVATE-label", "PRIVATE-value", expires_at=5)
        self.add_fact("expiring", details=(detail,), expires_at=10)
        backup.create_backup(self.db, self.archive)
        self.svc.run_decay(self.access, now=5)
        self.assert_blocked("removed_fields")
        self.archive = self.root / "after-field-expiry.lmb"
        backup.create_backup(self.db, self.archive)
        self.svc.run_decay(self.access, now=10)
        self.assert_blocked("removed_summaries")

    def test_new_tombstone_blocks_even_when_archived_point_was_absent(self):
        backup.create_backup(self.db, self.archive)
        point = self.svc.record_point(self.access, "PRIVATE-x", "PRIVATE-y", source_key="PRIVATE-new", now=2)
        self.assertTrue(self.svc.erase_point_text(self.access, point, now=3))
        self.assert_blocked("missing_tombstones")

    def test_unrelated_databases_block_despite_matching_owner(self):
        backup.create_backup(self.db, self.archive)
        self.db = self.root / "other.db"
        self.svc = MemoryService(self.db)
        self.add_fact("unrelated")
        self.assert_blocked("unrelated_databases")

    @unittest.skipIf(Argon2id is None, "requires layered-memory[backup]")
    def test_encrypted_cli_round_trip_with_explicit_sidecar_and_password_file(self):
        sidecar = self.root / "旁库 #1%.sqlite"
        study = StudyLedgerService(self.svc, sidecar)
        mid = self.capture(study)
        password_file = self.root / "credentials"
        password_file.write_bytes(b"PRIVATE-test-password\r\n")
        backup.create_backup(self.db, self.archive, sidecar_path=sidecar, password=b"PRIVATE-test-password")
        options = ("--against", self.db, "--sidecar", sidecar, "--password-file", password_file)
        self.invoke("plan", self.archive, "--against", self.db, "--sidecar", sidecar, expected=2)
        plan = self.invoke("plan", self.archive, *options)
        self.assertFalse(plan["blocked"])
        self.assertNotIn(mid, json.dumps(plan))
        result = self.invoke("restore", self.archive, "--to", self.target, *options, "--expect-plan", plan["plan_id"])
        self.assertEqual(set(result["files"]), {"memory.db", "memory.study.db"})
        restored = StudyLedgerService(MemoryService(self.target / "memory.db"))
        self.assertEqual(restored.get_workspace_snapshot(self.access, now=3),
                         study.get_workspace_snapshot(self.access, now=3))

    def test_optional_risk_exit_code_preserves_machine_readable_report(self):
        backup.create_backup(self.db, self.archive)
        args = ["plan", self.archive, "--against", self.db, "--fail-on-risk"]
        initial = self.invoke(*args)
        self.assertFalse(initial["blocked"])
        self.assertTrue(self.svc.forget_memory(self.access, self.mid, now=2))
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            status = backup.main([str(v) for v in args])
        self.assertEqual(status, 1)
        self.assertEqual(err.getvalue(), "")
        self.assertTrue(json.loads(out.getvalue())["blocked"])
        self.assert_private(out.getvalue())

    def test_guard_preserves_owner_scope_and_point_location(self):
        backup.create_backup(self.db, self.archive)
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("UPDATE memories SET scope = 'project', scope_ref = 'private-project'")
            db.execute("UPDATE points SET session = 'private-session'")
            db.commit()
        self.assert_blocked("memory_scope_changed")
        self.assert_blocked("point_location_changed")

    def test_reserved_sqlite_paths_cannot_become_restore_directories(self):
        backup.create_backup(self.db, self.archive)
        plan = backup.plan_restore(self.archive, against=self.db)
        side = self.db.with_suffix(".study.db")
        for target in (side, Path(str(self.db) + "-wal"), Path(str(self.db) + "-journal"),
                       Path(str(side) + "-shm")):
            with self.subTest(target=target), self.assertRaisesRegex(backup.BackupError, "Reserved"):
                backup.restore_backup(self.archive, target, against=self.db, expected_plan_id=plan["plan_id"])
            self.assertFalse(target.exists())

    def test_reference_write_during_last_target_check_stops_publication(self):
        backup.create_backup(self.db, self.archive)
        token = backup.plan_restore(self.archive, against=self.db)["plan_id"]
        original = backup._require_new_target
        checks = []

        def forget_on_second_check(target):
            original(target)
            checks.append(target)
            if len(checks) == 2:
                self.assertTrue(self.svc.forget_memory(self.access, self.mid, now=3))

        with patch.object(backup, "_require_new_target", side_effect=forget_on_second_check):
            self.reject(against=self.db, expected_plan_id=token)
        self.assertEqual(len(checks), 2)
        self.assertIsNone(self.svc.get_memory(self.access, self.mid, now=4))

    def test_invalid_manifest_metadata_not_echoed_to_cli(self):
        backup.create_backup(self.db, self.archive)
        with zipfile.ZipFile(self.archive) as source:
            payload = source.read("memory.db")
            manifest = json.loads(source.read("manifest.json"))
        for key, value in (("created_at", "PRIVATE-backup-date"), ("package_version", "PRIVATE-version"),
                           ("created_at", "2000-19-50T01:00:00+00:00")):
            with self.subTest(key=key), zipfile.ZipFile(self.archive, "w") as target:
                target.writestr("manifest.json", json.dumps({**manifest, key: value}))
                target.writestr("memory.db", payload)
            self.invoke("plan", self.archive, "--against", self.db, expected=2)
            self.invoke("verify", self.archive, expected=2)
