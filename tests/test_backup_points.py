# SPDX-License-Identifier: MIT
"""UTC selection, verified recovery point listings and inventory stability."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from layered_memory import MemoryService, backup, backup_auto
from layered_memory.backup import BackupError
from layered_memory.backup_files import fingerprint
from layered_memory.backup_points import (
    list_recovery_points, normalize_cutoff, read_inventory, recovery_point_id, select_point,
)
from layered_memory.study_guardrail import StudyLedgerService

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    HAS_ARGON2 = False
else:
    HAS_ARGON2 = True


NOW = datetime(2024, 3, 1, 0, 0, 0, 1, tzinfo=timezone.utc)
KEY = b"PRIVATE-recovery-key"


def archive_name(delta, token="a"):
    return f"lm-auto-{backup_auto._stamp(NOW + timedelta(microseconds=delta))}-{token * 32}.lmb"


class SelectionTests(unittest.TestCase):
    def test_offsets_z_fractions_and_utc_day_boundary(self):
        self.assertIsNone(normalize_cutoff(None))
        for stamp in ("2024-03-01T00:00:00.000001Z", "2024-03-01T05:30:00.000001+05:30",
                      "2024-02-29T19:00:00.000001-05:00"):
            self.assertEqual(normalize_cutoff(stamp), NOW.isoformat())
        for digits in ("1", "12", "123", "1234", "12345", "123456"):
            self.assertEqual(normalize_cutoff(f"2024-03-01T00:00:00.{digits}Z"),
                             f"2024-03-01T00:00:00.{digits.ljust(6, '0')}+00:00")
        self.assertEqual(normalize_cutoff("2024-01-01T00:00:00+00:30"), "2023-12-31T23:30:00+00:00")

    def test_reject_ambiguous_impossible_and_excess_precision_times(self):
        for stamp in (
            False, 123, "", "2024-01-01", "2024-01-01T00:00Z", "2024-01-01T00:00:00",
            "2024-01-01 00:00:00Z", "2024-01-01T00:00:00Z\n", "2024-01-01T00:00:00.1234567Z",
            "2024-01-01T00:00:00+0800", "2024-01-01T00:00:00+00:60", "2024-01-01T00:00:00-24:00",
            "2023-02-29T00:00:00Z", "2024-01-01T00:00:60Z", "0001-01-01T00:00:00+12:00",
            "9999-12-31T23:59:59-00:01", "PRIVATE-marker",
        ):
            with self.subTest(stamp=stamp), self.assertRaises(BackupError) as caught:
                normalize_cutoff(stamp)
            self.assertNotIn("PRIVATE", str(caught.exception))

    def test_id_is_stable_and_binds_name_and_ciphertext_digest(self):
        first, second = archive_name(0), archive_name(0, "b")
        point_id = recovery_point_id(first, "a" * 64)
        self.assertRegex(point_id, "^[0-9a-f]{64}$")
        self.assertEqual(point_id, recovery_point_id(first, "a" * 64))
        self.assertNotEqual(point_id, recovery_point_id(first, "b" * 64))
        self.assertNotEqual(point_id, recovery_point_id(second, "a" * 64))

    def test_selection_is_inclusive_breaks_ties_like_auto_and_never_opens_files(self):
        old, first, second = archive_name(-1), archive_name(0), archive_name(0, "b")
        index = {"archives": {first: "a" * 64, second: "a" * 64, old: "b" * 64}}
        with patch.object(Path, "open", side_effect=AssertionError("unexpected file access")):
            self.assertEqual(select_point(index), second)
            self.assertEqual(select_point(index, at_or_before="2024-03-01T01:00:00.000001+01:00"), second)
            self.assertEqual(select_point(index, at_or_before="2024-03-01T00:00:00Z"), old)
            self.assertEqual(select_point(index, point_id=recovery_point_id(first, "a" * 64)), first)

    def test_no_fallback_on_unknown_id_early_cutoff_or_invalid_records(self):
        name = archive_name(0)
        index = {"archives": {name: "a" * 64}}
        for kwargs in ({"point_id": "0" * 64}, {"point_id": "A" * 64}, {"point_id": True}, {"point_id": ""},
                       {"point_id": name}, {"at_or_before": "2024-03-01T00:00:00Z"},
                       {"point_id": recovery_point_id(name, "a" * 64), "at_or_before": NOW.isoformat()}):
            with self.subTest(kwargs=kwargs), self.assertRaises(BackupError):
                select_point(index, **kwargs)
        for records in ({}, {"../PRIVATE": "f" * 64}, {name: "x"}, {name.replace("0301", "0230"): "a" * 64}):
            with self.assertRaises(BackupError):
                select_point({"archives": records})


class CatalogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "PRIVATE-备份 #1%"
        self.root.mkdir()
        (self.root / ".lm-auto.lock").touch()
        self.latest, self.middle, self.old = (archive_name(i) for i in (0, -1, -2))
        self.times = dict(zip((self.old, self.middle, self.latest),
                              (NOW - timedelta(microseconds=i) for i in (2, 1, 0))))
        self.records = {}
        for name in self.times:
            archive = self.root / name
            archive.write_bytes(f"PRIVATE-{name}".encode("ascii"))
            self.records[name] = fingerprint(archive)["sha256"]
        self.index = self.root / ".lm-auto.json"
        self.index.write_text(json.dumps({
            "format": backup_auto._FORMAT, "source": "b" * 64, "archives": self.records,
        }), encoding="ascii")
        inspector = patch.object(backup_auto, "_inspect", side_effect=self.verify)
        self.inspect = inspector.start()
        self.addCleanup(inspector.stop)
        clock = patch.object(backup_auto, "_now", return_value=NOW)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def verify(self, path, digest, key):
        self.assertIn(path.name, self.records)
        self.assertEqual(key, KEY)
        state = fingerprint(path)
        if state["sha256"] != digest:
            raise BackupError("PRIVATE-corruption")
        return self.times[path.name], path.name == self.latest, state

    def catalog(self, **options):
        report = list_recovery_points(self.root, password=KEY, **options)
        text = json.dumps(report)
        for token in ("PRIVATE", ".lmb", "lm-auto-", ".lm-auto", self.root.parent.name, *self.records.values()):
            self.assertNotIn(token, text)
        for point in report["points"]:
            self.assertEqual(set(point), {"point_id", "created_at", "has_study", "drill_current", "status", "issue"})
            if point["status"] == "error":
                self.assertFalse(point["drill_current"])
                self.assertIsNone(point["has_study"])
                self.assertIsNotNone(point["issue"])
            else:
                self.assertIsNone(point["issue"])
        return report

    def test_only_displayed_registered_files_are_verified_and_drill_is_latest_only(self):
        (self.root / archive_name(1)).write_bytes(b"unregistered")
        with patch.object(backup_auto, "_drill_current", return_value=True) as drill:
            result = self.catalog(limit=2, lock_wait_seconds=300)
            drill.assert_called_once_with(self.root, self.latest, self.records[self.latest])
            self.assertEqual(result, {
                "status": "ok", "registered": 3, "matching": 3, "verified": 2,
                "points": [{
                    "point_id": recovery_point_id(name, self.records[name]),
                    "created_at": self.times[name].isoformat(), "status": "ok", "issue": None,
                    "has_study": name == self.latest, "drill_current": name == self.latest,
                } for name in (self.latest, self.middle)],
            })
            self.assertEqual([c.args[0].name for c in self.inspect.call_args_list], [self.latest, self.middle])
            self.inspect.reset_mock()
            drill.reset_mock()
            result = self.catalog(limit=1, at_or_before="2024-03-01T00:00:00Z")
            self.assertEqual((result["matching"], result["verified"]), (2, 1))
            self.assertFalse(result["points"][0]["drill_current"])
            self.assertEqual(self.inspect.call_args.args[0].name, self.middle)
            drill.assert_not_called()

    def test_no_matches_returns_error_without_verification(self):
        self.assertEqual(self.catalog(at_or_before="2020-01-01T00:00:00Z"),
                         {"status": "error", "registered": 3, "matching": 0, "verified": 0, "points": []})
        self.inspect.assert_not_called()

    def test_missing_encryption_support_is_an_operator_error_not_archive_corruption(self):
        error = BackupError("PRIVATE-runtime-detail")
        error.alert_code = "encryption_unavailable"
        self.inspect.side_effect = error
        with self.assertRaises(BackupError) as caught:
            self.catalog()
        self.assertEqual(caught.exception.alert_code, "encryption_unavailable")
        self.assertNotIn("PRIVATE", str(caught.exception))
        self.assertEqual(self.inspect.call_count, 1)
        key = self.root.parent / "PRIVATE-key"
        key.write_bytes(KEY)
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            status = backup.main(["points", "--dir", str(self.root), "--password-file", str(key)])
        self.assertEqual(status, 2)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(json.loads(err.getvalue())["code"], "encryption_unavailable")
        self.assertNotIn("PRIVATE", err.getvalue())

    def test_receipt_is_checked_after_final_archive_digests(self):
        receipt = self.root / ".lm-drill.json"
        receipt.write_text(json.dumps({
            "format": backup_auto._DRILL_FORMAT, "archive": self.latest,
            "sha256": self.records[self.latest], "completed_at": NOW.isoformat(),
        }))
        self.assertTrue(self.catalog()["points"][0]["drill_current"])

        def verify_and_expire(path):
            if path.name == self.old:
                receipt.unlink()
            return fingerprint(path)

        with patch("layered_memory.backup_points.fingerprint", side_effect=verify_and_expire):
            self.assertFalse(self.catalog()["points"][0]["drill_current"])

    def test_corruption_and_missing_files_keep_rows_without_substituting_older_copies(self):
        (self.root / self.middle).unlink()
        (self.root / self.latest).write_bytes(b"damaged")
        result = self.catalog(limit=2)
        self.assertEqual((result["status"], result["verified"]), ("error", 0))
        self.assertEqual([p["issue"] for p in result["points"]], ["archive_invalid", "archive_missing"])
        self.assertEqual(self.inspect.call_count, 1)
        index = backup_auto._read_index(self.root)
        self.assertEqual(select_point(index, point_id=result["points"][0]["point_id"]), self.latest)
        result = self.catalog(limit=1000)
        self.assertEqual(result["verified"], 1)
        self.assertEqual(result["points"][-1]["status"], "ok")

    def test_future_files_and_clock_rollback_are_not_verified(self):
        self.clock.return_value = self.times[self.middle]
        result = self.catalog()
        self.assertEqual([p["issue"] for p in result["points"]], ["clock_rollback", None, None])
        self.assertEqual(result["verified"], 2)
        self.clock.side_effect = [NOW, self.times[self.old]]
        with patch.object(backup_auto, "_drill_current", return_value=True):
            self.assertEqual(self.catalog(limit=1)["points"][0]["issue"], "clock_rollback")

    def test_hardlinked_archive_is_rejected_before_open(self):
        os.link(self.root / self.latest, self.root / "alias")
        self.assertEqual(self.catalog(limit=1)["points"][0]["issue"], "archive_invalid")
        self.inspect.assert_not_called()

    def test_identical_replacements_before_or_after_inspection_are_detected(self):
        def replace(path, digest, key):
            result = self.verify(path, digest, key)
            if path.name == self.middle:
                for name in (self.latest, self.old):
                    copy = self.root / "replacement"
                    shutil.copy2(self.root / name, copy)
                    copy.replace(self.root / name)
            return result

        self.inspect.side_effect = replace
        report = self.catalog()
        self.assertEqual([p["issue"] for p in report["points"]], ["archive_changed", None, "archive_changed"])
        self.assertEqual(report["verified"], 1)

    def test_late_content_change_with_original_size_and_mtime_is_detected(self):
        def edit(path, digest, key):
            created, study, state = self.verify(path, digest, key)
            path.write_bytes(b"x" * state["size"])
            os.utime(path, ns=(state["mtime_ns"], state["mtime_ns"]))
            return created, study, state

        self.inspect.side_effect = edit
        self.assertEqual(self.catalog(limit=1)["points"][0]["issue"], "archive_changed")

    def test_inventory_guard_detects_replaced_index_and_directory(self):
        with backup_auto._locked(self.root, create=False) as root:
            index, recheck = read_inventory(root)
            self.assertEqual(index["archives"], self.records)
            recheck()
            copy = self.root / "copy"
            shutil.copy2(self.index, copy)
            copy.replace(self.index)
            with self.assertRaises(BackupError):
                recheck()
            _, guard = read_inventory(root)
            with patch("layered_memory.backup_points._directory_id", return_value=(-1, -1)):
                with self.assertRaises(BackupError):
                    guard()

    def test_index_changed_during_listing_cannot_return_stale_results(self):
        def edit(path, digest, key):
            self.index.write_bytes(b"PRIVATE-unreadable")
            return self.verify(path, digest, key)

        self.inspect.side_effect = edit
        with self.assertRaises(BackupError) as caught:
            self.catalog(limit=1)
        self.assertNotIn("PRIVATE", str(caught.exception))
        self.assertEqual(self.index.read_bytes(), b"PRIVATE-unreadable")

    def test_busy_missing_or_broken_inventory_never_creates_or_repairs_files(self):
        missing = self.root / "PRIVATE-missing"
        with self.assertRaises(BackupError) as caught:
            list_recovery_points(missing, password=KEY)
        self.assertNotIn("PRIVATE", str(caught.exception))
        self.assertFalse(missing.exists())
        with backup_auto._locked(self.root, create=False), self.assertRaises(BackupError):
            self.catalog()
        self.index.write_bytes(b"PRIVATE-invalid")
        with self.assertRaises(BackupError):
            self.catalog()
        self.assertEqual(self.index.read_bytes(), b"PRIVATE-invalid")
        self.index.unlink()
        with self.assertRaises(BackupError):
            self.catalog()
        self.assertFalse(self.index.exists())
        self.inspect.assert_not_called()

    def test_invalid_arguments_are_rejected_before_locking(self):
        with patch.object(backup_auto, "_locked") as lock:
            for path in (None, "", " ", "bad\0path", "//host.invalid/share", r"\\host.invalid\share"):
                with self.subTest(path=path), self.assertRaises(BackupError):
                    list_recovery_points(path, password=KEY)
            for option, values in (
                ("limit", (0, 1001, True, 1.0, None)), ("lock_wait_seconds", (-1, 301, False, "1")),
                ("password", (None, "", b"  ")), ("at_or_before", ("yesterday", False)),
            ):
                for value in values:
                    with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                        list_recovery_points(self.root, **{"password": KEY, option: value})
            lock.assert_not_called()


@unittest.skipUnless(HAS_ARGON2, "requires layered-memory[backup]")
class EncryptedCatalogTests(unittest.TestCase):
    def test_verified_dual_database_and_rehearsal_receipt_without_repository_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "PRIVATE-backups"
            db = Path(tmp) / "PRIVATE-source.db"
            StudyLedgerService(MemoryService(db))
            backup_auto.auto_backup(db, root, password=KEY, drill=True)

            def snapshot():
                return {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in root.iterdir()}

            original = snapshot()
            result = list_recovery_points(str(root), password=KEY.decode())
            self.assertEqual((result["status"], result["verified"]), ("ok", 1))
            point, = result["points"]
            self.assertTrue(point["has_study"])
            self.assertTrue(point["drill_current"])
            self.assertNotIn("PRIVATE", json.dumps(result))
            wrong = list_recovery_points(root, password="PRIVATE-wrong")
            self.assertEqual(wrong["status"], "error")
            self.assertEqual(wrong["points"][0]["issue"], "archive_invalid")
            self.assertEqual(wrong["points"][0]["point_id"], point["point_id"])
            self.assertIsNone(wrong["points"][0]["has_study"])
            self.assertFalse(wrong["points"][0]["drill_current"])
            self.assertEqual(snapshot(), original)
