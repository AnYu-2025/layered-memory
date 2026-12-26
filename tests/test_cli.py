import json
import tempfile
import unittest
from io import StringIO
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest import mock

from layered_memory.cli import main


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / "memory.db")
        self.base = ["--db", self.db, "--owner", "u", "--session", "s", "--project", "p"]
        self.now = 100 * 86400

    def run_cli(self, args, *, expect=0, now=None):
        prefix = list(self.base)
        if now is not None:
            prefix.extend(["--now", str(now)])
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(prefix + args)
        self.assertEqual(code, expect, err.getvalue() or out.getvalue())
        text = out.getvalue()
        return json.loads(text) if text.strip() else None

    def run_cli_at(self, now, args, *, expect=0):
        return self.run_cli(args, expect=expect, now=now)

    def test_record_search_confirm_permanent_read_forget_and_decay(self):
        recorded = self.run_cli([
            "record",
            "--question", "meal",
            "--answer", "猪脚饭",
            "--source-key", "meal",
            "--summary", "猪脚饭",
            "--field", "address=新港西路",
        ])
        mid = recorded["admission"]["memory_id"]
        version = recorded["admission"]["version"]
        found = self.run_cli(["search", "猪脚饭"])
        self.assertEqual(found["hits"][0]["memory_id"], mid)
        confirmed = self.run_cli([
            "confirm", mid, "--version", str(version),
            "--field", "address", "--fields-only",
        ])
        self.assertEqual(confirmed["version"], version + 1)
        values = self.run_cli([
            "permanent-read", mid,
            "--version", str(confirmed["version"]),
            "--field", "address",
        ])
        self.assertEqual(values["values"], {"address": "新港西路"})
        forgotten = self.run_cli(["forget", mid])
        self.assertTrue(forgotten["forgotten"])
        self.assertEqual(self.run_cli(["search", "猪脚饭"])["hits"], [])
        self.assertEqual(self.run_cli(["decay"])["actions"], [])

    def test_catalog_open_details_attest_adopt_and_erase(self):
        now = self.now
        a = self.run_cli_at(now, [
            "record",
            "--question", "a",
            "--answer", "地址甲",
            "--source-key", "a",
            "--summary", "地址甲",
            "--field", "note=alpha",
        ])
        mid = a["admission"]["memory_id"]
        version = a["admission"]["version"]
        b = self.run_cli_at(now, [
            "record",
            "--question", "b",
            "--answer", "地址乙",
            "--source-key", "b",
        ])
        point_b = b["point_id"]

        catalog = self.run_cli_at(now, [
            "catalog", mid, "--version", str(version), "--query", "地址甲",
        ])
        token = catalog["token"]
        self.assertTrue(token)
        stale = self.run_cli_at(
            now, ["open-details", f"--token={token}", "--field", "note"], expect=1
        )
        self.assertIsNone(stale["values"])
        opened = self.run_cli_at(now, [
            "read-fields", mid, "--version", str(version),
            "--field", "note", "--query", "地址甲",
        ])
        self.assertEqual(opened["values"], {"note": "alpha"})
        self.assertTrue(opened["token"])

        attested = self.run_cli_at(now, [
            "attest", mid,
            "--version", str(version),
            "--evidence-key", "tracker-1",
            "--observed-at", str(now),
        ])
        self.assertTrue(attested["attested"])
        again = self.run_cli_at(now, [
            "attest", mid,
            "--version", str(version),
            "--evidence-key", "tracker-1",
            "--observed-at", str(now),
        ], expect=1)
        self.assertFalse(again["attested"])

        adopted = self.run_cli_at(now, [
            "adopt", mid,
            "--version", str(version),
            "--point-id", str(point_b),
        ])
        self.assertTrue(adopted["adopted"])

        erased = self.run_cli_at(now, ["erase-point", str(point_b)])
        self.assertTrue(erased["erased"])
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(self.base + [
                "--now", str(now),
                "record", "--question", "b", "--answer", "地址乙",
                "--source-key", "b",
            ])
        self.assertEqual(code, 2)
        self.assertIn("forgotten source", err.getvalue())

    def test_classify_append_and_audit(self):
        now = self.now
        created = self.run_cli_at(now, [
            "record",
            "--question", "shop",
            "--answer", "面馆",
            "--source-key", "shop",
            "--summary", "面馆",
            "--field", "addr=road",
        ])
        mid = created["admission"]["memory_id"]
        version = created["admission"]["version"]
        point_id = created["point_id"]

        classified = self.run_cli_at(now, [
            "classify", mid, "--version", str(version),
            "--field", "addr=road",
            "--field", "phone=123",
        ])
        self.assertEqual(
            classified["classification"],
            {"addr": "unchanged", "phone": "new"},
        )

        appended = self.run_cli_at(now, [
            "append", mid, "--version", str(version),
            "--field", "phone=123",
        ])
        self.assertEqual(appended["version"], version + 1)

        conflict = self.run_cli_at(now, [
            "classify", mid, "--version", str(appended["version"]),
            "--field", "addr=other-road",
        ])
        self.assertEqual(conflict["classification"], {"addr": "conflict"})

        self.run_cli_at(now, [
            "attest", mid,
            "--version", str(appended["version"]),
            "--evidence-key", "ev-shop",
            "--observed-at", str(now),
        ])

        audit = self.run_cli_at(now, [
            "audit", "--memory-id", mid, "--point-id", str(point_id),
        ])
        self.assertTrue(audit["raw_owner_audit"])
        self.assertEqual(audit["memory"]["memory"]["id"], mid)
        keys = {f["key"] for f in audit["memory"]["fields"]}
        self.assertEqual(keys, {"addr", "phone"})
        self.assertEqual(len(audit["memory"]["attestations"]), 1)
        self.assertIsNone(audit["point"]["tombstone"])
        self.assertEqual(audit["point"]["membership_memory_id"], mid)

        # Audit does not mutate: second audit still one attestation, same version.
        again = self.run_cli_at(now, ["audit", "--memory-id", mid])
        self.assertEqual(again["memory"]["memory"]["version"], appended["version"])
        self.assertEqual(len(again["memory"]["attestations"]), 1)

    def test_session_catalog_then_open_in_one_process(self):
        now = self.now
        created = self.run_cli_at(now, [
            "record",
            "--question", "a",
            "--answer", "地址甲",
            "--source-key", "sess-a",
            "--summary", "地址甲",
            "--field", "note=alpha",
        ])
        mid = created["admission"]["memory_id"]
        version = created["admission"]["version"]

        script = "\n".join([
            f"catalog {mid} --version {version} --query 地址甲",
            "open --field note",
            "quit",
            "",
        ])
        out, err = StringIO(), StringIO()
        with mock.patch("builtins.input", side_effect=script.splitlines()):
            with redirect_stdout(out), redirect_stderr(err):
                code = main(self.base + ["--now", str(now), "session"])
        self.assertEqual(code, 0, err.getvalue())
        text = out.getvalue()
        self.assertIn('"note": "alpha"', text)
        self.assertIn("layered-memory session", text)

    def test_missing_permission_is_reported(self):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", self.db, "--owner", "u", "--session", "s",
                "--perm", "conversation:read",
                "record", "--question", "q", "--answer", "a",
                "--source-key", "k",
            ])
        self.assertEqual(code, 2)
        self.assertIn("conversation:write is required", err.getvalue())

    def test_invalid_field_flag_is_reported(self):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(self.base + [
                "record", "--question", "q", "--answer", "a",
                "--source-key", "k", "--summary", "s",
                "--field", "no-equals-sign",
            ])
        self.assertEqual(code, 2)
        self.assertIn("key=value", err.getvalue())

    def test_audit_is_owner_level_raw_and_ignores_perm_flags(self):
        now = self.now
        created = self.run_cli_at(now, [
            "record", "--question", "q", "--answer", "a",
            "--source-key", "raw-a", "--summary", "raw summary",
            "--field", "x=1",
        ])
        mid = created["admission"]["memory_id"]
        # Only conversation:read — still allowed to audit as owner-level raw tool.
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", self.db, "--owner", "u", "--session", "s", "--project", "p",
                "--now", str(now),
                "--perm", "conversation:read",
                "audit", "--memory-id", mid,
            ])
        self.assertEqual(code, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["raw_owner_audit"])
        self.assertEqual(payload["memory"]["memory"]["id"], mid)



    def test_correct_detail_and_correct_summary_permission_and_observed(self):
        now = self.now
        from layered_memory import Access, Detail, Draft, MemoryService

        svc = MemoryService(self.db)
        access = Access("u", "s", "p", frozenset({
            "conversation:read", "conversation:write", "conversation:erase",
            "memory:write", "memory:manage_fields", "memory:confirm",
            "memory:read_pinned", "memory:forget", "memory:decay_owner",
            "memory:evidence", "memory:attest",
        }))
        point = svc.record_point(
            access, "g2", "secret headline", source_key="g2", now=now
        )
        adm = svc.consolidate(
            access,
            point,
            Draft(
                "secret headline",
                "g2",
                permission="memory:confirm",
                details=(Detail("note", "note", "alpha"),),
                observed_at=now - 10,
            ),
            admission_score=1,
            now=now,
        )
        mid, version = adm.memory_id, adm.version
        with svc._transaction() as db:
            observed = db.execute(
                "SELECT observed FROM memories WHERE id = ?", (mid,)
            ).fetchone()[0]
        self.assertEqual(observed, now - 10)

        # Writer without the summary permission is denied.
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", self.db, "--owner", "u", "--session", "s", "--project", "p",
                "--now", str(now),
                "--perm", "memory:write",
                "correct-summary", mid, "--version", str(version),
                "--summary", "rewritten headline",
            ])
        self.assertEqual(code, 1, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertIsNone(payload["version"])
        with svc._transaction() as db:
            row = dict(db.execute(
                "SELECT summary, observed, summary_revision FROM memories WHERE id = ?",
                (mid,),
            ).fetchone())
        self.assertEqual(row["summary"], "secret headline")
        self.assertEqual(row["observed"], now - 10)
        self.assertEqual(row["summary_revision"], 1)

        # Holding the summary permission + omit observed_at preserves observed.
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", self.db, "--owner", "u", "--session", "s", "--project", "p",
                "--now", str(now),
                "--perm", "memory:write", "--perm", "memory:confirm",
                "correct-summary", mid, "--version", str(version),
                "--summary", "rewritten headline",
            ])
        self.assertEqual(code, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["version"], version + 1)
        self.assertTrue(payload["observed_at_omitted"])
        self.assertIn("preserves existing observed", payload["warning"])
        self.assertNotIn("observed=NULL", payload["warning"])
        with svc._transaction() as db:
            row = dict(db.execute(
                "SELECT summary, observed, summary_revision FROM memories WHERE id = ?",
                (mid,),
            ).fetchone())
        self.assertEqual(row["summary"], "rewritten headline")
        self.assertEqual(row["observed"], now - 10)
        self.assertEqual(row["summary_revision"], 2)

        # Passing --observed-at replaces the observation time.
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", self.db, "--owner", "u", "--session", "s", "--project", "p",
                "--now", str(now + 1),
                "--perm", "memory:write", "--perm", "memory:confirm",
                "correct-summary", mid, "--version", str(payload["version"]),
                "--summary", "rewritten again",
                "--observed-at", str(now),
            ])
        self.assertEqual(code, 0, err.getvalue())
        payload2 = json.loads(out.getvalue())
        self.assertFalse(payload2["observed_at_omitted"])
        self.assertNotIn("warning", payload2)
        with svc._transaction() as db:
            row = dict(db.execute(
                "SELECT summary, observed FROM memories WHERE id = ?",
                (mid,),
            ).fetchone())
        self.assertEqual(row["summary"], "rewritten again")
        self.assertEqual(row["observed"], now)

        detailed = self.run_cli_at(now + 1, [
            "correct-detail", mid,
            "--version", str(payload2["version"]),
            "--key", "note",
            "--value", "beta",
        ])
        self.assertEqual(detailed["version"], payload2["version"] + 1)
        opened = self.run_cli_at(now + 1, [
            "read-fields", mid, "--version", str(detailed["version"]),
            "--field", "note",
        ])
        self.assertEqual(opened["values"], {"note": "beta"})

    def test_print_falls_back_to_utf8_buffer_on_unicode_encode_error(self):
        from io import BytesIO
        from layered_memory.cli import _print

        class _AsciiConsole:
            def __init__(self):
                self.buffer = BytesIO()

            def write(self, text: str) -> int:
                text.encode("ascii")
                self.buffer.write(text.encode("ascii"))
                return len(text)

        fake = _AsciiConsole()
        with redirect_stdout(fake):  # type: ignore[type-var]
            _print({"msg": "中文兼容测试"})
        decoded = fake.buffer.getvalue().decode("utf-8")
        self.assertEqual(json.loads(decoded), {"msg": "中文兼容测试"})
