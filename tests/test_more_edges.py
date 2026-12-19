"""Cleaned extra characterization, CLI honesty, packaging, and bench checks.

Ported uniquely from the finished Origin draft (notes/origin-test_more_edges.py,
notes/origin-bench_record_search_decay.py). Cases already locked in
test_api_edges / test_service_validation / test_batch / test_invariants
are not copied. service.py is not changed.
"""

from __future__ import annotations

import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from layered_memory import Access, DAY, Detail, Draft, MemoryService, __version__
from layered_memory.cli import main, _argv_requests_package_version, _first_subcommand, _looks_like_option


ALL = frozenset({
    "conversation:read", "conversation:write", "conversation:erase",
    "memory:write", "memory:manage_fields", "memory:confirm",
    "memory:read_pinned", "memory:forget", "memory:decay_owner",
    "memory:evidence", "memory:attest",
})

ROOT = Path(__file__).resolve().parents[1]


def _require_posix_bash(case: unittest.TestCase) -> str:
    """Return usable POSIX bash executable; never skips on POSIX hosts."""
    if os.name != "nt":
        return "bash"
    bash_bin = shutil.which("bash")
    if not bash_bin:
        case.skipTest("POSIX bash not on PATH on Windows")
    try:
        probe = subprocess.run(
            [bash_bin, "-c", "true"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except OSError as exc:
        case.skipTest(f"POSIX bash unavailable on Windows: {exc}")
    if probe.returncode != 0:
        case.skipTest("POSIX bash runtime unusable in current Windows environment")
    return bash_bin


class PublicEdges(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.svc = MemoryService(Path(self.temp.name) / "memory.db")
        self.access = Access("u", "s", "p", ALL)
        self.t = 100 * DAY

    def test_admission_score_069_rejected_070_created(self):
        point = self.svc.record_point(
            self.access, "q", "a", source_key="fact", now=self.t
        )
        rejected = self.svc.consolidate(
            self.access, point, Draft("摘要", "fact"), admission_score=0.69, now=self.t
        )
        self.assertEqual(rejected.status, "rejected")
        self.assertIsNone(rejected.memory_id)
        created = self.svc.consolidate(
            self.access, point, Draft("摘要", "fact"), admission_score=0.70, now=self.t
        )
        self.assertEqual(created.status, "created")
        self.assertIsNotNone(created.memory_id)

    def test_unchanged_summary_does_not_clear_observed(self):
        point = self.svc.record_point(self.access, "q", "a", source_key="obs", now=self.t)
        created = self.svc.consolidate(
            self.access,
            point,
            Draft("同一句", "obs", observed_at=self.t - 3),
            admission_score=1,
            now=self.t,
        )
        version = self.svc.correct_summary(
            self.access, created.memory_id, created.version, "同一句", now=self.t + 1
        )
        self.assertEqual(version, created.version)
        with self.svc._transaction() as db:
            observed = db.execute(
                "SELECT observed FROM memories WHERE id = ?", (created.memory_id,)
            ).fetchone()[0]
        self.assertEqual(observed, self.t - 3)

    def test_memory_path_and_bool_score_guards(self):
        with self.assertRaises(ValueError) as ctx:
            MemoryService(":memory:")
        self.assertIn("SQLite file", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            Access("u", "s", "p", {"conversation:write"})
        self.assertIn("frozenset", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            self.svc.consolidate(
                self.access,
                1,
                Draft("x", "x"),
                admission_score=True,
                now=self.t,
            )
        self.assertIn("finite number", str(ctx.exception))


class CliPackagingAndBenchEdges(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "memory.db"
        self.t = 100 * DAY
        self.base = [
            "--db", str(self.path), "--owner", "u", "--session", "s",
            "--project", "p", "--now", str(self.t),
        ]

    def test_unchanged_summary_warning_does_not_claim_null(self):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(self.base + [
                "record", "--question", "q", "--answer", "a",
                "--source-key", "warn", "--summary", "same words",
            ])
        self.assertEqual(code, 0, err.getvalue())
        recorded = json.loads(out.getvalue())
        mid = recorded["admission"]["memory_id"]
        version = recorded["admission"]["version"]
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", str(self.path), "--owner", "u", "--session", "s",
                "--project", "p", "--now", str(self.t + 1),
                "correct-summary", mid, "--version", str(version),
                "--summary", "same words",
            ])
        self.assertEqual(code, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["version"], version)
        self.assertTrue(payload["observed_at_omitted"])
        self.assertIn("leaves observed unchanged", payload["warning"])
        self.assertNotIn("observed=NULL", payload["warning"])

    def test_session_noop_correct_summary_leaves_observed_unchanged(self):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(self.base + [
                "record", "--question", "q", "--answer", "a",
                "--source-key", "sess-warn", "--summary", "same words",
            ])
        self.assertEqual(code, 0, err.getvalue())
        recorded = json.loads(out.getvalue())
        mid = recorded["admission"]["memory_id"]
        version = recorded["admission"]["version"]
        out, err = StringIO(), StringIO()
        with mock.patch(
            "builtins.input",
            side_effect=[
                f"correct-summary {mid} --version {version} --summary 'same words'",
                EOFError(),
            ],
        ):
            with redirect_stdout(out), redirect_stderr(err):
                code = main(self.base + ["session"])
        self.assertEqual(code, 0, err.getvalue())
        # The REPL prints the session banner then JSON.
        text = out.getvalue()
        start = text.find("{")
        self.assertGreaterEqual(start, 0, text)
        payload = json.loads(text[start:])
        self.assertEqual(payload["version"], version)
        self.assertIn("leaves observed unchanged", payload["warning"])
        self.assertNotIn("observed=NULL", payload["warning"])

    def test_bench_script_reports_a_fixed_shape(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "examples" / "bench_record_search_decay.py"), "8"],
            check=True,
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=30,
        )
        body = json.loads(proc.stdout)
        self.assertEqual(body["count"], 8)
        self.assertEqual(body["search_hits"], 8)
        self.assertEqual(body["decay_actions"], 2)
        self.assertEqual(proc.stderr, "")
        for key in ("record_s", "search_s", "decay_s"):
            self.assertIn(key, body)
            self.assertIsInstance(body[key], (int, float))

    def test_package_version_command_and_flags(self):
        expected = f"layered-memory {__version__}\n"
        for args in (["version"], ["-V"], ["--package-version"]):
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(args)
            self.assertEqual(code, 0, (args, err.getvalue()))
            self.assertEqual(out.getvalue(), expected)
            self.assertEqual(err.getvalue(), "")

        env = dict(**{k: v for k, v in __import__("os").environ.items()})
        env["PYTHONPATH"] = str(ROOT / "src")
        for flag in ("version", "-V"):
            proc = subprocess.run(
                [sys.executable, "-m", "layered_memory", flag],
                capture_output=True,
                text=True,
                cwd=str(ROOT),
                env=env,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, expected)

    def test_main_module_runpy_covers_dunder_main(self):
        env_path = str(ROOT / "src")
        # Ensure the local package is importable the same way as other tests.
        if env_path not in sys.path:
            sys.path.insert(0, env_path)
        out, err = StringIO(), StringIO()
        with mock.patch.object(sys, "argv", ["layered_memory", "version"]):
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    runpy.run_module("layered_memory", run_name="__main__")
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("layered-memory", out.getvalue())

    def test_audit_cannot_open_missing_or_directory(self):
        missing = Path(self.temp.name) / "no-such.db"
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", str(missing), "--owner", "u", "--session", "s",
                "audit", "--memory-id", "x",
            ])
        self.assertEqual(code, 2)
        text = err.getvalue()
        self.assertIn("cannot open", text)
        self.assertIn("read-only", text)

        directory = Path(self.temp.name)
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", str(directory), "--owner", "u", "--session", "s",
                "audit", "--memory-id", "x",
            ])
        self.assertEqual(code, 2)
        text = err.getvalue()
        self.assertIn("cannot open", text)
        self.assertIn("read-only", text)

    def test_audit_db_path_with_uri_special_chars(self):
        # NTFS forbids '?' in filenames on Windows; test URI-reserved '#', '%', '&', spaces, and UTF-8 there.
        filename = "mem%20or#y & 猪脚饭.db" if os.name == "nt" else "mem?or#y.db"
        db_path = Path(self.temp.name) / filename
        access = Access("u", "s", "p", ALL)
        svc = MemoryService(db_path)
        point = svc.record_point(access, "q", "a", source_key="uri", now=self.t)
        created = svc.consolidate(
            access, point, Draft("摘要", "uri"), admission_score=1, now=self.t
        )
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([
                "--db", str(db_path), "--owner", "u", "--session", "s",
                "audit", "--memory-id", created.memory_id,
            ])
        self.assertEqual(code, 0, err.getvalue())
        body = json.loads(out.getvalue())
        self.assertTrue(body["raw_owner_audit"])
        self.assertEqual(body["memory"]["memory"]["id"], created.memory_id)


class VersionHelpAndMainTests(unittest.TestCase):
    """version/--help short-circuit, unused parent flags, cli.py __main__."""

    def test_version_help_shows_usage_and_skips_version_print(self):
        for args in (["version", "--help"], ["version", "-h"], ["--help"], ["-h"]):
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    main(args)
            self.assertEqual(ctx.exception.code, 0, args)
            text = (out.getvalue() + err.getvalue()).lower()
            self.assertIn("usage:", text)
            self.assertIn("layered-memory", text)
            self.assertNotIn(f"layered-memory {__version__}".lower(), text)

    def test_version_after_partial_parent_flags(self):
        expected = f"layered-memory {__version__}\n"
        cases = [
            ["--db", "x.db", "version"],
            ["--db=x.db", "version"],
            ["--db", "x.db", "--owner", "u", "version"],
            ["--project", "p", "version"],
            ["--now", "1", "version"],
            ["--db", "x.db", "--owner", "u", "--session", "s", "version"],
        ]
        # Help still wins after unused parent flags.
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                main(["--db", "x.db", "version", "-h"])
        self.assertEqual(ctx.exception.code, 0)
        text = (out.getvalue() + err.getvalue()).lower()
        self.assertIn("usage:", text)
        self.assertNotIn(f"layered-memory {__version__}".lower(), text)
        # --perm consumes the following token; "version" is the value, not the command.
        self.assertIsNone(_first_subcommand(["--perm", "version"]))
        self.assertFalse(_argv_requests_package_version(["--perm", "version"]))
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                main(["--perm", "version"])
        self.assertEqual(ctx.exception.code, 2)
        # Parent flags without a version subcommand still fail.
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                main(["--db", "x.db"])
        self.assertEqual(ctx.exception.code, 2)
        for args in cases:
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(args)
            self.assertEqual(code, 0, (args, err.getvalue()))
            self.assertEqual(out.getvalue(), expected, args)
            self.assertEqual(err.getvalue(), "")


    def test_first_subcommand_and_version_detection_helpers(self):
        self.assertEqual(_first_subcommand(["--", "version"]), "version")
        self.assertIsNone(_first_subcommand(["--"]))
        self.assertIsNone(_first_subcommand(["--oops", "version"]))
        self.assertEqual(_first_subcommand(["-V", "version"]), "version")
        self.assertEqual(_first_subcommand(["--package-version", "version"]), "version")
        self.assertIsNone(_first_subcommand(["--db", "x.db"]))
        self.assertIsNone(_first_subcommand(["--db"]))
        self.assertIsNone(_first_subcommand([]))
        self.assertIsNone(_first_subcommand(["--db", "--owner", "version"]))
        self.assertIsNone(_first_subcommand(["--package-version=1"]))
        self.assertIsNone(_first_subcommand(["--db", "--", "version"]))
        self.assertIsNone(_first_subcommand(["--db", "--oops", "version"]))
        self.assertIsNone(_first_subcommand(["--help=true", "version"]))
        self.assertIsNone(_first_subcommand(["--db=", "version"]))
        self.assertEqual(_first_subcommand(["--help", "version"]), "version")
        self.assertEqual(_first_subcommand(["-h", "version"]), "version")
        self.assertEqual(_first_subcommand(["--now", "-1", "version"]), "version")
        self.assertEqual(_first_subcommand(["--now=-1", "version"]), "version")
        self.assertTrue(_argv_requests_package_version(["--", "version"]))
        self.assertFalse(_argv_requests_package_version(["--oops", "version"]))
        self.assertFalse(_argv_requests_package_version(["--package-version=1"]))
        self.assertFalse(_argv_requests_package_version(["--package-version=false"]))
        self.assertFalse(_argv_requests_package_version(["--help=true"]))
        self.assertFalse(_argv_requests_package_version(["--db", "x.db"]))
        self.assertFalse(_argv_requests_package_version(["--db", "--owner", "version"]))
        self.assertFalse(_argv_requests_package_version(["record", "--package-version"]))
        self.assertTrue(_argv_requests_package_version(["-V"]))
        self.assertTrue(_argv_requests_package_version(["--package-version"]))
        self.assertTrue(_argv_requests_package_version(["--now", "-1", "version"]))
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--", "version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue(), f"layered-memory {__version__}\n")

    def test_version_short_circuit_rejects_unknown_and_malformed(self):
        expected = f"layered-memory {__version__}\n"
        # Happy paths still work, including a negative --now value.
        for args in (
            ["--now", "-1", "version"],
            ["--now=-1", "version"],
            ["-V"],
            ["--package-version"],
        ):
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(args)
            self.assertEqual(code, 0, (args, err.getvalue()))
            self.assertEqual(out.getvalue(), expected, args)
            self.assertEqual(err.getvalue(), "")

        # Unknown / typo flags, explicit store_true values, missing value
        # tokens, and a version flag after another subcommand must not
        # silently print the package version.
        rejects = [
            ["--oops", "version"],
            ["--bogus", "version"],
            ["--package-version=1"],
            ["--package-version=false"],
            ["--db", "--owner", "version"],
            ["--db", "--owner", "u", "version"],
            ["record", "--package-version"],
            ["record", "--summary", "--package-version"],
        ]
        for args in rejects:
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    main(args)
            self.assertEqual(ctx.exception.code, 2, args)
            text = (out.getvalue() + err.getvalue()).lower()
            self.assertNotIn(f"layered-memory {__version__}".lower(), text, args)

    def test_package_version_matches_pyproject(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        in_project = False
        found = None
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                in_project = stripped == "[project]"
                continue
            if in_project and stripped.startswith("version"):
                _, _, raw = stripped.partition("=")
                found = raw.strip().strip('"').strip("'")
                break
        self.assertEqual(found, __version__)

    def test_cli_module_dunder_main(self):
        path = ROOT / "src" / "layered_memory" / "cli.py"
        out, err = StringIO(), StringIO()
        with mock.patch.object(sys, "argv", [str(path), "version"]):
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    runpy.run_path(str(path), run_name="__main__")
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue(), f"layered-memory {__version__}\n")

    def test_version_rejects_trailing_tokens(self):
        expected = f"layered-memory {__version__}\n"
        for args in (
            ["version"],
            ["-V"],
            ["--package-version"],
            ["-V", "version"],
            ["--db", "x.db", "version"],
        ):
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(args)
            self.assertEqual(code, 0, (args, err.getvalue()))
            self.assertEqual(out.getvalue(), expected, args)
            self.assertEqual(err.getvalue(), "")

        rejects = [
            ["version", "--oops"],
            ["version", "extra"],
            ["--db", "x.db", "version", "extra"],
            ["-V", "extra"],
            ["-V", "--oops"],
            ["--package-version", "extra"],
            ["--", "version", "extra"],
        ]
        for args in rejects:
            self.assertFalse(_argv_requests_package_version(args), args)
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    main(args)
            self.assertEqual(ctx.exception.code, 2, args)
            text = (out.getvalue() + err.getvalue()).lower()
            self.assertNotIn(f"layered-memory {__version__}".lower(), text, args)

        self.assertTrue(_argv_requests_package_version(["version"]))
        self.assertTrue(_argv_requests_package_version(["-V", "version"]))
        self.assertEqual(_first_subcommand(["version", "--oops"]), "version")
        self.assertEqual(_first_subcommand(["version", "extra"]), "version")

    def test_now_value_heuristic_matches_argparse(self):
        expected = f"layered-memory {__version__}\n"
        accepts = [
            ["--now", "-1", "version"],
            ["--now", "-0.5", "version"],
            ["--now", "-.5", "version"],
            ["--now=-0.5", "version"],
            ["--now=-1e5", "version"],
            ["--now", "1e5", "version"],
        ]
        for args in accepts:
            self.assertTrue(_argv_requests_package_version(args), args)
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(args)
            self.assertEqual(code, 0, (args, err.getvalue()))
            self.assertEqual(out.getvalue(), expected, args)
            self.assertEqual(err.getvalue(), "")

        rejects = [
            ["--now", "-1x", "version"],
            ["--now", "-1e5", "version"],
            ["--now=-1x", "version"],
            ["--now", "abc", "version"],
        ]
        for args in rejects:
            self.assertFalse(_argv_requests_package_version(args), args)
            self.assertIsNone(_first_subcommand(args), args)
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    main(args)
            self.assertEqual(ctx.exception.code, 2, args)
            text = (out.getvalue() + err.getvalue()).lower()
            self.assertNotIn(f"layered-memory {__version__}".lower(), text, args)

        self.assertFalse(_looks_like_option("-1"))
        self.assertFalse(_looks_like_option("-0.5"))
        self.assertFalse(_looks_like_option("-.5"))
        self.assertTrue(_looks_like_option("-1x"))
        self.assertTrue(_looks_like_option("-1e5"))
        self.assertTrue(_looks_like_option("--now"))

    def test_packaging_script_refuses_unsafe_scratch_dirs(self):
        bash_bin = _require_posix_bash(self)
        script = ROOT / "scripts" / "check_packaging.sh"
        canary = Path(tempfile.mkdtemp(prefix="lm-packaging-canary-"))
        keep = canary / "keep-me"
        keep.write_text("safe", encoding="utf-8")
        try:
            cases = [
                {"WHEEL_DIR": str(canary)},
                {"WHEEL_DIR": "/tmp"},
                {"WHEEL_DIR": str(ROOT)},
                {"VENV_DIR": str(canary)},
            ]
            for extra in cases:
                env = os.environ.copy()
                env.update(extra)
                proc = subprocess.run(
                    [bash_bin, str(script)],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(proc.returncode, 0, (extra, proc.stdout, proc.stderr))
                self.assertTrue(keep.exists(), extra)
                err = (proc.stdout + proc.stderr).lower()
                self.assertIn("refusing to rm -rf", err, (extra, proc.stdout, proc.stderr))
        finally:
            shutil.rmtree(canary, ignore_errors=True)

    def test_version_flag_trailing_double_dash_falls_through(self):
        expected = f"layered-memory {__version__}\n"
        # -V -- / --package-version -- are leftover input; argparse exits 2.
        for args in (["-V", "--"], ["--package-version", "--"]):
            self.assertFalse(_argv_requests_package_version(args), args)
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    main(args)
            self.assertEqual(ctx.exception.code, 2, args)
            text = (out.getvalue() + err.getvalue()).lower()
            self.assertNotIn(f"layered-memory {__version__}".lower(), text, args)

        # version -- also skips the short-circuit; argparse exits 2
        # because the required parent flags are not provided.
        self.assertFalse(_argv_requests_package_version(["version", "--"]))
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                main(["version", "--"])
        self.assertEqual(ctx.exception.code, 2)
        text = (out.getvalue() + err.getvalue()).lower()
        self.assertNotIn(f"layered-memory {__version__}".lower(), text)

        # -V -- version still short-circuits (bare -- then the subcommand).
        self.assertTrue(_argv_requests_package_version(["-V", "--", "version"]))
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["-V", "--", "version"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(out.getvalue(), expected)

    def test_open_details_attached_token_allows_leading_dash(self):
        db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db.close()
        try:
            base = ["--db", db.name, "--owner", "u", "--session", "s"]
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    main(base + ["open-details", "--token", "-not-a-ticket", "--field", "note"])
            self.assertEqual(ctx.exception.code, 2)
            text = (out.getvalue() + err.getvalue()).lower()
            self.assertIn("expected one argument", text)

            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(base + ["open-details", "--token=-not-a-ticket", "--field", "note"])
            self.assertEqual(code, 1, err.getvalue())
            self.assertNotIn("expected one argument", (out.getvalue() + err.getvalue()).lower())
            self.assertIsNone(json.loads(out.getvalue())["values"])
        finally:
            os.unlink(db.name)

    def test_packaging_guard_realpath_and_tmpdir_tree_branches(self):
        bash_bin = _require_posix_bash(self)
        script_src = (ROOT / "scripts" / "check_packaging.sh").read_text(encoding="utf-8")
        tmp = Path(tempfile.mkdtemp(prefix="lm-packaging-tree-"))
        try:
            def run_guard(script_path, extra, cwd):
                env = os.environ.copy()
                env.update(extra)
                return subprocess.run(
                    [bash_bin, str(script_path)],
                    cwd=str(cwd),
                    env=env,
                    capture_output=True,
                    text=True,
                )

            # Ancestor-of-root: fake project lives under a lm-wheel-* parent
            # that is itself under TMPDIR, so the /tmp-prefix rule does not
            # mask the project-parent branch.
            parent = tmp / "lm-wheel-parent"
            proj = parent / "lm-wheel-proj"
            (proj / "scripts").mkdir(parents=True)
            script = proj / "scripts" / "check_packaging.sh"
            script.write_text(script_src, encoding="utf-8")
            script.chmod(0o755)
            keep_parent = parent / "keep-parent"
            keep_parent.write_text("safe", encoding="utf-8")
            proc = run_guard(script, {"TMPDIR": str(tmp), "WHEEL_DIR": str(parent)}, proj)
            self.assertNotEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            self.assertTrue(keep_parent.exists())
            err = (proc.stdout + proc.stderr).lower()
            self.assertIn("refusing to rm -rf", err)
            self.assertIn("project root or a parent", err)

            # Inside-project-tree: lm-wheel-* lives inside the fake project,
            # which is under TMPDIR.
            inside = proj / "lm-wheel-inside"
            inside.mkdir()
            keep_inside = inside / "keep-inside"
            keep_inside.write_text("safe", encoding="utf-8")
            proc = run_guard(script, {"TMPDIR": str(tmp), "WHEEL_DIR": str(inside)}, proj)
            self.assertNotEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            self.assertTrue(keep_inside.exists())
            err = (proc.stdout + proc.stderr).lower()
            self.assertIn("refusing to rm -rf", err)
            self.assertIn("inside the project tree", err)

            # Symlink + trailing slash: raw path is under TMPDIR and named
            # lm-wheel-*, but realpath lands on the fake project root.
            # The validated path must be used; keep-me must survive even
            # if the raw value ends with a slash.
            target = proj
            keep_link = target / "keep-link"
            keep_link.write_text("safe", encoding="utf-8")
            link = tmp / "lm-wheel-evil"
            link.symlink_to(target)
            proc = run_guard(
                script,
                {"TMPDIR": str(tmp), "WHEEL_DIR": str(link) + "/"},
                proj,
            )
            self.assertNotEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            self.assertTrue(keep_link.exists())
            self.assertTrue(link.is_symlink())
            err = (proc.stdout + proc.stderr).lower()
            self.assertIn("refusing to rm -rf", err)
            self.assertIn("project root or a parent", err)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)



class PackageMarkerTests(unittest.TestCase):
    def test_py_typed_marker_shipped(self):
        import layered_memory
        from pathlib import Path
        typed = Path(layered_memory.__file__).with_name("py.typed")
        self.assertTrue(typed.is_file(), typed)
        self.assertEqual(typed.read_text(encoding="utf-8"), "")

    def test_baseline_hash_pins_match_tree(self):
        import hashlib
        import re
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        text = (root / "scripts" / "baseline_hashes.sh").read_text(encoding="utf-8")
        up = re.search(r'UPSTREAM_SHA="([0-9a-f]{64})"', text).group(1)
        svc = re.search(r'SERVICE_SHA="([0-9a-f]{64})"', text).group(1)
        def sha(path: Path) -> str:
            return hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(sha(root / "upstream" / "layered_memory.py"), up)
        self.assertEqual(sha(root / "src" / "layered_memory" / "service.py"), svc)


if __name__ == "__main__":
    unittest.main()
