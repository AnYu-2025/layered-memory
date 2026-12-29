# SPDX-License-Identifier: MIT
"""Cross-platform tests for scripts/verify_all.py scratch guard and repo gates."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _load_verify_module():
    spec = importlib.util.spec_from_file_location("verify_all", ROOT / "scripts" / "verify_all.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class VerifyAllGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-test-verify-")
        self.addCleanup(self.temp.cleanup)

    def test_verify_all_scratch_guard_rejects_unsafe_paths(self) -> None:
        verify_mod = _load_verify_module()
        tmp = Path(self.temp.name)
        fake_parent = tmp / "lm-wheel-parent"
        fake_proj = fake_parent / "lm-wheel-proj"
        fake_inside = fake_proj / "lm-wheel-inside"
        fake_inside.mkdir(parents=True)

        ok_dir = verify_mod.assert_safe_scratch_dir(
            "WHEEL_DIR", tmp / "lm-wheel-valid", root=fake_proj, temp_root=tmp
        )
        self.assertEqual(ok_dir.name, "lm-wheel-valid")

        with self.assertRaisesRegex(ValueError, "refusing to rm -rf"):
            verify_mod.assert_safe_scratch_dir("WHEEL_DIR", tmp, root=fake_proj, temp_root=tmp)

        with self.assertRaisesRegex(ValueError, "basename must be lm-wheel"):
            verify_mod.assert_safe_scratch_dir("WHEEL_DIR", tmp / "wrong-name", root=fake_proj, temp_root=tmp)

        with self.assertRaisesRegex(ValueError, "project root or a parent"):
            verify_mod.assert_safe_scratch_dir("WHEEL_DIR", fake_parent, root=fake_proj, temp_root=tmp)

        with self.assertRaisesRegex(ValueError, "inside the project tree"):
            verify_mod.assert_safe_scratch_dir("WHEEL_DIR", fake_inside, root=fake_proj, temp_root=tmp)

    def test_unittest_annotations_identify_failure_without_subtest_values(self):
        verify_mod = _load_verify_module()
        output = ("=" * 70 + "\nFAIL: test_switch (test_backup.Case.test_switch) (file='PRIVATE')\n"
                  '  File "C:\\PRIVATE\\tests\\test_backup.py", line 142, in test_switch\n'
                  '  File "/private/tests/test_backup.py", line 43, in common_check\n'
                  "AssertionError: PRIVATE\n" + "=" * 70 + "\nERROR: test_save (test_api.Case.test_save)\n"
                  '  File "/private/tests/test_api.py", line 12, in test_save\n')
        with redirect_stdout(StringIO()) as stream:
            verify_mod._annotate_test_failures(output)
        self.assertEqual(stream.getvalue().splitlines(), [
            "::error file=tests/test_backup.py,line=142::FAIL test_backup.Case.test_switch",
            "::error file=tests/test_api.py,line=12::ERROR test_api.Case.test_save",
        ])

    def test_parallel_test_runner_matches_serial_and_reports_failures(self) -> None:
        import subprocess
        import sys

        runner = ROOT / "scripts" / "run_tests_parallel.py"
        tmp = Path(self.temp.name)
        tests_dir = tmp / "tests"
        tests_dir.mkdir(parents=True)
        (tests_dir / "test_pass_a.py").write_text(
            "import unittest\nclass A(unittest.TestCase):\n    def test_ok(self): self.assertEqual(1, 1)\n",
            encoding="utf-8",
        )
        (tests_dir / "test_pass_b.py").write_text(
            "import unittest\nclass B(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        for jobs in ("1", "2"):
            proc = subprocess.run(
                [sys.executable, str(runner), "--tests-dir", str(tests_dir), "--pattern", "test_pass_*.py", "--jobs", jobs],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Ran 2 tests in ", proc.stderr)

        (tests_dir / "test_fail_c.py").write_text(
            "import unittest\nclass C(unittest.TestCase):\n    def test_bad(self): self.assertEqual(1, 2)\n",
            encoding="utf-8",
        )
        proc_fail = subprocess.run(
            [sys.executable, str(runner), "--tests-dir", str(tests_dir), "--jobs", "2"],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc_fail.returncode, 1)
        self.assertIn("Ran 3 tests in ", proc_fail.stderr)
        self.assertIn("FAIL: test_bad", proc_fail.stderr)

    def test_verify_all_resolve_jobs_handles_auto_and_override(self) -> None:
        import os
        from unittest import mock

        verify_mod = _load_verify_module()
        self.assertEqual(verify_mod._resolve_test_jobs(1), 1)
        self.assertEqual(verify_mod._resolve_test_jobs(3), 3)
        with mock.patch.dict(os.environ, {"LM_TEST_JOBS": "2"}, clear=False):
            self.assertEqual(verify_mod._resolve_test_jobs(0), 2)
        with mock.patch.dict(os.environ, {"LM_TEST_JOBS": "bad"}, clear=False):
            with self.assertRaises(ValueError):
                verify_mod._resolve_test_jobs(0)
        with self.assertRaises(ValueError):
            verify_mod._resolve_test_jobs(-1)

    def test_verify_all_gates_pass_on_current_tree(self) -> None:
        verify_mod = _load_verify_module()
        verify_mod.check_baseline_hashes(ROOT, verify_service_sha=True)
        verify_mod.check_spdx_headers(ROOT)
        self.assertEqual(verify_mod.check_version_sync(ROOT), "0.4.2")
        self.assertGreaterEqual(verify_mod.check_doc_counts(ROOT), 147)
        verify_mod.check_secret_hygiene(ROOT)


if __name__ == "__main__":
    unittest.main()
