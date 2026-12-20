"""Smoke: python -m layered_memory reaches cli main."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class MainModuleTests(unittest.TestCase):
    def test_module_help_exits_zero_or_two(self):
        # argparse may exit 0 on --help or 2 if required args missing without help.
        env = os.environ.copy()
        existing = env.get("PYTHONPATH", "")
        src_dir = str(ROOT / "src")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir
        proc = subprocess.run(
            [sys.executable, "-m", "layered_memory", "--help"],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("layered-memory", proc.stdout.lower() + proc.stderr.lower())


if __name__ == "__main__":
    unittest.main()
