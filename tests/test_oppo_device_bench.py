# SPDX-License-Identifier: MIT
"""Unit tests for scripts/oppo_device_bench.py parsers and host reference mode."""

from __future__ import annotations

import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "oppo_device_bench.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("oppo_device_bench", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class OppoDeviceBenchTests(unittest.TestCase):
    def test_parse_getprop_meminfo_am_start_and_ready_port(self) -> None:
        mod = _load_module()
        props = "\n".join([
            "[ro.product.manufacturer]: [OPPO]",
            "[ro.product.model]: [PKB110]",
            "[ro.oplus.market.name]: [OPPO Find X8]",
            "[ro.soc.model]: [MT6991]",
            "[ro.build.version.release]: [15]",
            "[ro.build.version.oplusrom]: [V15.0.0]",
        ])
        meta = mod.parse_getprop_output(props)
        self.assertEqual(meta["model"], "OPPO Find X8")
        self.assertEqual(meta["soc"], "MT6991")
        self.assertEqual(meta["os"], "Android 15 / ColorOS V15.0.0")
        self.assertEqual(mod.parse_meminfo_kb("MemTotal:       15728640 kB\nMemFree: 100 kB\n"), 15728640)
        timing = mod.parse_am_start_timing("Status: ok\nTotalTime: 642\nWaitTime: 658\n")
        self.assertEqual(timing, {"total_time_ms": 642, "wait_time_ms": 658})
        log_line = "I/python.stdout: LM_STANDALONE ready schema_version=4 url=http://127.0.0.1:43219 db=/data/db"
        self.assertEqual(mod.parse_lm_ready_port(log_line), 43219)

    def test_format_oppo_bench_markdown_marks_pending_without_faking(self) -> None:
        mod = _load_module()
        md = mod.format_oppo_bench_markdown({
            "execution_target": "android_device",
            "honesty_notice": "REAL ANDROID DEVICE MEASUREMENT",
            "device_meta": {"model": "OPPO Find X8", "soc": "MT6991", "os": "Android 15", "ram": "15.0 GiB"},
            "sizes": {"apk_bytes": 38377881, "primary_db_bytes": 40960, "sidecar_db_bytes": 32768},
            "cold_start": {
                "runs": 5,
                "total_time_p50_ms": 620.0,
                "total_time_p95_ms": 710.0,
                "python_ready_p50_ms": 1850.0,
                "python_ready_p95_ms": 2050.0,
            },
            "scale_benchmark": None,
        })
        self.assertIn("OPPO Find X8", md)
        self.assertIn("38377881", md)
        self.assertIn("待实测", md)

    def test_host_baseline_cli_explicitly_labeled(self) -> None:
        import tempfile

        mod = _load_module()
        with tempfile.TemporaryDirectory(prefix="lm-oppo-host-") as tmp:
            json_out = Path(tmp) / "ref.json"
            md_out = Path(tmp) / "ref.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mod.main([
                    "--mode", "host-baseline",
                    "--counts", "10",
                    "--json-out", str(json_out),
                    "--markdown-out", str(md_out),
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["execution_target"], "host_pc_reference")
            self.assertIn("NOT on an OPPO/Android phone", payload["honesty_notice"])
            self.assertIn("host_pc_reference", md_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
