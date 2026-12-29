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

    def test_summarize_device_meta_for_api_caps_14_oppo_keys_within_server_limit(self) -> None:
        from unittest import mock

        mod = _load_module()
        full_props = "\n".join([
            "[ro.product.manufacturer]: [OPPO]",
            "[ro.product.model]: [PKB110]",
            "[ro.product.marketname]: [Find X8]",
            "[ro.oplus.market.name]: [OPPO Find X8]",
            "[ro.board.platform]: [mt6991]",
            "[ro.soc.model]: [MT6991]",
            "[ro.build.version.release]: [15]",
            "[ro.build.version.sdk]: [35]",
            "[ro.build.version.oplusrom]: [V15.0.0]",
            "[ro.build.display.id]: [PKB110_15.0.0.100]",
        ])
        full_meta = mod.parse_getprop_output(full_props)
        full_meta["ram"] = "15.0 GiB"
        self.assertEqual(len(full_meta), 14)

        summary = mod.summarize_device_meta_for_api(full_meta)
        self.assertLessEqual(len(summary), 12)
        for key in ("model", "soc", "os", "ram", "ro.product.manufacturer", "ro.build.version.sdk"):
            self.assertIn(key, summary)

        adb_calls: list[list[str]] = []
        captured: dict[str, bytes] = {}

        def fake_run_adb(_adb: str, args: list[str], **_kwargs: object) -> str:
            adb_calls.append(args)
            if args[:2] == ["forward", "tcp:0"]:
                return "54321\n"
            return ""

        class FakeResp:
            def __enter__(self) -> "FakeResp":
                return self

            def __exit__(self, *_exc: object) -> None:
                return None

            def read(self) -> bytes:
                return json.dumps({"ok": True, "result": {"report": {"results": []}}}).encode("utf-8")

        def fake_urlopen(req: object, timeout: float = 0.0) -> FakeResp:
            del timeout
            captured["data"] = getattr(req, "data")
            return FakeResp()

        with mock.patch.object(mod, "_run_adb", side_effect=fake_run_adb), mock.patch.object(
            mod.urllib.request, "urlopen", side_effect=fake_urlopen
        ):
            mod._run_forwarded_study_benchmark(
                "adb",
                serial="SERIAL1",
                remote_port=43210,
                token="tok-123",
                counts=[10, 50],
                device_meta=full_meta,
            )

        sent = json.loads(captured["data"].decode("utf-8"))
        self.assertLessEqual(len(sent["device_meta"]), 12)
        self.assertIn("model", sent["device_meta"])
        self.assertIn(["forward", "--remove", "tcp:54321"], adb_calls)

    def test_parse_counts_enforces_1_to_5_and_bounds(self) -> None:
        mod = _load_module()
        self.assertEqual(mod._parse_counts("10, 50, 100"), [10, 50, 100])
        for bad in ("", "0", "2001", "10,20,30,40,50,60"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    mod._parse_counts(bad)

    def test_study_token_falls_back_to_env_var(self) -> None:
        import os
        import tempfile
        from unittest import mock

        mod = _load_module()
        with tempfile.TemporaryDirectory(prefix="lm-oppo-env-") as tmp:
            json_out = Path(tmp) / "dev.json"
            with (
                mock.patch.dict(os.environ, {"LM_STUDY_TOKEN": "env-secret-tok"}, clear=False),
                mock.patch.object(mod, "_run_adb", return_value="[ro.product.model]: [PKB110]\n"),
                mock.patch.object(mod, "_probe_apk_and_db_sizes", return_value={"apk_bytes": 1}),
                mock.patch.object(mod, "_measure_cold_starts", return_value={"runs": 1, "samples": []}),
                mock.patch.object(mod, "_run_forwarded_study_benchmark", return_value={"results": []}) as fwd_mock,
            ):
                rc = mod.main([
                    "--mode", "device",
                    "--cold-runs", "1",
                    "--study-port", "43210",
                    "--json-out", str(json_out),
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(fwd_mock.call_count, 1)
            self.assertEqual(fwd_mock.call_args.kwargs["token"], "env-secret-tok")
            payload = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["on_device_scale_bench"], "completed")


if __name__ == "__main__":
    unittest.main()
