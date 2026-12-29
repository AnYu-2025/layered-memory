#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""OPPO / Android real-device benchmark & host reference script for Plan B Experiment 2.

Collects real hardware metadata, APK/DB footprint, cold-start latency (am start -W
plus embedded Python LM_STANDALONE ready time from logcat), and optional in-app
delete-vs-WAL scale benchmark results via an operator-supplied StudyLedger loopback token.

Honesty guarantee:
- ``--mode device`` never substitutes PC numbers for missing phone measurements.
- ``--mode host-baseline`` always stamps ``execution_target = "host_pc_reference"``.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from layered_memory.study_eval import format_benchmark_markdown, run_scale_benchmark  # noqa: E402
from layered_memory.study_glossary import write_stdout_utf8  # noqa: E402

PACKAGE_NAME = "com.layeredmemory.standalone"
ACTIVITY_NAME = f"{PACKAGE_NAME}/.MainActivity"
PROPS_OF_INTEREST = (
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.product.marketname",
    "ro.oplus.market.name",
    "ro.board.platform",
    "ro.soc.model",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.oplusrom",
    "ro.build.display.id",
)
_STUDY_API_META_KEYS = (
    "model",
    "soc",
    "os",
    "ram",
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.build.version.sdk",
    "ro.build.version.oplusrom",
)
_PROP_LINE_RE = re.compile(r"^\[([^\]]+)\]:\s*\[(.*)\]$")
_MEMTOTAL_RE = re.compile(r"^MemTotal:\s*(\d+)\s*kB", re.MULTILINE | re.IGNORECASE)
_TOTAL_TIME_RE = re.compile(r"^TotalTime:\s*(\d+)", re.MULTILINE)
_WAIT_TIME_RE = re.compile(r"^WaitTime:\s*(\d+)", re.MULTILINE)
_READY_URL_RE = re.compile(r"LM_STANDALONE ready\b.*?\burl=http://127\.0\.0\.1:(\d+)")
_STUDY_PORT_RE = re.compile(r"study_port=(\d+)")


def parse_getprop_output(text: str) -> dict[str, str]:
    """Extract relevant Android/OPPO hardware & OS properties from ``adb shell getprop``."""
    raw: dict[str, str] = {}
    for line in text.splitlines():
        m = _PROP_LINE_RE.match(line.strip())
        if m:
            raw[m.group(1)] = m.group(2).strip()
    meta: dict[str, str] = {}
    for key in PROPS_OF_INTEREST:
        val = raw.get(key, "")
        if val:
            meta[key] = val
    model = meta.get("ro.oplus.market.name") or meta.get("ro.product.marketname") or meta.get("ro.product.model")
    if model:
        meta["model"] = model
    soc = meta.get("ro.soc.model") or meta.get("ro.board.platform")
    if soc:
        meta["soc"] = soc
    rel = meta.get("ro.build.version.release", "")
    oplus = meta.get("ro.build.version.oplusrom", "")
    if rel or oplus:
        meta["os"] = f"Android {rel}" + (f" / ColorOS {oplus}" if oplus else "")
    return meta


def parse_meminfo_kb(text: str) -> int | None:
    m = _MEMTOTAL_RE.search(text)
    return int(m.group(1)) if m else None


def parse_am_start_timing(text: str) -> dict[str, int | None]:
    total = _TOTAL_TIME_RE.search(text)
    wait = _WAIT_TIME_RE.search(text)
    return {
        "total_time_ms": int(total.group(1)) if total else None,
        "wait_time_ms": int(wait.group(1)) if wait else None,
    }


def parse_lm_ready_port(text: str) -> int | None:
    m = _READY_URL_RE.search(text)
    return int(m.group(1)) if m else None


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def _run_adb(adb: str, args: list[str], *, serial: str | None = None, timeout: float = 30.0) -> str:
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
    return proc.stdout


def _probe_apk_and_db_sizes(adb: str, *, serial: str | None) -> dict[str, int | str | None]:
    sizes: dict[str, int | str | None] = {
        "apk_bytes": None,
        "primary_db_bytes": None,
        "sidecar_db_bytes": None,
    }
    try:
        pm_out = _run_adb(adb, ["shell", "pm", "path", PACKAGE_NAME], serial=serial)
        apk_path = ""
        for line in pm_out.splitlines():
            if line.startswith("package:"):
                apk_path = line.removeprefix("package:").strip()
                break
        if apk_path:
            stat_out = _run_adb(adb, ["shell", "stat", "-c", "%s", apk_path], serial=serial).strip()
            if stat_out.isdigit():
                sizes["apk_bytes"] = int(stat_out)
    except (subprocess.SubprocessError, OSError):
        pass
    for field, fname in (("primary_db_bytes", "layered_memory.db"), ("sidecar_db_bytes", "memory.study.db")):
        try:
            out = _run_adb(
                adb,
                ["shell", "run-as", PACKAGE_NAME, "stat", "-c", "%s", f"files/{fname}"],
                serial=serial,
            ).strip()
            if out.isdigit():
                sizes[field] = int(out)
        except (subprocess.SubprocessError, OSError):
            pass
    return sizes


def _measure_cold_starts(
    adb: str,
    runs: int,
    *,
    serial: str | None,
    ready_timeout_sec: float,
) -> dict[str, Any]:
    samples: list[dict[str, int | float | None]] = []
    for _ in range(runs):
        _run_adb(adb, ["logcat", "-c"], serial=serial)
        _run_adb(adb, ["shell", "am", "force-stop", PACKAGE_NAME], serial=serial)
        time.sleep(0.5)
        t0 = time.perf_counter()
        am_out = _run_adb(adb, ["shell", "am", "start", "-W", "-n", ACTIVITY_NAME], serial=serial, timeout=30.0)
        timing = parse_am_start_timing(am_out)
        ready_ms: float | None = None
        deadline = time.monotonic() + ready_timeout_sec
        while time.monotonic() < deadline:
            logs = _run_adb(adb, ["logcat", "-d", "-s", "LMStandalone:I", "python.stdout:I"], serial=serial, timeout=15.0)
            if "LM_STANDALONE ready" in logs:
                ready_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                break
            time.sleep(0.25)
        samples.append({
            "total_time_ms": timing["total_time_ms"],
            "wait_time_ms": timing["wait_time_ms"],
            "python_ready_ms": ready_ms,
        })
    totals = [float(s["total_time_ms"]) for s in samples if s["total_time_ms"] is not None]
    readies = [float(s["python_ready_ms"]) for s in samples if s["python_ready_ms"] is not None]
    return {
        "runs": runs,
        "samples": samples,
        "total_time_p50_ms": round(_percentile(totals, 50), 2) if totals else None,
        "total_time_p95_ms": round(_percentile(totals, 95), 2) if totals else None,
        "python_ready_p50_ms": round(_percentile(readies, 50), 2) if readies else None,
        "python_ready_p95_ms": round(_percentile(readies, 95), 2) if readies else None,
    }


def _sanitize_md_code(value: Any) -> str:
    """Keep inline Markdown code spans single-line and free of raw backticks."""
    return str(value).replace("\r", " ").replace("\n", " ").replace("`", "'").strip()


def summarize_device_meta_for_api(device_meta: Mapping[str, Any], *, max_keys: int = 12) -> dict[str, str]:
    """Select a concise device metadata subset within the StudyLedger API key limit (<= 12)."""
    limit = min(max(1, max_keys), 12)
    summary: dict[str, str] = {}
    for key in _STUDY_API_META_KEYS:
        if len(summary) >= limit:
            break
        val = device_meta.get(key)
        if val is None:
            continue
        ks = str(key).strip()[:32]
        vs = str(val).strip()[:128]
        if ks and vs:
            summary[ks] = vs
    if summary:
        return summary
    for key, val in device_meta.items():
        if len(summary) >= limit:
            break
        ks = str(key).strip()[:32]
        vs = str(val).strip()[:128]
        if ks and vs:
            summary[ks] = vs
    return summary


def _run_forwarded_study_benchmark(
    adb: str,
    *,
    serial: str | None,
    remote_port: int,
    token: str,
    counts: list[int],
    device_meta: dict[str, str],
) -> dict[str, Any]:
    local_port_raw = _run_adb(adb, ["forward", "tcp:0", f"tcp:{int(remote_port)}"], serial=serial).strip()
    local_port = int(local_port_raw)
    try:
        api_meta = summarize_device_meta_for_api(device_meta)
        payload = json.dumps({"counts": counts, "compare_wal": True, "device_meta": api_meta}).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{local_port}/api/study/eval/benchmark",
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-LM-Operator-Token": token,
            },
        )
        with urllib.request.urlopen(req, timeout=300.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        if not body.get("ok"):
            raise RuntimeError(f"on-device benchmark returned error: {body}")
        return dict(body["result"]["report"])
    finally:
        try:
            _run_adb(adb, ["forward", "--remove", f"tcp:{local_port}"], serial=serial)
        except (subprocess.SubprocessError, OSError):
            pass


def format_oppo_bench_markdown(report: dict[str, Any]) -> str:
    """Render an Experiment 2 OPPO / host reference benchmark report as Markdown."""
    target = report.get("execution_target", "unknown")
    meta = report.get("device_meta") or {}
    lines = [
        "# 方案 B 实验二：真机 / 基线性能压测报告",
        "",
        f"> **执行目标**：`{_sanitize_md_code(target)}`  ",
        f"> **诚实声明**：{report.get('honesty_notice', '')}",
        "",
        "## 一、设备与产物信息",
        "",
        f"- 机型：`{_sanitize_md_code(meta.get('model', '待填写'))}`",
        f"- SoC / 平台：`{_sanitize_md_code(meta.get('soc', '待填写'))}`",
        f"- 系统版本：`{_sanitize_md_code(meta.get('os', '待填写'))}`",
        f"- 内存：`{_sanitize_md_code(meta.get('ram', '待填写'))}`",
    ]
    sizes = report.get("sizes") or {}
    if sizes:
        lines.extend([
            f"- 已安装 APK 体积：`{sizes.get('apk_bytes') if sizes.get('apk_bytes') is not None else '待实测'}` 字节",
            f"- 主库 `layered_memory.db` 体积：`{sizes.get('primary_db_bytes') if sizes.get('primary_db_bytes') is not None else '待实测'}` 字节",
            f"- 旁路库 `memory.study.db` 体积：`{sizes.get('sidecar_db_bytes') if sizes.get('sidecar_db_bytes') is not None else '待实测'}` 字节",
        ])
    cold = report.get("cold_start")
    if isinstance(cold, dict):
        lines.extend([
            "",
            "## 二、冷启动耗时（`am start -W` 与 embedded Python 就绪）",
            "",
            f"- 采样轮数：`{cold.get('runs')}`",
            f"- Activity `TotalTime` P50 / P95：`{cold.get('total_time_p50_ms')}` ms / `{cold.get('total_time_p95_ms')}` ms",
            f"- `LM_STANDALONE ready` P50 / P95：`{cold.get('python_ready_p50_ms')}` ms / `{cold.get('python_ready_p95_ms')}` ms",
        ])
    bench = report.get("scale_benchmark")
    if isinstance(bench, dict):
        lines.extend(["", format_benchmark_markdown(bench).rstrip()])
    else:
        lines.extend([
            "",
            "## 三、SQLite delete vs WAL 规模微基准",
            "",
            "- 状态：`待实测`（可在手机 App 内「账本 → 端侧规模压测」一键执行，或通过 `--study-port` + `--study-token` 经 `adb forward` 触发）。",
        ])
    return "\n".join(lines) + "\n"


def _parse_counts(raw: str) -> list[int]:
    counts = [int(p.strip()) for p in raw.split(",") if p.strip()]
    if not counts or len(counts) > 5 or any(c < 1 or c > 2000 for c in counts):
        raise ValueError("counts must be 1..5 integers within [1, 2000]")
    return counts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oppo_device_bench",
        description="Plan B Experiment 2 real-device OPPO/Android benchmark and host reference tool.",
    )
    parser.add_argument("--mode", choices=("device", "host-baseline"), default="device")
    parser.add_argument("--adb", default="adb", help="Path to adb executable")
    parser.add_argument("--serial", default=None, help="Optional adb device serial")
    parser.add_argument("--cold-runs", type=int, default=5, help="Number of cold-start iterations (device mode)")
    parser.add_argument("--ready-timeout", type=float, default=20.0, help="Seconds to wait for LM_STANDALONE ready")
    parser.add_argument("--counts", default="100,500,2000", help="Scale benchmark counts (comma-separated)")
    parser.add_argument("--study-port", type=int, default=None, help="Optional StudyLedger loopback port on device")
    parser.add_argument(
        "--study-token",
        default=None,
        help="Optional StudyLedger X-LM-Operator-Token (prefer LM_STUDY_TOKEN env var to avoid exposing it in ps)",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path")
    parser.add_argument("--markdown-out", type=Path, default=None, help="Optional Markdown report output path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    counts = _parse_counts(args.counts)

    if args.mode == "host-baseline":
        dev_meta = {
            "model": f"HOST-PC ({platform.machine()})",
            "soc": platform.processor() or "unknown",
            "os": platform.platform(),
            "ram": "host",
        }
        bench = run_scale_benchmark(counts, compare_wal=True, device_meta=dev_meta)
        report: dict[str, Any] = {
            "execution_target": "host_pc_reference",
            "honesty_notice": (
                "HOST PC REFERENCE ONLY: Measured on a desktop/laptop computer, NOT on an OPPO/Android phone. "
                "Never cite these values as real-device mobile benchmark results."
            ),
            "device_meta": dev_meta,
            "scale_benchmark": bench,
        }
    else:
        if args.cold_runs < 1 or args.cold_runs > 30:
            raise ValueError("cold-runs must be within [1, 30]")
        props_text = _run_adb(args.adb, ["shell", "getprop"], serial=args.serial)
        dev_meta = parse_getprop_output(props_text)
        try:
            mem_kb = parse_meminfo_kb(_run_adb(args.adb, ["shell", "cat", "/proc/meminfo"], serial=args.serial))
            if mem_kb is not None:
                dev_meta["ram"] = f"{round(mem_kb / (1024 * 1024), 2)} GiB"
        except (subprocess.SubprocessError, OSError):
            pass
        sizes = _probe_apk_and_db_sizes(args.adb, serial=args.serial)
        cold = _measure_cold_starts(args.adb, args.cold_runs, serial=args.serial, ready_timeout_sec=args.ready_timeout)
        scale_bench: dict[str, Any] | None = None
        study_token = (args.study_token or os.environ.get("LM_STUDY_TOKEN") or "").strip()
        if args.study_port is not None and study_token:
            scale_bench = _run_forwarded_study_benchmark(
                args.adb,
                serial=args.serial,
                remote_port=args.study_port,
                token=study_token,
                counts=counts,
                device_meta=dev_meta,
            )
        report = {
            "execution_target": "android_device",
            "honesty_notice": (
                "REAL ANDROID DEVICE MEASUREMENT: Collected directly via adb from the connected handset."
            ),
            "device_meta": dev_meta,
            "sizes": sizes,
            "cold_start": cold,
            "scale_benchmark": scale_bench,
            "on_device_scale_bench": "completed" if scale_bench is not None else "pending_in_app_or_token",
        }

    md_text = format_oppo_bench_markdown(report)
    if args.json_out is not None:
        args.json_out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.markdown_out is not None:
        args.markdown_out.write_text(md_text, encoding="utf-8")
    if args.json_out is None and args.markdown_out is None:
        write_stdout_utf8(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
