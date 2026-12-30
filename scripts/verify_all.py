#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-platform morning & CI verification gate for layered-memory.

Runs cleanly on Windows, macOS, and Linux without requiring POSIX bash,
shellcheck, or '/workspace/layered-memory-morning-snapshot'.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]

SECRET_RE = re.compile(
    r"BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY|"
    r"AKIA[0-9A-Z]{16}|"
    r"ghp_[A-Za-z0-9]{36}|"
    r"github_pat_[A-Za-z0-9_]{40,}"
)


def _venv_bin(venv_dir: Path, name: str) -> Path:
    if os.name == "nt":
        scripts_dir = venv_dir / "Scripts"
        for suffix in (".exe", ".cmd", ".bat", ""):
            candidate = scripts_dir / f"{name}{suffix}"
            if candidate.exists():
                return candidate
        return scripts_dir / f"{name}.exe"
    return venv_dir / "bin" / name


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_baseline_hashes(root: Path = ROOT) -> tuple[str, str]:
    text = (root / "scripts" / "baseline_hashes.sh").read_text(encoding="utf-8")
    up_match = re.search(r'UPSTREAM_SHA="([0-9a-f]{64})"', text)
    svc_match = re.search(r'SERVICE_SHA="([0-9a-f]{64})"', text)
    if not up_match or not svc_match:
        raise RuntimeError("Could not parse UPSTREAM_SHA / SERVICE_SHA from baseline_hashes.sh")
    return up_match.group(1), svc_match.group(1)


def check_baseline_hashes(root: Path = ROOT, *, verify_service_sha: bool = True) -> None:
    print("== [1/10] upstream & service SHA-256 baseline pins ==")
    expected_up, expected_svc = load_baseline_hashes(root)
    upstream_file = root / "upstream" / "layered_memory.py"
    service_file = root / "src" / "layered_memory" / "service.py"
    if not upstream_file.is_file():
        raise RuntimeError(f"Missing baseline file: {upstream_file}")
    if not service_file.is_file():
        raise RuntimeError(f"Missing live service file: {service_file}")

    got_up = _sha256(upstream_file)
    if got_up != expected_up:
        raise RuntimeError(f"upstream/layered_memory.py SHA mismatch: expected {expected_up}, got {got_up}")

    got_svc = _sha256(service_file)
    if upstream_file.read_bytes() == service_file.read_bytes():
        raise RuntimeError("service.py unexpectedly identical to upstream; 0.4.1+ fixes missing")
    if verify_service_sha and got_svc != expected_svc:
        raise RuntimeError(f"service.py SHA mismatch: expected {expected_svc}, got {got_svc}")
    print(f"  upstream={got_up[:16]}... OK")
    print(f"  service ={got_svc[:16]}... (diverged & pinned) OK")


def check_spdx_headers(root: Path = ROOT) -> None:
    print("== [2/10] SPDX MIT license headers ==")
    required = [
        root / "src" / "layered_memory" / "__init__.py",
        root / "src" / "layered_memory" / "__main__.py",
        root / "src" / "layered_memory" / "backup.py",
        root / "src" / "layered_memory" / "backup_crypto.py",
        root / "src" / "layered_memory" / "backup_alerts.py",
        root / "src" / "layered_memory" / "backup_auto.py",
        root / "src" / "layered_memory" / "backup_drill.py",
        root / "src" / "layered_memory" / "backup_health.py",
        root / "src" / "layered_memory" / "backup_incident.py",
        root / "src" / "layered_memory" / "backup_metrics.py",
        root / "src" / "layered_memory" / "backup_monitor.py",
        root / "src" / "layered_memory" / "backup_monitor_store.py",
        root / "src" / "layered_memory" / "backup_files.py",
        root / "src" / "layered_memory" / "backup_points.py",
        root / "src" / "layered_memory" / "backup_publish.py",
        root / "src" / "layered_memory" / "backup_recover.py",
        root / "src" / "layered_memory" / "backup_retention.py",
        root / "src" / "layered_memory" / "backup_retire.py",
        root / "src" / "layered_memory" / "recovery.py",
        root / "src" / "layered_memory" / "study_transaction.py",
        root / "src" / "layered_memory" / "batch.py",
        root / "src" / "layered_memory" / "cli.py",
        root / "examples" / "api_optin_042.py",
        root / "scripts" / "verify_all.py",
        root / "scripts" / "run_tests_parallel.py",
        root / "scripts" / "export_submission_bundle.py",
    ]
    for opt_name in (
        "web.py",
        "web_ui.py",
        "study_glossary.py",
        "study_prefs.py",
        "study_schema.py",
        "study_recall.py",
        "study_guardrail.py",
        "study_web.py",
        "study_relay.py",
        "study_eval.py",
        "study_ingest.py",
        "study_pilot.py",
        "mcp_stdio.py",
        "mcp_study.py",
        "doctor.py",
        "graph.py",
        "audit.py",
        "snapshots.py",
        "consolidate.py",
        "packer.py",
        "ingest.py",
        "timeline.py",
        "policy.py",
        "handoff.py",
        "explain.py",
        "staging.py",
        "federation.py",
        "watch.py",
        "grounding.py",
        "sync_bundle.py",
    ):
        opt_mod = root / "src" / "layered_memory" / opt_name
        if opt_mod.is_file():
            required.append(opt_mod)

    for path in required:
        text = path.read_text(encoding="utf-8")
        if "SPDX-License-Identifier: MIT" not in text:
            raise RuntimeError(f"Missing SPDX-License-Identifier: MIT in {path.relative_to(root)}")

    svc_text = (root / "src" / "layered_memory" / "service.py").read_text(encoding="utf-8")
    if "SPDX-License-Identifier" in svc_text:
        raise RuntimeError("service.py unexpectedly carries SPDX header (would break SHA pin)")
    print(f"  checked {len(required)} files OK")


def check_version_sync(root: Path = ROOT) -> str:
    print("== [3/10] package version synchronization ==")
    pyproject_text = (root / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_text, re.M)
    if not m:
        raise RuntimeError("Missing version in pyproject.toml")
    ver = m.group(1)

    src_dir = str(root / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    import layered_memory

    if layered_memory.__version__ != ver:
        raise RuntimeError(f"layered_memory.__version__ ({layered_memory.__version__}) != pyproject ({ver})")

    cff_text = (root / "CITATION.cff").read_text(encoding="utf-8")
    if not re.search(rf"^version:\s*{re.escape(ver)}\s*$", cff_text, re.M):
        raise RuntimeError(f"CITATION.cff version does not match {ver}")

    for doc_name in ("README.md", "CHANGELOG.md", "ACCEPTANCE-DRAFT.md", "REVIEW-INDEX.md"):
        doc_text = (root / doc_name).read_text(encoding="utf-8")
        if ver not in doc_text:
            raise RuntimeError(f"{doc_name} does not mention version {ver}")
    print(f"  version {ver} synchronized across package & docs OK")
    return ver


def check_doc_counts(root: Path = ROOT) -> int:
    print("== [4/10] live test count vs documentation sync ==")
    src_dir = str(root / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    suite = unittest.defaultTestLoader.discover(str(root / "tests"))
    count = suite.countTestCases()
    if count < 1:
        raise RuntimeError(f"Invalid discovered test count: {count}")

    pattern = re.compile(
        rf"{count} tests|全量 \*\*{count}\*\*|单元测试 \*\*{count}\*\*|· \*\*{count} tests\*\*"
    )
    for rel in ("README.md", "ACCEPTANCE-DRAFT.md", "REVIEW-INDEX.md", "docs/PRINCIPLES.md"):
        text = (root / rel).read_text(encoding="utf-8")
        if not pattern.search(text):
            raise RuntimeError(f"{rel} does not cite live test count {count}")

    acc_text = (root / "ACCEPTANCE-DRAFT.md").read_text(encoding="utf-8")
    nums = [int(m.group(1)) for m in re.finditer(r"^\| (\d+) \| `tests/", acc_text, re.M)]
    table_sum = sum(nums)
    if table_sum != count:
        raise RuntimeError(f"ACCEPTANCE-DRAFT.md per-file table sums to {table_sum}, expected {count}")
    print(f"  live test count={count}, ACCEPTANCE table rows={len(nums)} OK")
    return count


def check_secret_hygiene(root: Path = ROOT) -> None:
    print("== [5/10] repository secret & db hygiene ==")
    skip_dirs = {
        ".git", ".venv", "venv", "env", "build", "dist", "dist-local",
        "__pycache__", ".mypy_cache", ".pytest_cache", "html",
    }
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in skip_dirs and not d.endswith(".egg-info")
        ]
        rel_dir = Path(dirpath).relative_to(root)
        for fname in filenames:
            if rel_dir == Path("notes") and (
                (fname.startswith("qwen") and fname.endswith(("-out.txt", "-err.txt")))
            ):
                continue
            if fname in {".env", "credentials.json"} or fname.lower().endswith((".db", ".lmb", ".pem", ".key")):
                raise RuntimeError(f"Unexpected sensitive or database file in tree: {rel_dir / fname}")
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in {".zip", ".whl", ".gz", ".png", ".jpg", ".pyc"}:
                continue
            try:
                content = fpath.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            scanned += 1
            hit = SECRET_RE.search(content)
            if hit:
                raise RuntimeError(f"Secret-like pattern ({hit.group(0)[:16]}...) in {rel_dir / fname}")
    print(f"  scanned {scanned} text files cleanly OK")


def check_py_compile(root: Path = ROOT) -> None:
    print("== [6/10] bytecode compilation (py_compile) ==")
    targets: list[Path] = []
    for sub in ("src/layered_memory", "tests", "examples", "scripts"):
        folder = root / sub
        if folder.is_dir():
            targets.extend(sorted(folder.rglob("*.py")))
    for py_file in targets:
        py_compile.compile(str(py_file), doraise=True)
    print(f"  compiled {len(targets)} Python files OK")


def _annotate_test_failures(stderr: str) -> None:
    """Publish test identifiers and source locations without raw failure data."""
    for block in re.split(r"(?m)^={60,}$", stderr):
        header = re.match(r"\s*(FAIL|ERROR): (\w+) \(([\w.]+)\)", block, re.ASCII)
        if not header:
            continue
        kind, method, test = header.groups()
        frames = re.findall(r'File "[^"\n]*[/\\]tests[/\\](test_\w+\.py)", line (\d+)', block, re.ASCII)
        location = ""
        if frames:
            # Select the individual test call site before shared assertion helpers.
            module, line = frames[0]
            location = f" file=tests/{module},line={line}"
        identifier = test if test.endswith("." + method) else f"{test}.{method}"
        print(f"::error{location}::{kind} {identifier}", flush=True)


def _resolve_test_jobs(explicit: int = 0) -> int:
    """Resolve unittest worker count from ``--jobs`` or ``LM_TEST_JOBS`` (auto <= 4)."""
    if explicit < 0:
        raise ValueError(f"--jobs must be >= 0 (got {explicit})")
    if explicit > 0:
        return explicit
    raw_env = os.environ.get("LM_TEST_JOBS", "").strip()
    if raw_env:
        try:
            parsed = int(raw_env)
        except ValueError as exc:
            raise ValueError(f"LM_TEST_JOBS must be a positive integer (got {raw_env!r})") from exc
        if parsed < 1:
            raise ValueError(f"LM_TEST_JOBS must be >= 1 (got {parsed})")
        return parsed
    return max(1, min(os.cpu_count() or 1, 4))


def check_unit_tests(root: Path = ROOT, *, jobs: int = 0) -> None:
    print("== [7/10] unit test suite ==")
    env = os.environ.copy()
    src_dir = str(root / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir
    env["PYTHONUTF8"] = "1"
    worker_count = _resolve_test_jobs(jobs)
    parallel_runner = root / "scripts" / "run_tests_parallel.py"
    if worker_count > 1 and parallel_runner.is_file():
        cmd = [sys.executable, str(parallel_runner), "--jobs", str(worker_count)]
    else:
        cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"]
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + "\n" + proc.stderr + "\n")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            _annotate_test_failures(proc.stderr)
        raise RuntimeError(f"unittest exited with code {proc.returncode}")
    # unittest writes its summary to stderr. Tests may print unrelated
    # diagnostics to stdout, including the output of the repository gates.
    summary = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    if not any(re.match(r"Ran [1-9][0-9]* tests? in ", line) for line in summary):
        raise RuntimeError(f"Missing positive unittest count: {proc.stderr}")
    print("  " + " | ".join(summary[-2:]))


def check_types(root: Path = ROOT, *, require: bool = False) -> None:
    print("== [8/10] static typing (mypy) ==")
    if importlib.util.find_spec("mypy") is None:
        if require:
            raise RuntimeError("mypy is not installed in the active interpreter")
        print("  mypy not installed (skipped; pass --require-types to enforce)")
        return
    proc = subprocess.run(
        [sys.executable, "-m", "mypy", "src/layered_memory"],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + "\n" + proc.stderr + "\n")
        raise RuntimeError("mypy check failed")
    last = (proc.stdout.strip().splitlines() or ["Success"])[-1]
    print(f"  {last}")


def check_examples(root: Path = ROOT) -> None:
    print("== [9/10] cross-platform Python & CLI walkthroughs ==")
    env = os.environ.copy()
    src_dir = str(root / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir
    env["PYTHONUTF8"] = "1"

    for script_rel in ("examples/api_optin_042.py", "examples/bench_record_search_decay.py"):
        proc = subprocess.run(
            [sys.executable, str(root / script_rel)],
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout + "\n" + proc.stderr + "\n")
            raise RuntimeError(f"Example {script_rel} failed with exit {proc.returncode}")

    # Cross-platform CLI roundtrip mirroring operator_walkthrough + batch_roundtrip + footgun + optin_042
    from layered_memory.cli import main as cli_main
    from io import StringIO
    from contextlib import redirect_stdout, redirect_stderr

    def run_cli(args: list[str]) -> tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(args)
        return code, out.getvalue(), err.getvalue()

    with tempfile.TemporaryDirectory(prefix="lm-verify-ex-") as tmp:
        db = str(Path(tmp) / "walk.db")
        base = ["--db", db, "--owner", "u", "--session", "s", "--project", "p", "--now", "8640000"]
        code, out, err = run_cli(
            base + [
                "record", "--question", "meal", "--answer", "猪脚饭",
                "--source-key", "meal", "--summary", "猪脚饭",
                "--field", "address=新港西路",
            ]
        )
        if code != 0:
            raise RuntimeError(f"CLI record failed: {err}")
        mid = json.loads(out)["admission"]["memory_id"]

        # Read fields in-process via CLI + confirm + permanent-read
        code, out, err = run_cli(base + ["read-fields", mid, "--version", "1", "--field", "address"])
        if code != 0 or json.loads(out)["values"]["address"] != "新港西路":
            raise RuntimeError(f"CLI read-fields failed: {out} {err}")

        # Seed a permission-locked memory via public API, then verify CLI correct-summary enforces permission
        from layered_memory import Access, Draft, MemoryService

        svc = MemoryService(db)
        acc = Access("u", "s", "p", frozenset({"conversation:write", "memory:write", "memory:confirm"}))
        locked_pt = svc.record_point(acc, "secret-q", "secret-a", source_key="sec", now=8640000)
        locked_adm = svc.consolidate(
            acc,
            locked_pt,
            Draft("受保护摘要", "sec", permission="memory:confirm", observed_at=8600000),
            admission_score=1,
            now=8640000,
        )
        assert locked_adm.memory_id is not None
        code, out, _ = run_cli(
            base + [
                "--perm", "memory:write",
                "correct-summary", locked_adm.memory_id, "--version", "1", "--summary", "篡改",
            ]
        )
        if code != 1 or json.loads(out)["version"] is not None:
            raise RuntimeError("Expected summary permission rejection on correct-summary")

        # Export via get_memory + forget --erase-text
        exp_file = Path(tmp) / "out.jsonl"
        code, _, err = run_cli(base + ["export", "--all-owner", "-o", str(exp_file)])
        if code != 0:
            raise RuntimeError(f"CLI export failed: {err}")
        exported = [json.loads(ln) for ln in exp_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if len(exported) != 2 or not any(r["memory_id"] == mid for r in exported):
            raise RuntimeError(f"Unexpected export payload: {exported}")

        code, _, err = run_cli(base + ["forget", mid, "--erase-text"])
        if code != 0:
            raise RuntimeError(f"CLI forget --erase-text failed: {err}")

    print("  api_optin_042 + bench + cross-platform CLI walkthrough OK")


def assert_safe_scratch_dir(
    label: str,
    raw_value: str | Path,
    *,
    root: Path = ROOT,
    temp_root: str | Path | None = None,
) -> Path:
    """Validate scratch path before rm -rf (mirrors check_packaging.sh realpath guard)."""
    raw_str = str(raw_value).strip()
    if not raw_str:
        raise ValueError(f"{label} is empty; refusing to rm -rf")

    resolved = Path(os.path.realpath(os.path.abspath(os.path.expanduser(raw_str))))
    tmp_raw = str(temp_root) if temp_root is not None else tempfile.gettempdir()
    tmp_resolved = Path(os.path.realpath(os.path.abspath(os.path.expanduser(tmp_raw))))
    root_resolved = Path(os.path.realpath(os.path.abspath(str(root))))

    if resolved == tmp_resolved:
        raise ValueError(f"{label} resolves to temp root ({resolved}); refusing to rm -rf")
    try:
        resolved.relative_to(tmp_resolved)
    except ValueError as exc:
        raise ValueError(f"{label} must be under {tmp_resolved} (got {resolved}); refusing to rm -rf") from exc

    base = resolved.name
    if base != "lm-wheel" and not base.startswith("lm-wheel-"):
        raise ValueError(f"{label} basename must be lm-wheel or lm-wheel-* (got {base}); refusing to rm -rf")

    if resolved == root_resolved or root_resolved in resolved.parents:
        raise ValueError(f"{label} ({resolved}) is inside the project tree; refusing to rm -rf")
    if resolved in root_resolved.parents:
        raise ValueError(f"{label} ({resolved}) is the project root or a parent; refusing to rm -rf")

    return resolved


def _check_installed_backup(venv_dir: Path, scratch: Path) -> None:
    """Exercise the two installed console scripts outside the checkout."""
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONUTF8"] = "1"
    cli = _venv_bin(venv_dir, "layered-memory")
    backup = _venv_bin(venv_dir, "layered-memory-backup")

    def run(executable: Path, *args: str) -> dict:
        output = subprocess.check_output(
            [str(executable), *args], cwd=scratch, env=env, text=True, encoding="utf-8",
        )
        return json.loads(output)

    base = ["--owner", "u", "--session", "s"]
    seeded = run(
        cli, *base, "--db", "source.db", "--now", "0", "record",
        "--question", "q", "--answer", "a", "--source-key", "example", "--summary", "snapshot",
    )
    mid = seeded["admission"]["memory_id"]
    # This venv deliberately has no extras. Never allow a missing encryption
    # dependency to silently downgrade a backup to a plaintext archive.
    unavailable = subprocess.run(
        [str(backup), "create", "--db", "source.db", "-o", "sealed.lmb", "--password-file", "-"],
        input=b"packaging-smoke\n", cwd=scratch, env=env, capture_output=True,
    )
    if (unavailable.returncode != 2 or json.loads(unavailable.stderr)["code"] != "encryption_unavailable"
            or (scratch / "sealed.lmb").exists()):
        raise RuntimeError("Missing encryption support did not fail safely")
    scheduled = subprocess.run(
        [str(backup), "auto", "--db", "source.db", "--dir", "scheduled", "--password-file", "-", "--prune"],
        input=b"packaging-smoke\n", cwd=scratch, env=env, capture_output=True,
    )
    if (scheduled.returncode != 2 or json.loads(scheduled.stderr)["code"] != "encryption_unavailable"
            or any((scratch / "scheduled").rglob("*.lmb")) or (scratch / "scheduled/.lm-auto.json").exists()):
        raise RuntimeError("Automatic backups must fail closed without encryption support")
    # Both managed recovery commands must be present without extras. A typo
    # in the repository path cannot create a source or an output directory.
    for operation, options in (("points", []), ("recover", ["--to", "managed-copy"])):
        attempt = subprocess.run(
            [str(backup), operation, "--dir", "missing", "--password-file", "-", *options],
            input=b"packaging-smoke\n", cwd=scratch, env=env, capture_output=True,
        )
        if (attempt.returncode != 2 or attempt.stdout or json.loads(attempt.stderr)["operation"] != operation
                or (scratch / "missing").exists() or (scratch / "managed-copy").exists()
                or b"packaging-smoke" in attempt.stderr):
            raise RuntimeError("Installed recovery command failed to reject a missing repository")

    # An absent repository should be reported without initializing it.
    # The isolated CLI must be able to deliver a local event without extras.
    check = subprocess.run(
        [str(backup), "health", "--dir", "missing", "--require-drill",
         "--password-file", "-", "--alert-dir", "alerts"],
        input=b"packaging-smoke\n", cwd=scratch, env=env, capture_output=True,
    )
    alerts = list((scratch / "alerts").glob("lm-alert-*.json"))
    if (check.returncode != 1 or (scratch / "missing").exists()
            or "repository_unavailable" not in json.loads(check.stdout)["issues"]
            or len(alerts) != 1 or json.loads(alerts[0].read_bytes())["code"] != "unhealthy"
            or b"packaging-smoke" in check.stdout + check.stderr + alerts[0].read_bytes()):
        raise RuntimeError("Installed health check or private failure notification failed")
    # Run separate processes against a missing repository. Consecutive
    # failures must publish exactly one incident without needing any extras.
    for phase in ("failing", "open", "open"):
        observed = subprocess.run(
            [str(backup), "monitor", "--dir", "missing", "--state-dir", "monitor",
             "--password-file", "-", "--alert-dir", "notices"],
            input=b"packaging-smoke\n", cwd=scratch, env=env, capture_output=True,
        )
        if observed.returncode != 1 or json.loads(observed.stdout)["phase"] != phase:
            raise RuntimeError("Installed backup monitor did not persist its incident")
    state = run(backup, "monitor-status", "--state-dir", "monitor")
    notices = list((scratch / "notices").glob("lm-alert-*.json"))
    if (state["failures"] != 3 or state["pending"] or (scratch / "missing").exists()
            or len(notices) != 1 or json.loads(notices[0].read_bytes())["event"] != "backup_failure"
            or b"packaging-smoke" in (scratch / "monitor/.lm-monitor.json").read_bytes()):
        raise RuntimeError("Installed backup monitor delivery or status check failed")
    metrics = subprocess.run(
        [str(backup), "monitor-status", "--state-dir", "monitor", "--format", "prometheus", "--fail-on-error"],
        cwd=scratch, env=env, capture_output=True,
    )
    if (metrics.returncode != 1 or metrics.stderr or b"\r" in metrics.stdout
            or b'layered_memory_backup_monitor_phase{phase="open"} 1\n' not in metrics.stdout):
        raise RuntimeError("Installed monitor did not export the open incident")
    retry = run(backup, "monitor-retry", "--dir", "missing", "--state-dir", "monitor",
                "--alert-dir", "notices", "--execute")
    if (not retry["executed"] or retry["pending_before"] or retry["last_check"] != state["last_check"]
            or retry["failures"] != 3 or (scratch / "missing").exists()):
        raise RuntimeError("Installed notification retry changed the monitor heartbeat")
    created = run(backup, "create", "--db", "source.db", "-o", "backup.lmb")
    drill = subprocess.run(
        [str(backup), "drill", "--archive", "backup.lmb", "--password-file", "-"],
        input=b"packaging-smoke\n", cwd=scratch, env=env, capture_output=True,
    )
    if drill.returncode != 2 or b"drill_failed" not in drill.stderr or drill.stdout:
        raise RuntimeError("Recovery drill did not reject plaintext safely")
    checked = run(backup, "verify", "backup.lmb")
    recovery = run(backup, "plan", "backup.lmb", "--against", "source.db")
    if recovery["blocked"] or any(recovery["changes"].values()):
        raise RuntimeError("Fresh backup differs from its source")
    restored = run(backup, "restore", "backup.lmb", "--to", "restored",
                   "--against", "source.db", "--expect-plan", recovery["plan_id"])
    if created["files"] != checked["files"] or restored["files"] != checked["files"]:
        raise RuntimeError("Installed backup commands returned inconsistent manifests")

    base.extend(["--db", str(Path("restored") / "memory.db")])
    decay = [*base, "--now", str(90 * 86400), "decay"]
    preview = run(cli, *decay, "--dry-run")
    hits = run(cli, *base, "--now", "1", "search", "snapshot")["hits"]
    if len(hits) != 1 or hits[0]["memory_id"] != mid or hits[0]["summary"] != "snapshot":
        raise RuntimeError("Restored memory missing or changed after decay preview")
    applied = run(cli, *decay, "--expect-plan", preview["plan_id"])
    if not preview["actions"] or applied["actions"] != preview["actions"]:
        raise RuntimeError("Installed guarded decay did not apply the previewed actions")

    # This archive would resurrect the forgotten memory in the restored copy.
    current = str(Path("restored") / "memory.db")
    blocked = run(backup, "plan", "backup.lmb", "--against", current)
    if not blocked["blocked"] or "forgotten_memories" not in blocked["blockers"]:
        raise RuntimeError("Restore preview did not detect a forgotten memory")
    refused = subprocess.run(
        [str(backup), "restore", "backup.lmb", "--to", "refused", "--against", current,
         "--expect-plan", blocked["plan_id"]], cwd=scratch, env=env, capture_output=True,
    )
    if refused.returncode != 2 or (scratch / "refused").exists():
        raise RuntimeError("Guarded restore failed to block a privacy regression")


def check_packaging(
    root: Path = ROOT,
    *,
    wheel_dir_raw: str | Path | None = None,
    venv_dir_raw: str | Path | None = None,
) -> None:
    print("== [packaging] offline wheel, sdist & throwaway venv smoke ==")
    tmp_base = Path(tempfile.gettempdir())
    wheel_dir = assert_safe_scratch_dir(
        "WHEEL_DIR",
        wheel_dir_raw if wheel_dir_raw is not None else (tmp_base / "lm-wheel"),
        root=root,
    )
    venv_dir = assert_safe_scratch_dir(
        "VENV_DIR",
        venv_dir_raw if venv_dir_raw is not None else (tmp_base / "lm-wheel-venv"),
        root=root,
    )

    shutil.rmtree(wheel_dir, ignore_errors=True)
    shutil.rmtree(venv_dir, ignore_errors=True)
    wheel_dir.mkdir(parents=True, exist_ok=True)
    try:
        # Build wheel offline (--no-build-isolation --no-deps)
        cmd_wheel = [
            sys.executable, "-m", "pip", "wheel", str(root),
            "-w", str(wheel_dir), "--no-deps", "--no-build-isolation", "-q",
        ]
        proc_w = subprocess.run(cmd_wheel, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc_w.returncode != 0:
            raise RuntimeError(f"pip wheel failed:\n{proc_w.stdout}\n{proc_w.stderr}")

        wheels = sorted(wheel_dir.glob("layered_memory-*.whl"))
        if not wheels:
            raise RuntimeError(f"No wheel built in {wheel_dir}")
        wheel_path = wheels[0]

        # Build sdist offline if `build` is available
        if importlib.util.find_spec("build") is not None:
            proc_s = subprocess.run(
                [sys.executable, "-m", "build", "--sdist", "--no-isolation", "-o", str(wheel_dir)],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if proc_s.returncode != 0:
                raise RuntimeError(f"sdist build failed:\n{proc_s.stdout}\n{proc_s.stderr}")
            sdists = sorted(wheel_dir.glob("layered_memory-*.tar.gz"))
            if not sdists:
                raise RuntimeError("No sdist archive created")
            with tarfile.open(sdists[0], "r:gz") as tar:
                members = tar.getnames()
            for required_item in (
                "LICENSE",
                "RELEASING.md",
                "CITATION.cff",
                "docs/PRINCIPLES.md",
                "docs/MIGRATION.md",
                "upstream/layered_memory.py",
                ".github/workflows/ci.yml",
                "scripts/baseline_hashes.sh",
                "scripts/run_tests_parallel.py",
                "scripts/export_submission_bundle.py",
                "scripts/verify_all.py",
                "docs/OPERATIONS.md",
                "examples/api_optin_042.py",
                "src/layered_memory/py.typed",
                "src/layered_memory/backup.py",
                "src/layered_memory/backup_crypto.py",
                "src/layered_memory/backup_alerts.py",
                "src/layered_memory/backup_auto.py",
                "src/layered_memory/backup_drill.py",
                "src/layered_memory/backup_health.py",
                "src/layered_memory/backup_incident.py",
                "src/layered_memory/backup_metrics.py",
                "src/layered_memory/backup_monitor.py",
                "src/layered_memory/backup_monitor_store.py",
                "src/layered_memory/backup_files.py",
                "src/layered_memory/backup_points.py",
                "src/layered_memory/backup_publish.py",
                "src/layered_memory/backup_recover.py",
                "src/layered_memory/backup_retention.py",
                "src/layered_memory/backup_retire.py",
                "src/layered_memory/recovery.py",
                "src/layered_memory/study_transaction.py",
                "src/layered_memory/study_prefs.py",
                "src/layered_memory/study_schema.py",
                "src/layered_memory/study_recall.py",
                "src/layered_memory/study_ui.html",
                "src/layered_memory/study_assets/study_ui.css",
                "src/layered_memory/study_assets/study_ui_store.js",
                "src/layered_memory/study_assets/study_ui_views_core.js",
                "src/layered_memory/study_assets/study_ui_views_tools.js",
                "src/layered_memory/study_assets/study_ui_events.js",
                "src/layered_memory/snapshots.py",
                "src/layered_memory/ingest.py",
                "src/layered_memory/timeline.py",
                "src/layered_memory/policy.py",
                "src/layered_memory/handoff.py",
                "src/layered_memory/web_ui.py",
            ):
                if not any(m.endswith(f"/{required_item}") for m in members):
                    raise RuntimeError(f"sdist missing {required_item}")

        # Throwaway venv install & CLI/API smoke
        proc_v = subprocess.run(
            [sys.executable, "-m", "venv", str(venv_dir)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc_v.returncode != 0:
            raise RuntimeError(f"venv creation failed:\n{proc_v.stderr}")

        v_py = _venv_bin(venv_dir, "python")
        proc_i = subprocess.run(
            [str(v_py), "-m", "pip", "install", "-q", "--no-deps", str(wheel_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc_i.returncode != 0:
            raise RuntimeError(f"wheel install failed:\n{proc_i.stderr}")

        v_cli = _venv_bin(venv_dir, "layered-memory")
        installed_ver = subprocess.check_output(
            [str(v_py), "-c", "from layered_memory import __version__; print(__version__)"],
            text=True,
            encoding="utf-8",
        ).strip()
        if not wheel_path.name.startswith(f"layered_memory-{installed_ver}-"):
            raise RuntimeError(f"Wheel filename {wheel_path.name} does not match {installed_ver}")

        ver_out = subprocess.check_output([str(v_cli), "version"], text=True, encoding="utf-8").strip()
        if ver_out != f"layered-memory {installed_ver}":
            raise RuntimeError(f"Unexpected CLI version output: {ver_out}")

        oops = subprocess.run(
            [str(v_cli), "version", "--oops"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if oops.returncode == 0 or f"layered-memory {installed_ver}" in (oops.stdout + oops.stderr):
            raise RuntimeError("version --oops unexpectedly succeeded or printed version")

        smoke_code = (
            "import tempfile; from pathlib import Path; "
            "import layered_memory; "
            "from layered_memory import DAY, Access, Draft, MemoryService; "
            "assert Path(layered_memory.__file__).with_name('py.typed').is_file(); "
            "acc = Access('u','s','p',frozenset({'conversation:read','conversation:write',"
            "'conversation:erase','memory:write','memory:forget'})); "
            "tmp = tempfile.TemporaryDirectory(); "
            "svc = MemoryService(Path(tmp.name)/'m.db'); "
            "pid = svc.record_point(acc,'q','a',source_key='k',now=100*DAY); "
            "adm = svc.consolidate(acc,pid,Draft('sum','k'),admission_score=1,now=100*DAY); "
            "hit = svc.get_memory(acc,adm.memory_id,now=100*DAY); "
            "assert hit is not None and hit.level == 'ID'; "
            "assert svc.forget_memory(acc,adm.memory_id,now=100*DAY,erase_text=True) is True; "
            "tmp.cleanup(); print('PACKAGING SMOKE OK')"
        )
        smoke_out = subprocess.check_output([str(v_py), "-c", smoke_code], text=True, encoding="utf-8").strip()
        if smoke_out != "PACKAGING SMOKE OK":
            raise RuntimeError(f"Unexpected smoke output: {smoke_out}")

        _check_installed_backup(venv_dir, wheel_dir)
        print(f"  wheel={wheel_path.name} + sdist + isolated CLI/API, backup, guarded restore & decay smoke OK")
    finally:
        shutil.rmtree(wheel_dir, ignore_errors=True)
        shutil.rmtree(venv_dir, ignore_errors=True)


def check_submission_bundle(root: Path = ROOT) -> dict[str, Any]:
    """Export a live zip bundle, verify the manifest, and assert a clean secret scan."""
    print("== [10/10] live submission-bundle export + verify ==")
    exporter = root / "scripts" / "export_submission_bundle.py"
    if not exporter.is_file():
        raise RuntimeError(f"Missing submission exporter: {exporter}")

    payload: dict[str, Any]
    with tempfile.TemporaryDirectory(prefix="lm-verify-sub-") as tmp:
        out_zip = Path(tmp) / "submission.zip"
        proc = subprocess.run(
            [
                sys.executable,
                str(exporter),
                "--root",
                str(root),
                "--format",
                "zip",
                "--output",
                str(out_zip),
                "--verify",
                "--json",
            ],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        stdout = proc.stdout
        stderr = proc.stderr
        returncode = proc.returncode
        # Drop the CompletedProcess so Windows can delete the TemporaryDirectory.
        del proc
        if returncode != 0:
            sys.stderr.write(stdout + "\n" + stderr + "\n")
            raise RuntimeError(f"export_submission_bundle.py exited with code {returncode}")
        try:
            loaded = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"submission bundle JSON parse failed: {exc}") from exc
        if not isinstance(loaded, dict):
            raise RuntimeError("submission bundle JSON root must be an object")
        payload = loaded

        if payload.get("verified") is not True:
            raise RuntimeError(f"submission bundle verified is not True: {payload.get('verified')!r}")
        if payload.get("secret_scan_clean") is not True:
            raise RuntimeError(
                f"submission bundle secret_scan_clean is not True: {payload.get('secret_scan_clean')!r}"
            )

        included_count = payload.get("included_count")
        checked = payload.get("checked")
        if not isinstance(included_count, int) or isinstance(included_count, bool) or included_count <= 0:
            raise RuntimeError(f"submission bundle included_count must be > 0 (got {included_count!r})")
        if checked != included_count:
            raise RuntimeError(
                f"submission bundle checked ({checked!r}) != included_count ({included_count})"
            )

        expected_up, expected_svc = load_baseline_hashes(root)
        hashes = payload.get("baseline_hashes")
        if not isinstance(hashes, dict):
            raise RuntimeError("submission bundle JSON missing baseline_hashes object")
        if (
            hashes.get("upstream_sha256") != expected_up
            or hashes.get("service_sha256") != expected_svc
        ):
            raise RuntimeError("submission bundle baseline_hashes do not match load_baseline_hashes")

        archive_bytes = payload.get("archive_bytes")
        if not isinstance(archive_bytes, int) or isinstance(archive_bytes, bool) or archive_bytes <= 0:
            raise RuntimeError(f"submission bundle archive_bytes must be > 0 (got {archive_bytes!r})")
        archive_sha256 = payload.get("archive_sha256")
        if not isinstance(archive_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", archive_sha256) is None:
            raise RuntimeError(
                f"submission bundle archive_sha256 must be a 64-hex string (got {archive_sha256!r})"
            )
        if not out_zip.is_file():
            raise RuntimeError(f"submission zip was not written: {out_zip}")

    print(
        f"  included={included_count} checked={checked} "
        f"archive_bytes={archive_bytes} sha256={archive_sha256[:16]}... OK"
    )
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-platform verification gate for layered-memory.")
    parser.add_argument("--no-service-sha", action="store_true", help="Allow unpinned service.py SHA (still checks upstream).")
    parser.add_argument("--require-types", action="store_true", help="Fail if mypy is not installed.")
    parser.add_argument("--packaging", action="store_true", help="Also build wheel/sdist and verify isolated install.")
    parser.add_argument("--jobs", type=int, default=0, help="Parallel unittest workers (0 = auto <= 4, 1 = serial).")
    args = parser.parse_args(argv)

    check_baseline_hashes(ROOT, verify_service_sha=not args.no_service_sha)
    check_spdx_headers(ROOT)
    check_version_sync(ROOT)
    check_doc_counts(ROOT)
    check_secret_hygiene(ROOT)
    check_py_compile(ROOT)
    check_unit_tests(ROOT, jobs=args.jobs)
    check_types(ROOT, require=args.require_types)
    check_examples(ROOT)
    check_submission_bundle(ROOT)
    if args.packaging:
        check_packaging(ROOT)
    print("VERIFY ALL OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
