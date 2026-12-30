#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Export a clean, judge-ready competition submission bundle (zip or directory).

Excludes internal dev draft logs, scratch notes, caches, databases, APKs, and
virtualenvs while verifying SHA-256 baseline pins and zero secret leakage.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]

EXCLUDED_EXACT_FILES = frozenset(
    {
        "NIGHTLOG.md",
        "REVIEW-QWEN.md",
        "ACCEPTANCE-DRAFT.md",
        "SNAPSHOT.md",
        "REVIEW-INDEX.md",
        "RELEASING.md",
        "upstream-fixed-layered-memory.zip",
    }
)

EXCLUDED_DIR_PARTS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "build",
        "dist",
        "dist-local",
        "notes",
        "coverage-report",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".gradle",
        "html",
    }
)

EXCLUDED_SUFFIXES = frozenset(
    {
        ".pyc",
        ".pyo",
        ".db",
        ".db-wal",
        ".db-shm",
        ".sqlite",
        ".sqlite-wal",
        ".sqlite-shm",
        ".lmb",
        ".apk",
        ".keystore",
        ".pem",
        ".key",
    }
)

EXCLUDED_FILENAMES = frozenset({".env", "credentials.json", ".DS_Store"})

SECRET_RE = re.compile(
    r"BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY|"
    r"AKIA[0-9A-Z]{16}|"
    r"ghp_[A-Za-z0-9]{36}|"
    r"github_pat_[A-Za-z0-9_]{40,}"
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_baseline_hashes(root: Path) -> tuple[str, str]:
    text = (root / "scripts" / "baseline_hashes.sh").read_text(encoding="utf-8")
    up_match = re.search(r'UPSTREAM_SHA="([0-9a-f]{64})"', text)
    svc_match = re.search(r'SERVICE_SHA="([0-9a-f]{64})"', text)
    if not up_match or not svc_match:
        raise RuntimeError("Could not parse UPSTREAM_SHA / SERVICE_SHA from baseline_hashes.sh")
    return up_match.group(1), svc_match.group(1)


def _list_repo_files(root: Path) -> list[Path]:
    proc = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        check=False,
        capture_output=True,
    )
    if proc.returncode == 0:
        names = [item for item in proc.stdout.decode("utf-8").split("\0") if item]
        return sorted(Path(n) for n in names if (root / n).is_file())
    found: list[Path] = []
    for p in root.rglob("*"):
        if p.is_file():
            found.append(p.relative_to(root))
    return sorted(found)


def _should_exclude(rel: Path, *, include_legacy_companion: bool = False) -> str | None:
    posix = rel.as_posix()
    if posix in EXCLUDED_EXACT_FILES:
        return "dev_draft"
    if not include_legacy_companion and rel.parts and rel.parts[0] == "android":
        return "legacy_companion"
    if rel.name in EXCLUDED_FILENAMES:
        return "sensitive_or_os"
    for part in rel.parts[:-1]:
        if part in EXCLUDED_DIR_PARTS or part.endswith(".egg-info"):
            return "internal_or_cache_dir"
    if rel.suffix.lower() in EXCLUDED_SUFFIXES:
        return "binary_db_or_secret_suffix"
    return None


def build_manifest(root: Path = ROOT, *, include_legacy_companion: bool = False) -> dict[str, Any]:
    expected_up, expected_svc = _load_baseline_hashes(root)
    up_file = root / "upstream" / "layered_memory.py"
    svc_file = root / "src" / "layered_memory" / "service.py"
    got_up = _sha256_file(up_file)
    got_svc = _sha256_file(svc_file)
    if got_up != expected_up:
        raise RuntimeError(f"upstream/layered_memory.py SHA mismatch: {got_up}")
    if got_svc != expected_svc:
        raise RuntimeError(f"src/layered_memory/service.py SHA mismatch: {got_svc}")

    included: list[Path] = []
    excluded_dev_drafts: list[str] = []
    excluded_legacy_companion_count = 0
    excluded_other_count = 0

    for rel in _list_repo_files(root):
        reason = _should_exclude(rel, include_legacy_companion=include_legacy_companion)
        if reason is not None:
            if reason == "dev_draft" or (rel.parts and rel.parts[0] in {"notes", "coverage-report"}):
                excluded_dev_drafts.append(rel.as_posix())
            elif reason == "legacy_companion":
                excluded_legacy_companion_count += 1
            else:
                excluded_other_count += 1
            continue
        full = root / rel
        if full.suffix.lower() not in {".png", ".jpg", ".jar", ".so", ".zip", ".gz", ".whl"}:
            try:
                content = full.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                content = ""
            hit = SECRET_RE.search(content)
            if hit:
                raise RuntimeError(f"Secret-like pattern ({hit.group(0)[:16]}...) in {rel.as_posix()}")
        included.append(rel)

    return {
        "root": str(root),
        "included_files": [p.as_posix() for p in included],
        "included_count": len(included),
        "excluded_dev_drafts": excluded_dev_drafts,
        "excluded_legacy_companion_count": excluded_legacy_companion_count,
        "excluded_other_count": excluded_other_count,
        "baseline_hashes": {
            "upstream_sha256": got_up,
            "service_sha256": got_svc,
            "verified": True,
        },
        "secret_scan_clean": True,
    }


def export_bundle(
    root: Path = ROOT,
    *,
    output: Path,
    fmt: str = "zip",
    prefix: str = "layered-memory-submission",
    include_legacy_companion: bool = False,
) -> dict[str, Any]:
    manifest = build_manifest(root, include_legacy_companion=include_legacy_companion)
    rel_paths = [Path(p) for p in manifest["included_files"]]
    meta_payload = {
        "included_count": manifest["included_count"],
        "excluded_dev_drafts": manifest["excluded_dev_drafts"],
        "excluded_legacy_companion_count": manifest["excluded_legacy_companion_count"],
        "baseline_hashes": manifest["baseline_hashes"],
        "secret_scan_clean": True,
    }

    if fmt == "zip":
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel in rel_paths:
                full = root / rel
                arcname = f"{prefix}/{rel.as_posix()}" if prefix else rel.as_posix()
                zf.write(full, arcname=arcname)
            meta_bytes = (json.dumps(meta_payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            meta_arc = f"{prefix}/SUBMISSION-MANIFEST.json" if prefix else "SUBMISSION-MANIFEST.json"
            zf.writestr(meta_arc, meta_bytes)
        manifest["output"] = str(output)
        manifest["format"] = "zip"
        manifest["archive_sha256"] = _sha256_file(output)
        manifest["archive_bytes"] = output.stat().st_size
        return manifest

    if fmt == "dir":
        if output.exists():
            shutil.rmtree(output)
        output.mkdir(parents=True, exist_ok=True)
        for rel in rel_paths:
            dst = output / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, dst)
        (output / "SUBMISSION-MANIFEST.json").write_text(
            json.dumps(meta_payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        manifest["output"] = str(output)
        manifest["format"] = "dir"
        return manifest

    raise ValueError(f"Unsupported format: {fmt!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export a clean, judge-ready competition submission bundle."
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root path.")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output archive (.zip) or directory path (required unless --dry-run).",
    )
    parser.add_argument(
        "--format",
        choices=("zip", "dir"),
        default="zip",
        help="Output format (default: zip).",
    )
    parser.add_argument(
        "--prefix",
        default="layered-memory-submission",
        help="Top-level directory prefix inside zip archives.",
    )
    parser.add_argument(
        "--include-legacy-companion",
        action="store_true",
        help="Include legacy Gradle-free android/ companion directory (excluded by default).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Inspect manifest without writing output.")
    parser.add_argument("--json", action="store_true", help="Emit JSON manifest to stdout.")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    if args.dry_run:
        result = build_manifest(root, include_legacy_companion=args.include_legacy_companion)
        result["dry_run"] = True
        result["format"] = args.format
    else:
        if args.output is None:
            parser.error("--output is required unless --dry-run is set")
        result = export_bundle(
            root,
            output=args.output.resolve(),
            fmt=args.format,
            prefix=args.prefix,
            include_legacy_companion=args.include_legacy_companion,
        )

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        mode = "DRY-RUN" if result.get("dry_run") else result.get("format", "").upper()
        print(
            f"[{mode}] included={result['included_count']} "
            f"excluded_drafts={len(result['excluded_dev_drafts'])} "
            f"excluded_legacy={result['excluded_legacy_companion_count']} "
            f"excluded_other={result['excluded_other_count']}"
        )
        print(f"  upstream_sha256={result['baseline_hashes']['upstream_sha256'][:16]}... service_sha256={result['baseline_hashes']['service_sha256'][:16]}... OK")
        if result.get("output"):
            print(f"  output={result['output']}")
        if result.get("archive_sha256"):
            print(f"  sha256={result['archive_sha256']} ({result['archive_bytes']} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
