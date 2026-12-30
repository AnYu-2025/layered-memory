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
        # Coverage.py HTML reports only; ordinary documentation html/ folders stay.
        "htmlcov",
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
SAFE_ENV_TEMPLATES = frozenset({".env.example", ".env.sample"})

SECRET_RE = re.compile(
    r"BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY|"
    r"-----BEGIN (?:DSA|EC|OPENSSH|ENCRYPTED) PRIVATE KEY-----|"
    r"AKIA[0-9A-Z]{16}|"
    r"sk-[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{35}|"
    r"ghp_[A-Za-z0-9]{36}|"
    r"github_pat_[A-Za-z0-9_]{22,}"
)

MANIFEST_NAME = "SUBMISSION-MANIFEST.json"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def _is_sensitive_env_file(name: str) -> bool:
    if name in SAFE_ENV_TEMPLATES:
        return False
    return name == ".env" or name.startswith(".env.")


def _should_exclude(rel: Path, *, include_legacy_companion: bool = False) -> str | None:
    posix = rel.as_posix()
    if posix in EXCLUDED_EXACT_FILES:
        return "dev_draft"
    if not include_legacy_companion and rel.parts and rel.parts[0] == "android":
        return "legacy_companion"
    if rel.name in EXCLUDED_FILENAMES or _is_sensitive_env_file(rel.name):
        return "sensitive_or_os"
    for part in rel.parts[:-1]:
        if part in EXCLUDED_DIR_PARTS or part.endswith(".egg-info"):
            return "internal_or_cache_dir"
    if rel.suffix.lower() in EXCLUDED_SUFFIXES:
        return "binary_db_or_secret_suffix"
    return None


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def assert_safe_dir_output(root: Path, output: Path) -> None:
    """Refuse directory exports that would clobber the repo, a parent, or .git."""
    root_r = root.resolve()
    out_r = output.resolve()
    if out_r == root_r:
        raise ValueError("refusing directory export onto the repository root")
    if _is_relative_to(root_r, out_r):
        raise ValueError("refusing directory export onto a parent of the repository root")
    git_dir = (root_r / ".git").resolve()
    if out_r == git_dir or _is_relative_to(out_r, git_dir):
        raise ValueError("refusing directory export inside .git")


def _dir_is_nonempty(path: Path) -> bool:
    return path.is_dir() and any(path.iterdir())


def _manifest_payload(manifest: dict[str, Any], file_hashes: dict[str, str]) -> dict[str, Any]:
    return {
        "included_count": manifest["included_count"],
        "excluded_dev_drafts": manifest["excluded_dev_drafts"],
        "excluded_legacy_companion_count": manifest["excluded_legacy_companion_count"],
        "excluded_other_count": manifest["excluded_other_count"],
        "baseline_hashes": manifest["baseline_hashes"],
        "secret_scan_clean": True,
        "files": file_hashes,
    }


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
    file_hashes: dict[str, str] = {}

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
        # Test fixtures intentionally contain synthetic secret canaries.
        scan_secrets = not (rel.parts and rel.parts[0] == "tests")
        if scan_secrets and full.suffix.lower() not in {".png", ".jpg", ".jar", ".so", ".zip", ".gz", ".whl"}:
            try:
                content = full.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                content = ""
            hit = SECRET_RE.search(content)
            if hit:
                raise RuntimeError(f"Secret-like pattern ({hit.group(0)[:16]}...) in {rel.as_posix()}")
        included.append(rel)
        file_hashes[rel.as_posix()] = _sha256_file(full)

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
        "files": file_hashes,
    }


def export_bundle(
    root: Path = ROOT,
    *,
    output: Path,
    fmt: str = "zip",
    prefix: str = "layered-memory-submission",
    include_legacy_companion: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    if fmt == "dir":
        assert_safe_dir_output(root, output)
        if output.exists() and not output.is_dir():
            raise ValueError(f"directory export output exists and is not a directory: {output}")
        if output.exists() and _dir_is_nonempty(output) and not force:
            raise ValueError(
                "refusing to overwrite a non-empty output directory without --force"
            )

    manifest = build_manifest(root, include_legacy_companion=include_legacy_companion)
    rel_paths = [Path(p) for p in manifest["included_files"]]
    file_hashes = dict(manifest["files"])
    payload = _manifest_payload(manifest, file_hashes)
    meta_bytes = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    if fmt == "zip":
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel in rel_paths:
                full = root / rel
                arcname = f"{prefix}/{rel.as_posix()}" if prefix else rel.as_posix()
                zf.write(full, arcname=arcname)
            meta_arc = f"{prefix}/{MANIFEST_NAME}" if prefix else MANIFEST_NAME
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
        (output / MANIFEST_NAME).write_bytes(meta_bytes)
        manifest["output"] = str(output)
        manifest["format"] = "dir"
        return manifest

    raise ValueError(f"Unsupported format: {fmt!r}")


def _looks_like_bundle(output: Path) -> bool:
    if output.is_file() and zipfile.is_zipfile(output):
        return True
    return output.is_dir() and (output / MANIFEST_NAME).is_file()


def _listed_bundle_members(files: dict[str, Any], *, prefix: str, manifest_name: str) -> set[str]:
    listed = {manifest_name}
    for rel in files:
        listed.add(f"{prefix}/{rel}" if prefix else str(rel))
    return listed


def _extra_bundle_files(actual: set[str], listed: set[str]) -> list[str]:
    extras = sorted(name for name in actual if name not in listed)
    return extras


def _manifest_stats(meta: dict[str, Any]) -> dict[str, Any]:
    drafts = meta.get("excluded_dev_drafts")
    hashes = meta.get("baseline_hashes")
    return {
        "included_count": meta.get("included_count"),
        "excluded_dev_drafts": list(drafts) if isinstance(drafts, list) else [],
        "excluded_legacy_companion_count": int(meta.get("excluded_legacy_companion_count") or 0),
        "excluded_other_count": int(meta.get("excluded_other_count") or 0),
        "baseline_hashes": dict(hashes) if isinstance(hashes, dict) else {},
        "secret_scan_clean": bool(meta.get("secret_scan_clean")),
    }


def verify_exported_bundle(
    output: Path,
    *,
    prefix: str = "layered-memory-submission",
) -> dict[str, Any]:
    """Re-hash every exported file against SUBMISSION-MANIFEST.json."""
    target = output.resolve()
    mismatches: list[str] = []
    checked = 0

    if target.is_file():
        if not zipfile.is_zipfile(target):
            raise ValueError(f"verify target is not a zip archive: {target}")
        with zipfile.ZipFile(target, "r") as zf:
            names = set(zf.namelist())
            meta_arc = f"{prefix}/{MANIFEST_NAME}" if prefix else MANIFEST_NAME
            if meta_arc not in names:
                # Fall back to any manifest member so empty prefixes still verify.
                candidates = [n for n in names if n.endswith(MANIFEST_NAME)]
                if not candidates:
                    raise ValueError(f"{MANIFEST_NAME} missing from {target}")
                meta_arc = candidates[0]
                prefix = meta_arc[: -len(MANIFEST_NAME)].rstrip("/")
            meta = json.loads(zf.read(meta_arc).decode("utf-8"))
            files = meta.get("files")
            if not isinstance(files, dict) or not files:
                raise ValueError(f"{MANIFEST_NAME} is missing per-file SHA-256 hashes")
            for rel, expected in files.items():
                arcname = f"{prefix}/{rel}" if prefix else rel
                if arcname not in names:
                    mismatches.append(f"missing {rel}")
                    continue
                got = _sha256_bytes(zf.read(arcname))
                checked += 1
                if got != expected:
                    mismatches.append(f"hash mismatch {rel}")
            actual_files = {name for name in names if name and not name.endswith("/")}
            extras = _extra_bundle_files(
                actual_files,
                _listed_bundle_members(files, prefix=prefix, manifest_name=meta_arc),
            )
            for extra in extras:
                mismatches.append(f"unlisted extra file {extra}")
    elif target.is_dir():
        meta_path = target / MANIFEST_NAME
        if not meta_path.is_file():
            raise ValueError(f"{MANIFEST_NAME} missing from {target}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        files = meta.get("files")
        if not isinstance(files, dict) or not files:
            raise ValueError(f"{MANIFEST_NAME} is missing per-file SHA-256 hashes")
        for rel, expected in files.items():
            path = target / rel
            if not path.is_file():
                mismatches.append(f"missing {rel}")
                continue
            got = _sha256_file(path)
            checked += 1
            if got != expected:
                mismatches.append(f"hash mismatch {rel}")
        actual_files = {
            path.relative_to(target).as_posix()
            for path in target.rglob("*")
            if path.is_file()
        }
        extras = _extra_bundle_files(
            actual_files,
            _listed_bundle_members(files, prefix="", manifest_name=MANIFEST_NAME),
        )
        for extra in extras:
            mismatches.append(f"unlisted extra file {extra}")
    else:
        raise ValueError(f"verify target does not exist: {target}")

    result = {
        "ok": not mismatches,
        "checked": checked,
        "mismatches": mismatches,
        "output": str(target),
        **_manifest_stats(meta),
    }
    if mismatches:
        raise RuntimeError(
            "submission bundle verification failed: " + "; ".join(mismatches[:8])
        )
    return result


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
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing non-empty output directory (--format dir only).",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Re-hash every exported file against SUBMISSION-MANIFEST.json.",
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
        output = args.output.resolve()
        verify_existing = bool(args.verify and _looks_like_bundle(output) and not args.force)
        if verify_existing:
            try:
                verified = verify_exported_bundle(output, prefix=args.prefix)
            except (RuntimeError, ValueError) as exc:
                print(f"VERIFY FAILED: {exc}", file=sys.stderr)
                return 1
            result = {
                "included_count": verified.get("included_count") or verified["checked"],
                "excluded_dev_drafts": list(verified.get("excluded_dev_drafts") or []),
                "excluded_legacy_companion_count": int(
                    verified.get("excluded_legacy_companion_count") or 0
                ),
                "excluded_other_count": int(verified.get("excluded_other_count") or 0),
                "baseline_hashes": dict(verified.get("baseline_hashes") or {}),
                "secret_scan_clean": bool(verified.get("secret_scan_clean")),
                "output": str(output),
                "format": "zip" if output.is_file() else "dir",
                "verified": True,
                "checked": verified["checked"],
            }
        else:
            try:
                result = export_bundle(
                    root,
                    output=output,
                    fmt=args.format,
                    prefix=args.prefix,
                    include_legacy_companion=args.include_legacy_companion,
                    force=args.force,
                )
            except ValueError as exc:
                print(f"EXPORT REFUSED: {exc}", file=sys.stderr)
                return 1
            if args.verify:
                try:
                    verified = verify_exported_bundle(output, prefix=args.prefix)
                except (RuntimeError, ValueError) as exc:
                    print(f"VERIFY FAILED: {exc}", file=sys.stderr)
                    return 1
                result["verified"] = True
                result["checked"] = verified["checked"]

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        mode = "DRY-RUN" if result.get("dry_run") else result.get("format", "").upper()
        print(
            f"[{mode}] included={result['included_count']} "
            f"excluded_drafts={len(result['excluded_dev_drafts'])} "
            f"excluded_legacy={result.get('excluded_legacy_companion_count', 0)} "
            f"excluded_other={result['excluded_other_count']}"
        )
        hashes = result.get("baseline_hashes") or {}
        up = str(hashes.get("upstream_sha256") or "")
        svc = str(hashes.get("service_sha256") or "")
        if up and svc:
            print(f"  upstream_sha256={up[:16]}... service_sha256={svc[:16]}... OK")
        if result.get("output"):
            print(f"  output={result['output']}")
        if result.get("archive_sha256"):
            print(f"  sha256={result['archive_sha256']} ({result['archive_bytes']} bytes)")
        if result.get("verified"):
            print(f"  verify=OK checked={result.get('checked')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
