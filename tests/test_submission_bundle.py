# SPDX-License-Identifier: MIT
"""Tests for scripts/export_submission_bundle.py."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "export_submission_bundle.py"
VERIFY_SCRIPT = ROOT / "scripts" / "verify_all.py"


def _load_exporter():
    spec = importlib.util.spec_from_file_location("export_submission_bundle", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_verify_all():
    spec = importlib.util.spec_from_file_location("verify_all", VERIFY_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


def _make_mini_repo(tmp: Path) -> Path:
    repo = tmp / "repo"
    (repo / "upstream").mkdir(parents=True)
    (repo / "src" / "layered_memory").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    shutil.copy2(ROOT / "upstream" / "layered_memory.py", repo / "upstream" / "layered_memory.py")
    shutil.copy2(ROOT / "src" / "layered_memory" / "service.py", repo / "src" / "layered_memory" / "service.py")
    shutil.copy2(ROOT / "scripts" / "baseline_hashes.sh", repo / "scripts" / "baseline_hashes.sh")
    (repo / "README.md").write_text("mini submission repo\n", encoding="utf-8")
    _git(repo, "init")
    _git(repo, "add", "-A")
    return repo


class SubmissionBundleTests(unittest.TestCase):
    def test_dry_run_manifest_excludes_drafts_and_keeps_core(self) -> None:
        exporter = _load_exporter()
        manifest = exporter.build_manifest(ROOT)
        self.assertTrue(manifest["baseline_hashes"]["verified"])
        self.assertTrue(manifest["secret_scan_clean"])
        included = set(manifest["included_files"])
        excluded = set(manifest["excluded_dev_drafts"])
        for must_exclude in (
            "NIGHTLOG.md",
            "REVIEW-QWEN.md",
            "ACCEPTANCE-DRAFT.md",
            "REVIEW-INDEX.md",
            "RELEASING.md",
        ):
            self.assertNotIn(must_exclude, included)
            self.assertIn(must_exclude, excluded)
        self.assertFalse(any(p.startswith("notes/") for p in included))
        self.assertFalse(any(p.startswith("coverage-report/") for p in included))
        self.assertFalse(any(p.startswith("android/") for p in included))
        self.assertGreater(manifest["excluded_legacy_companion_count"], 0)
        with_legacy = exporter.build_manifest(ROOT, include_legacy_companion=True)
        self.assertIn("android/build_apk.sh", set(with_legacy["included_files"]))
        self.assertEqual(with_legacy["excluded_legacy_companion_count"], 0)
        for must_include in (
            "README.md",
            "docs/PROVENANCE.md",
            "docs/STUDYLEDGER.md",
            "upstream/layered_memory.py",
            "src/layered_memory/service.py",
            "src/layered_memory/study_assets/study_ui.css",
            "src/layered_memory/study_assets/study_ui_store.js",
            "src/layered_memory/study_assets/study_ui_views_core.js",
            "src/layered_memory/study_assets/study_ui_views_tools.js",
            "src/layered_memory/study_assets/study_ui_events.js",
        ):
            self.assertIn(must_include, included)
        self.assertEqual(set(manifest["files"]), included)

    def test_export_zip_creates_verified_archive(self) -> None:
        exporter = _load_exporter()
        with tempfile.TemporaryDirectory(prefix="lm-sub-bundle-") as tmp:
            out_zip = Path(tmp) / "submission.zip"
            result = exporter.export_bundle(ROOT, output=out_zip, fmt="zip")
            self.assertTrue(out_zip.is_file())
            self.assertEqual(result["format"], "zip")
            digest = hashlib.sha256(out_zip.read_bytes()).hexdigest()
            self.assertEqual(result["archive_sha256"], digest)
            with zipfile.ZipFile(out_zip, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("layered-memory-submission/SUBMISSION-MANIFEST.json", names)
                self.assertIn("layered-memory-submission/README.md", names)
                self.assertNotIn("layered-memory-submission/NIGHTLOG.md", names)
                self.assertNotIn("layered-memory-submission/REVIEW-QWEN.md", names)
                self.assertNotIn("layered-memory-submission/ACCEPTANCE-DRAFT.md", names)
                self.assertNotIn("layered-memory-submission/REVIEW-INDEX.md", names)
                self.assertNotIn("layered-memory-submission/RELEASING.md", names)
                self.assertFalse(any("/notes/" in n for n in names))
                self.assertFalse(any("/coverage-report/" in n for n in names))
                self.assertFalse(any(n.startswith("layered-memory-submission/android/") for n in names))
                meta = json.loads(
                    zf.read("layered-memory-submission/SUBMISSION-MANIFEST.json").decode("utf-8")
                )
                self.assertEqual(meta["included_count"], result["included_count"])
                self.assertTrue(meta["baseline_hashes"]["verified"])
                self.assertIn("README.md", meta["files"])
            verified = exporter.verify_exported_bundle(out_zip)
            self.assertTrue(verified["ok"])
            self.assertEqual(verified["checked"], result["included_count"])

    def test_dir_export_refuses_repo_root_parent_and_git(self) -> None:
        exporter = _load_exporter()
        with self.assertRaises(ValueError) as root_ctx:
            exporter.export_bundle(ROOT, output=ROOT, fmt="dir")
        self.assertIn("repository root", str(root_ctx.exception))
        with self.assertRaises(ValueError) as parent_ctx:
            exporter.export_bundle(ROOT, output=ROOT.parent, fmt="dir")
        self.assertIn("parent of the repository root", str(parent_ctx.exception))
        git_target = ROOT / ".git" / "lm-phase8-should-refuse"
        with self.assertRaises(ValueError) as git_ctx:
            exporter.export_bundle(ROOT, output=git_target, fmt="dir")
        self.assertIn(".git", str(git_ctx.exception))
        self.assertFalse(git_target.exists())

    def test_dir_export_requires_force_for_nonempty_and_allows_empty(self) -> None:
        exporter = _load_exporter()
        with tempfile.TemporaryDirectory(prefix="lm-sub-dir-") as tmp:
            empty = Path(tmp) / "empty-out"
            empty.mkdir()
            result = exporter.export_bundle(ROOT, output=empty, fmt="dir")
            self.assertEqual(result["format"], "dir")
            self.assertTrue((empty / "README.md").is_file())
            self.assertTrue((empty / "SUBMISSION-MANIFEST.json").is_file())

            occupied = Path(tmp) / "occupied-out"
            occupied.mkdir()
            (occupied / "keep-me.txt").write_text("stay\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                exporter.export_bundle(ROOT, output=occupied, fmt="dir")
            self.assertIn("--force", str(ctx.exception))
            self.assertTrue((occupied / "keep-me.txt").is_file())

            forced = exporter.export_bundle(ROOT, output=occupied, fmt="dir", force=True)
            self.assertEqual(forced["format"], "dir")
            self.assertFalse((occupied / "keep-me.txt").exists())
            self.assertTrue((occupied / "README.md").is_file())

    def test_cli_help_documents_force_and_verify(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--help"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--force", proc.stdout)
        self.assertIn("--verify", proc.stdout)

    def test_env_variants_are_excluded_but_templates_are_kept(self) -> None:
        exporter = _load_exporter()
        self.assertEqual(exporter._should_exclude(Path(".env.local")), "sensitive_or_os")
        self.assertEqual(exporter._should_exclude(Path(".env.production")), "sensitive_or_os")
        self.assertEqual(exporter._should_exclude(Path(".env.development")), "sensitive_or_os")
        self.assertEqual(exporter._should_exclude(Path(".env.test")), "sensitive_or_os")
        self.assertIsNone(exporter._should_exclude(Path(".env.example")))
        self.assertIsNone(exporter._should_exclude(Path(".env.sample")))

        with tempfile.TemporaryDirectory(prefix="lm-sub-env-") as tmp:
            repo = _make_mini_repo(Path(tmp))
            (repo / ".env.local").write_text("SECRET=1\n", encoding="utf-8")
            (repo / ".env.production").write_text("SECRET=2\n", encoding="utf-8")
            (repo / ".env.example").write_text("SECRET=\n", encoding="utf-8")
            (repo / ".env.sample").write_text("SECRET=\n", encoding="utf-8")
            _git(repo, "add", "-A")
            manifest = exporter.build_manifest(repo)
            included = set(manifest["included_files"])
            self.assertNotIn(".env.local", included)
            self.assertNotIn(".env.production", included)
            self.assertIn(".env.example", included)
            self.assertIn(".env.sample", included)

    def test_secret_re_matches_expanded_key_patterns(self) -> None:
        exporter = _load_exporter()
        begin = "-----BEGIN "
        end = "-----"
        samples = (
            "sk-" + ("A" * 20),
            "AIza" + ("B" * 35),
            "ghp_" + ("C" * 36),
            "github_pat_" + ("D" * 22),
            begin + "DSA PRIVATE KEY" + end,
            begin + "EC PRIVATE KEY" + end,
            begin + "OPENSSH PRIVATE KEY" + end,
            begin + "ENCRYPTED PRIVATE KEY" + end,
        )
        for sample in samples:
            self.assertIsNotNone(exporter.SECRET_RE.search(sample), sample)

        with tempfile.TemporaryDirectory(prefix="lm-sub-secret-") as tmp:
            repo = _make_mini_repo(Path(tmp))
            leak = repo / "leak.txt"
            leak.write_text("token sk-" + ("Z" * 24) + "\n", encoding="utf-8")
            _git(repo, "add", "-A")
            with self.assertRaises(RuntimeError) as ctx:
                exporter.build_manifest(repo)
            self.assertIn("Secret-like pattern", str(ctx.exception))

    def test_htmlcov_is_excluded_but_docs_html_is_kept(self) -> None:
        exporter = _load_exporter()
        self.assertEqual(
            exporter._should_exclude(Path("coverage-report/htmlcov/index.html")),
            "internal_or_cache_dir",
        )
        self.assertIsNone(exporter._should_exclude(Path("docs/html/index.html")))
        self.assertNotIn("html", exporter.EXCLUDED_DIR_PARTS)
        self.assertIn("htmlcov", exporter.EXCLUDED_DIR_PARTS)

        with tempfile.TemporaryDirectory(prefix="lm-sub-html-") as tmp:
            repo = _make_mini_repo(Path(tmp))
            docs_html = repo / "docs" / "html"
            docs_html.mkdir(parents=True)
            (docs_html / "index.html").write_text("<html>docs</html>\n", encoding="utf-8")
            cov = repo / "htmlcov"
            cov.mkdir()
            (cov / "index.html").write_text("<html>coverage</html>\n", encoding="utf-8")
            _git(repo, "add", "-A")
            included = set(exporter.build_manifest(repo)["included_files"])
            self.assertIn("docs/html/index.html", included)
            self.assertNotIn("htmlcov/index.html", included)

    def test_verify_detects_manifest_mismatch_and_cli_exits_nonzero(self) -> None:
        exporter = _load_exporter()
        with tempfile.TemporaryDirectory(prefix="lm-sub-verify-") as tmp:
            out_dir = Path(tmp) / "bundle"
            exporter.export_bundle(ROOT, output=out_dir, fmt="dir")
            ok = exporter.verify_exported_bundle(out_dir)
            self.assertTrue(ok["ok"])
            readme = out_dir / "README.md"
            readme.write_text(readme.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                exporter.verify_exported_bundle(out_dir)
            self.assertIn("hash mismatch", str(ctx.exception))
            code = exporter.main(["--root", str(ROOT), "--output", str(out_dir), "--verify"])
            self.assertEqual(code, 1)

            out_zip = Path(tmp) / "bundle.zip"
            code_ok = exporter.main(
                ["--root", str(ROOT), "--output", str(out_zip), "--verify"]
            )
            self.assertEqual(code_ok, 0)
            self.assertTrue(out_zip.is_file())

    def test_verify_json_propagates_manifest_stats(self) -> None:
        exporter = _load_exporter()
        expected = exporter.build_manifest(ROOT)
        with tempfile.TemporaryDirectory(prefix="lm-sub-verify-json-") as tmp:
            out_zip = Path(tmp) / "bundle.zip"
            exporter.export_bundle(ROOT, output=out_zip, fmt="zip")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--root",
                    str(ROOT),
                    "--output",
                    str(out_zip),
                    "--verify",
                    "--json",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["verified"])
            self.assertEqual(payload["included_count"], expected["included_count"])
            self.assertEqual(payload["excluded_dev_drafts"], expected["excluded_dev_drafts"])
            self.assertEqual(
                payload["excluded_legacy_companion_count"],
                expected["excluded_legacy_companion_count"],
            )
            self.assertGreater(payload["excluded_legacy_companion_count"], 0)
            self.assertEqual(payload["excluded_other_count"], expected["excluded_other_count"])
            self.assertEqual(payload["baseline_hashes"], expected["baseline_hashes"])
            self.assertTrue(payload["baseline_hashes"]["upstream_sha256"])
            self.assertTrue(payload["baseline_hashes"]["service_sha256"])
            verified = exporter.verify_exported_bundle(out_zip)
            self.assertEqual(verified["excluded_dev_drafts"], expected["excluded_dev_drafts"])
            self.assertEqual(
                verified["excluded_legacy_companion_count"],
                expected["excluded_legacy_companion_count"],
            )
            self.assertEqual(verified["baseline_hashes"], expected["baseline_hashes"])

    def test_verify_rejects_unlisted_extra_file_in_archive_and_directory(self) -> None:
        exporter = _load_exporter()
        with tempfile.TemporaryDirectory(prefix="lm-sub-extra-") as tmp:
            out_dir = Path(tmp) / "bundle"
            exporter.export_bundle(ROOT, output=out_dir, fmt="dir")
            extra_dir_file = out_dir / "UNLISTED-EXTRA.txt"
            extra_dir_file.write_text("not in manifest\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as dir_ctx:
                exporter.verify_exported_bundle(out_dir)
            self.assertIn("unlisted extra file", str(dir_ctx.exception))
            self.assertIn("UNLISTED-EXTRA.txt", str(dir_ctx.exception))
            dir_code = exporter.main(["--root", str(ROOT), "--output", str(out_dir), "--verify"])
            self.assertEqual(dir_code, 1)

            out_zip = Path(tmp) / "bundle.zip"
            exporter.export_bundle(ROOT, output=out_zip, fmt="zip")
            with zipfile.ZipFile(out_zip, mode="a") as zf:
                zf.writestr("layered-memory-submission/UNLISTED-EXTRA.txt", "not in manifest\n")
            with self.assertRaises(RuntimeError) as zip_ctx:
                exporter.verify_exported_bundle(out_zip)
            self.assertIn("unlisted extra file", str(zip_ctx.exception))
            self.assertIn("UNLISTED-EXTRA.txt", str(zip_ctx.exception))
            zip_code = exporter.main(["--root", str(ROOT), "--output", str(out_zip), "--verify"])
            self.assertEqual(zip_code, 1)


class VerifyAllSubmissionBundleGateTests(unittest.TestCase):
    def test_check_submission_bundle_verifies_live_repository_archive(self) -> None:
        verify_all = _load_verify_all()
        payload = verify_all.check_submission_bundle(ROOT)
        self.assertTrue(payload["verified"])
        self.assertTrue(payload["secret_scan_clean"])
        self.assertGreater(payload["included_count"], 0)
        self.assertEqual(payload["checked"], payload["included_count"])
        expected_up, expected_svc = verify_all.load_baseline_hashes(ROOT)
        self.assertEqual(payload["baseline_hashes"]["upstream_sha256"], expected_up)
        self.assertEqual(payload["baseline_hashes"]["service_sha256"], expected_svc)
        self.assertGreater(payload["archive_bytes"], 0)
        self.assertRegex(payload["archive_sha256"], r"^[0-9a-f]{64}$")

    def test_check_submission_bundle_propagates_exporter_nonzero_exit(self) -> None:
        verify_all = _load_verify_all()
        failed = subprocess.CompletedProcess(
            args=[sys.executable, str(SCRIPT)],
            returncode=1,
            stdout="",
            stderr="EXPORT REFUSED: simulated exporter failure\n",
        )
        with unittest.mock.patch.object(verify_all.subprocess, "run", return_value=failed):
            with self.assertRaises(RuntimeError) as ctx:
                verify_all.check_submission_bundle(ROOT)
        self.assertIn("exited with code 1", str(ctx.exception))

    def test_check_submission_bundle_rejects_verified_false(self) -> None:
        verify_all = _load_verify_all()
        expected_up, expected_svc = verify_all.load_baseline_hashes(ROOT)
        payload = {
            "verified": False,
            "secret_scan_clean": True,
            "checked": 3,
            "included_count": 3,
            "baseline_hashes": {
                "upstream_sha256": expected_up,
                "service_sha256": expected_svc,
                "verified": True,
            },
            "archive_bytes": 128,
            "archive_sha256": "a" * 64,
        }
        reported = subprocess.CompletedProcess(
            args=[sys.executable, str(SCRIPT)],
            returncode=0,
            stdout=json.dumps(payload),
            stderr="",
        )
        with unittest.mock.patch.object(verify_all.subprocess, "run", return_value=reported):
            with self.assertRaises(RuntimeError) as ctx:
                verify_all.check_submission_bundle(ROOT)
        self.assertIn("verified is not True", str(ctx.exception))

    def test_submission_bundle_readme_docs_have_no_dead_excluded_links(self) -> None:
        import re

        exporter = _load_exporter()
        link_re = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
        excluded = set(exporter.EXCLUDED_EXACT_FILES)
        for rel in (Path("README.md"), Path("docs/README.md")):
            text = (ROOT / rel).read_text(encoding="utf-8")
            dead: list[str] = []
            for target in link_re.findall(text):
                if "://" in target or target.startswith("mailto:"):
                    continue
                resolved = (rel.parent / target).as_posix()
                parts: list[str] = []
                for part in resolved.split("/"):
                    if part in ("", "."):
                        continue
                    if part == "..":
                        if parts:
                            parts.pop()
                    else:
                        parts.append(part)
                norm = "/".join(parts)
                if norm in excluded:
                    dead.append(f"{rel.as_posix()} -> {target}")
            self.assertEqual(dead, [], f"Dead links to excluded bundle files: {dead}")


if __name__ == "__main__":
    unittest.main()
