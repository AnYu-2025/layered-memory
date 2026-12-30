# SPDX-License-Identifier: MIT
"""Tests for scripts/export_submission_bundle.py."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "export_submission_bundle.py"


def _load_exporter():
    spec = importlib.util.spec_from_file_location("export_submission_bundle", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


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


if __name__ == "__main__":
    unittest.main()
