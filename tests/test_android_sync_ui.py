# SPDX-License-Identifier: MIT
"""Native Android Storage Access Framework sync UI and bounded document I/O."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from layered_memory import Draft
from layered_memory.sync_bundle import verify_sync_bundle


ROOT = Path(__file__).resolve().parents[1]
STANDALONE = ROOT / "android-standalone"
APP = STANDALONE / "app"
JAVA = APP / "src" / "main" / "java" / "com" / "layeredmemory" / "standalone"
MANIFEST = APP / "src" / "main" / "AndroidManifest.xml"
LAYOUT = APP / "src" / "main" / "res" / "layout" / "activity_main.xml"
STRINGS = APP / "src" / "main" / "res" / "values" / "strings.xml"
RUNTIME = APP / "src" / "main" / "python" / "mobile_runtime.py"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _load_runtime():
    runtime_dir = str(RUNTIME.parent)
    src_dir = str(ROOT / "src")
    for entry in (runtime_dir, src_dir):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    import mobile_runtime

    return mobile_runtime


class AndroidNativeSyncUiTests(unittest.TestCase):
    def test_native_sync_actions_use_saf_without_storage_permissions(self) -> None:
        layout = _read(LAYOUT)
        strings = _read(STRINGS)
        activity = _read(JAVA / "MainActivity.java")
        panel = _read(JAVA / "SyncBundlePanel.java")
        io_src = _read(JAVA / "SyncBundleIo.java")
        root = ET.parse(MANIFEST).getroot()
        permissions = {
            node.attrib.get(f"{ANDROID_NS}name") for node in root.findall("uses-permission")
        }
        self.assertNotIn("android.permission.READ_EXTERNAL_STORAGE", permissions)
        self.assertNotIn("android.permission.WRITE_EXTERNAL_STORAGE", permissions)
        self.assertNotIn("android.permission.MANAGE_EXTERNAL_STORAGE", permissions)
        self.assertIn("btn_sync_export", layout)
        self.assertIn("btn_sync_import", layout)
        self.assertIn("btn_sync_apply", layout)
        self.assertIn("sync_conflict_policy", layout)
        self.assertIn("sync_policy_skip", layout)
        self.assertIn("Export sync bundle (.json)", strings)
        self.assertIn("Open sync bundle", strings)
        self.assertIn("Intent.ACTION_CREATE_DOCUMENT", panel)
        self.assertIn("Intent.ACTION_OPEN_DOCUMENT", panel)
        self.assertIn("preview_sync_import", panel)
        self.assertIn("apply_sync_import", panel)
        self.assertIn("export_sync_bundle", panel)
        self.assertIn("export_sync_bundle_json", panel)
        self.assertIn("callText", panel)
        self.assertNotIn("exported.toString(2)", panel)
        self.assertIn("AlertDialog", panel)
        self.assertIn("sync_apply_confirm", panel)
        self.assertIn("conflictPolicy = \"skip\"", panel)
        self.assertIn("MAX_BUNDLE_BYTES = 1_048_576", io_src)
        self.assertIn("readBounded", io_src)
        self.assertIn("CodingErrorAction.REPORT", io_src)
        self.assertIn("syncPanel.onActivityResult", activity)
        self.assertIn("ACTION_SEND", activity)
        self.assertIn("__studyReceiveNativeInput", activity)
        self.assertIn("btn_share_to_study", _read(LAYOUT))

    def test_native_sync_lifecycle_cancellation_and_no_logging(self) -> None:
        activity = _read(JAVA / "MainActivity.java")
        panel = _read(JAVA / "SyncBundlePanel.java")
        io_src = _read(JAVA / "SyncBundleIo.java")
        self.assertIn("onSaveInstanceState", activity)
        self.assertIn("syncPanel.saveState", activity)
        self.assertIn("isChangingConfigurations()", panel)
        self.assertIn("RESULT_OK", panel)
        self.assertIn("sync_cancelled", panel)
        self.assertIn("getNoBackupFilesDir()", panel)
        self.assertIn("WORKER.execute", panel)
        self.assertNotIn("Log.", panel)
        self.assertNotIn("Log.", io_src)
        self.assertNotIn("logcat", panel.lower())
        self.assertNotIn("operator_token", panel.lower())
        readme = _read(STANDALONE / "README.md")
        self.assertIn("ACTION_CREATE_DOCUMENT", readme)
        self.assertIn("ACTION_OPEN_DOCUMENT", readme)
        self.assertIn("Send to StudyLedger Draft", readme)

    def test_host_sync_bundle_io_enforces_bounds_and_utf8(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if javac is None or java is None:
            self.skipTest("javac/java are required for host SyncBundleIo checks")
        io_src = JAVA / "SyncBundleIo.java"
        test_src = STANDALONE / "tools" / "SyncBundleIoTest.java"
        with tempfile.TemporaryDirectory(prefix="lm-sync-io-") as temp:
            compiled = subprocess.run(
                [javac, "-encoding", "UTF-8", "-d", temp, str(io_src), str(test_src)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run(
                [java, "-cp", temp, "com.layeredmemory.standalone.SyncBundleIoTest"],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("SyncBundleIoTest OK", ran.stdout)

    def test_mobile_runtime_preview_rejects_tampered_and_invalid_payloads(self) -> None:
        runtime = _load_runtime()
        temp = tempfile.TemporaryDirectory(prefix="lm-android-sync-ui-")
        self.addCleanup(temp.cleanup)
        db_path = Path(temp.name) / "android-sync-ui.db"
        self.addCleanup(runtime.stop_server)
        status = runtime.init_and_start_server(str(db_path), "127.0.0.1", 0)
        self.assertTrue(status["ok"], status)
        recorded = runtime.record_point("午饭", "猪脚饭", "android-sync-ui-meal")
        consolidated = runtime.consolidate_memory(
            recorded["point_id"],
            summary="猪脚饭 dinner",
            fact_key="meal",
        )
        self.assertTrue(consolidated["ok"], consolidated)
        exported = runtime.export_sync_bundle()
        self.assertTrue(verify_sync_bundle(exported)["valid"])
        tampered = json.loads(json.dumps(exported))
        tampered["items"][0]["summary"] = "tampered phone summary"
        with self.assertRaises(ValueError):
            runtime.preview_sync_import(json.dumps(tampered, ensure_ascii=False))
        with self.assertRaises(ValueError):
            runtime.preview_sync_import("{not-json")
        preview = runtime.preview_sync_import(json.dumps(exported, ensure_ascii=False))
        self.assertEqual(preview["identical"], 1)
        source = _read(RUNTIME)
        self.assertIn("never logs bundle contents or operator tokens", source)
        self.assertIn("def export_sync_bundle_json", source)
        self.assertNotIn("Log.d", source)

    def _seed_runtime_memory(self, runtime: object, *, now: float, key: str) -> None:
        service = runtime._STATE["service"]
        access = runtime._access()
        point = service.record_point(access, key, key + " body", source_key=key, now=now)
        admission = service.consolidate(
            access,
            point,
            Draft(key + " summary", key),
            admission_score=1,
            now=now,
        )
        self.assertIsNotNone(admission.memory_id)

    def test_native_runtime_json_round_trip_integral_and_fractional_timestamps(self) -> None:
        runtime = _load_runtime()
        temp = tempfile.TemporaryDirectory(prefix="lm-android-sync-ts-")
        self.addCleanup(temp.cleanup)
        self.addCleanup(runtime.stop_server)

        for label, now in (("integral", 1798565094.0), ("fractional", 1798565094.25)):
            db_path = Path(temp.name) / f"{label}.db"
            runtime.stop_server()
            status = runtime.init_and_start_server(str(db_path), "127.0.0.1", 0)
            self.assertTrue(status["ok"], status)
            self._seed_runtime_memory(runtime, now=now, key=f"meal-{label}")
            dumped = runtime.export_sync_bundle_json()
            self.assertIsInstance(dumped, str)
            self.assertTrue(verify_sync_bundle(dumped)["valid"], dumped)
            started = json.loads(dumped)["items"][0]["started"]
            self.assertEqual(started, now)
            if label == "integral":
                self.assertIn("1798565094.0", dumped)
                rewritten = _js_rewrite_integral_floats(dumped)
                self.assertNotEqual(rewritten, dumped)
                rejected = verify_sync_bundle(rewritten)
                self.assertFalse(rejected["valid"])
                self.assertTrue(
                    any("sha256 mismatch" in error for error in rejected["errors"])
                )
            preview = runtime.preview_sync_import(dumped)
            self.assertTrue(preview["ok"], preview)
            self.assertEqual(preview["identical"], 1)


def _js_rewrite_integral_floats(text: str) -> str:
    def convert(value: object) -> object:
        if isinstance(value, float) and value.is_integer():
            return int(value)
        if isinstance(value, dict):
            return {str(key): convert(item) for key, item in value.items()}
        if isinstance(value, list):
            return [convert(item) for item in value]
        return value

    return json.dumps(convert(json.loads(text)), ensure_ascii=False)


if __name__ == "__main__":
    unittest.main()
