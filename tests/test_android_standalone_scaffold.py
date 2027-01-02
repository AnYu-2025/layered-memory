# SPDX-License-Identifier: MIT
"""Standalone Chaquopy Android scaffold: Gradle, mobile_runtime, manifest, CI."""

from __future__ import annotations

import ast
import json
import py_compile
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from layered_memory import APP_ID, SCHEMA_VERSION, __version__


ROOT = Path(__file__).resolve().parents[1]
STANDALONE = ROOT / "android-standalone"
APP = STANDALONE / "app"
MANIFEST = APP / "src" / "main" / "AndroidManifest.xml"
RUNTIME = APP / "src" / "main" / "python" / "mobile_runtime.py"
GRADLE_APP = APP / "build.gradle"
WORKFLOW = ROOT / ".github" / "workflows" / "android-apk.yml"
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


class AndroidStandaloneScaffoldTests(unittest.TestCase):
    def test_gradle_chaquopy_includes_live_engine_without_vendoring(self) -> None:
        settings = _read(STANDALONE / "settings.gradle")
        root_gradle = _read(STANDALONE / "build.gradle")
        app_gradle = _read(GRADLE_APP)
        self.assertIn("com.chaquo.python", root_gradle)
        self.assertIn("com.android.application", root_gradle)
        self.assertIn('id "com.chaquo.python"', app_gradle)
        self.assertIn("com.layeredmemory.standalone", app_gradle)
        self.assertIn("minSdk 24", app_gradle)
        self.assertIn("targetSdk 34", app_gradle)
        self.assertIn("arm64-v8a", app_gradle)
        self.assertIn("x86_64", app_gradle)
        self.assertIn("extractPackages", app_gradle)
        self.assertIn("layered_memory", app_gradle)
        self.assertIn('version = "3.12"', app_gradle)
        self.assertIn("srcDir(layeredMemorySrc)", app_gradle)
        self.assertIn('new File(repoRoot, "src")', app_gradle)
        self.assertIn("syncLayeredMemoryEngine", app_gradle)
        self.assertIn("include(\":app\")", settings)
        vendored = [
            path
            for path in STANDALONE.rglob("layered_memory/service.py")
            if "build" not in path.parts and ".gradle" not in path.parts
        ]
        self.assertEqual(vendored, [])
        self.assertTrue((ROOT / "src" / "layered_memory" / "service.py").is_file())
        self.assertTrue((ROOT / "src" / "layered_memory" / "web.py").is_file())
        self.assertEqual(__version__, "0.4.2")
        self.assertEqual(SCHEMA_VERSION, 4)
        self.assertEqual(APP_ID, 0x4D454D33)

    def test_mobile_runtime_syntax_and_schema_v4_bridge(self) -> None:
        py_compile.compile(str(RUNTIME), doraise=True)
        tree = ast.parse(_read(RUNTIME), filename=str(RUNTIME))
        defined = {
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for name in (
            "init_and_start_server",
            "record_point",
            "consolidate_memory",
            "confirm_memory",
            "search_memories",
            "preview_decay",
            "run_doctor",
            "prepare_backup",
            "export_snapshot",
            "record_shared_text",
            "verify_claim",
            "runtime_status",
            "inspect_schema",
            "stop_server",
        ):
            self.assertIn(name, defined)
        source = _read(RUNTIME)
        self.assertIn("from layered_memory.web import create_server", source)
        self.assertIn("MemoryService", source)
        self.assertIn("0x4D454D33", source)
        self.assertNotIn("pip install", source)

        runtime = _load_runtime()
        temp = tempfile.TemporaryDirectory(prefix="lm-standalone-")
        self.addCleanup(temp.cleanup)
        db_path = Path(temp.name) / "layered_memory.db"
        self.addCleanup(runtime.stop_server)
        status = runtime.init_and_start_server(str(db_path), "127.0.0.1", 0)
        self.assertTrue(status["ok"], status)
        self.assertEqual(status["schema_version"], 4)
        self.assertEqual(status["application_id"], 0x4D454D33)
        self.assertEqual(status["application_id_hex"], "0x4D454D33")
        self.assertTrue(str(status["url"]).startswith("http://127.0.0.1:"))
        self.assertGreater(int(status["port"]), 0)
        self.assertTrue(status["token"])

        db = sqlite3.connect(str(db_path))
        try:
            application_id = int(db.execute("PRAGMA application_id").fetchone()[0])
            user_version = int(db.execute("PRAGMA user_version").fetchone()[0])
        finally:
            db.close()
        self.assertEqual(application_id, 0x4D454D33)
        self.assertEqual(user_version, 4)

        recorded = runtime.record_point("晚饭", "猪脚饭 + roast pork", "standalone-meal")
        self.assertTrue(recorded["ok"])
        consolidated = runtime.consolidate_memory(
            recorded["point_id"],
            summary="猪脚饭 dinner",
            fact_key="meal",
        )
        self.assertTrue(consolidated["ok"], consolidated)
        confirmed = runtime.confirm_memory(consolidated["memory_id"], consolidated["version"])
        self.assertTrue(confirmed["ok"], confirmed)
        searched = runtime.search_memories("猪脚饭", 5)
        self.assertTrue(searched["ok"])
        self.assertGreaterEqual(searched["hit_count"], 1)
        self.assertIn(searched["hits"][0]["level"], {"L1", "L2", "L3"})
        preview = runtime.preview_decay()
        self.assertTrue(preview["ok"])
        self.assertIn("plan_id", preview)
        doctor = runtime.run_doctor()
        self.assertIn(doctor.get("status"), {"ok", "warn"})
        exported = runtime.export_snapshot(str(Path(temp.name) / "snaps"))
        self.assertTrue(exported["ok"], exported)
        self.assertTrue(Path(exported["path"]).is_file())
        shared = runtime.record_shared_text("shared 艇仔粥 from another app")
        self.assertTrue(shared["ok"], shared)
        recalled = runtime.search_memories("艇仔粥", 5)
        self.assertGreaterEqual(recalled["hit_count"], 1)
        confirmed_share = runtime.confirm_memory(
            shared["consolidate"]["memory_id"],
            shared["consolidate"]["version"],
        )
        self.assertTrue(confirmed_share["ok"], confirmed_share)
        grounded = runtime.verify_claim("shared 艇仔粥 from another app")
        self.assertTrue(grounded["ok"], grounded)
        self.assertIn(
            grounded["verdict"],
            {"supported", "weakly_supported", "contradicted", "ungrounded"},
        )
        self.assertEqual(grounded["verdict"], "supported")
        contradicted = runtime.verify_claim("shared 艇仔粥 from another app is not true")
        self.assertIn(contradicted["verdict"], {"contradicted", "weakly_supported", "ungrounded"})
        missing = runtime.verify_claim("quantum bananas orbit pluto")
        self.assertEqual(missing["verdict"], "ungrounded")

        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", int(status["port"]), timeout=10)
        try:
            conn.request("GET", "/api/health")
            resp = conn.getresponse()
            payload = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertTrue(payload["ok"])
            conn.request("GET", "/mobile")
            private = conn.getresponse()
            self.assertEqual(private.status, 401)
            self.assertNotIn(status["token"].encode("utf-8"), private.read())
            conn.request("GET", "/mobile", headers={"X-LM-Operator-Token": status["token"]})
            mobile = conn.getresponse()
            html = mobile.read().decode("utf-8")
            self.assertEqual(mobile.status, 200)
            self.assertIn("Watchlist & Alerts", html)
        finally:
            conn.close()

    def test_manifest_package_sdk_share_target_and_python_application(self) -> None:
        tree = ET.parse(MANIFEST)
        root = tree.getroot()
        uses_sdk = root.find("uses-sdk")
        self.assertIsNotNone(uses_sdk)
        assert uses_sdk is not None
        self.assertEqual(uses_sdk.attrib.get(f"{ANDROID_NS}minSdkVersion"), "24")
        self.assertEqual(uses_sdk.attrib.get(f"{ANDROID_NS}targetSdkVersion"), "34")
        permissions = {
            node.attrib.get(f"{ANDROID_NS}name") for node in root.findall("uses-permission")
        }
        self.assertIn("android.permission.INTERNET", permissions)
        app = root.find("application")
        self.assertIsNotNone(app)
        assert app is not None
        self.assertEqual(
            app.attrib.get(f"{ANDROID_NS}name"),
            "com.chaquo.python.android.PyApplication",
        )
        activity = app.find("activity")
        self.assertIsNotNone(activity)
        assert activity is not None
        self.assertEqual(activity.attrib.get(f"{ANDROID_NS}name"), ".MainActivity")
        self.assertEqual(activity.attrib.get(f"{ANDROID_NS}exported"), "true")
        actions = {
            action.attrib.get(f"{ANDROID_NS}name")
            for intent in activity.findall("intent-filter")
            for action in intent.findall("action")
        }
        mime_types = {
            data.attrib.get(f"{ANDROID_NS}mimeType")
            for intent in activity.findall("intent-filter")
            for data in intent.findall("data")
        }
        self.assertIn("android.intent.action.MAIN", actions)
        self.assertIn("android.intent.action.SEND", actions)
        self.assertIn("text/plain", mime_types)
        java = _read(APP / "src" / "main" / "java" / "com" / "layeredmemory" / "standalone" / "MainActivity.java")
        self.assertIn("Python.getInstance()", java)
        self.assertIn("mobile_runtime", java)
        self.assertIn("init_and_start_server", java)
        strings = _read(APP / "src" / "main" / "res" / "values" / "strings.xml")
        self.assertIn("R.string.engine_banner", java)
        self.assertIn("Standalone On-Device Python Engine (Schema v4)", strings)
        self.assertIn("ACTION_SEND", java)
        self.assertIn("WebView", java)
        self.assertIn("onRenderProcessGone", java)
        self.assertIn("/mobile", java)
        self.assertIn("R.string.workbench_webview_unavailable", java)
        self.assertIn("WebView unavailable", strings)
        layout = _read(APP / "src" / "main" / "res" / "layout" / "activity_main.xml")
        self.assertIn("workbench_host", layout)
        self.assertIn("engine_banner", layout)
        self.assertIn("Capture &amp; Consolidate", strings)
        self.assertIn("Recall &amp; Decay", strings)
        self.assertIn("@string/tab_workbench", layout)
        self.assertIn("Workbench", strings)

    def test_native_export_uses_private_staging_and_document_grants(self) -> None:
        root = ET.parse(MANIFEST).getroot()
        app = root.find("application")
        assert app is not None
        self.assertEqual(app.get(f"{ANDROID_NS}allowBackup"), "false")
        self.assertNotIn(f"{ANDROID_NS}debuggable", app.attrib)
        for entry in root.findall("uses-permission"):
            self.assertNotIn("EXTERNAL_STORAGE", entry.attrib[f"{ANDROID_NS}name"])
        package = APP / "src/main/java/com/layeredmemory/standalone"
        activity = _read(package / "MainActivity.java")
        export = _read(package / "BackupExport.java")
        self.assertIn('callJson("prepare_backup", directory.getAbsolutePath())', activity)
        self.assertNotIn('callJson("export_snapshot"', activity)
        self.assertIn('Collections.singletonMap("X-LM-Operator-Token", token)', activity)
        self.assertNotIn("Log.i(TAG, text)", activity)
        self.assertIn("getNoBackupFilesDir()", export)
        self.assertIn("FLAG_SECURE", export)
        self.assertIn("setSaveEnabled(false)", export)
        self.assertIn("Intent.ACTION_CREATE_DOCUMENT", export)
        self.assertIn("ContentResolver.SCHEME_CONTENT", export)
        self.assertNotIn("Log.", export)
        self.assertIn("bcprov-jdk15to18", _read(GRADLE_APP))
        self.assertIn(":app:checkBackupInterop", _read(WORKFLOW))

        with self.subTest("f5_on_device_lmb_verify_invariants"):
            verify_java = _read(package / "BackupVerifyJob.java")
            crypto_java = _read(package / "BackupEncryption.java")
            layout_xml = _read(APP / "src/main/res/layout/activity_main.xml")
            en_xml = _read(APP / "src/main/res/values/strings.xml")
            zh_xml = _read(APP / "src/main/res/values-zh-rCN/strings.xml")
            self.assertIn("SPDX-License-Identifier: MIT", verify_java)
            self.assertNotIn("Log.", verify_java)
            self.assertNotIn("Log.", crypto_java)
            self.assertIn("REQUEST = 1702", verify_java)
            self.assertIn("FLAG_SECURE", verify_java)
            self.assertIn("setSaveEnabled(false)", verify_java)
            self.assertIn("Intent.ACTION_OPEN_DOCUMENT", verify_java)
            self.assertIn("getNoBackupFilesDir()", verify_java)
            self.assertIn("BackupEncryption.decrypt", verify_java)
            self.assertIn("memory_pair_state", verify_java)
            self.assertIn("Arrays.fill(password, '\\0')", verify_java)
            self.assertIn("backupVerify.onActivityResult", activity)
            self.assertIn("backupVerify.destroy()", activity)
            self.assertIn("btn_verify_backup", layout_xml)
            self.assertIn("backup_verify_status", layout_xml)
            for key in (
                "verify_backup",
                "backup_verify_password_title",
                "backup_verify_password_msg",
                "backup_verify_action",
                "backup_verify_reading",
                "backup_verify_checking",
                "backup_verify_cancelled",
                "backup_verify_picker_failed",
                "backup_verify_too_large",
                "backup_verify_unknown_format",
                "backup_verify_auth_failed",
                "backup_verify_invalid_archive",
                "backup_verify_ok_paired",
                "backup_verify_ok_primary",
                "backup_verify_mode_encrypted",
                "backup_verify_mode_plaintext",
                "backup_verify_cleanup_failed",
            ):
                self.assertIn(f'name="{key}"', en_xml)
                self.assertIn(f'name="{key}"', zh_xml)

    def test_readme_gitignore_and_companion_remain_intact(self) -> None:
        gitignore = _read(ROOT / ".gitignore")
        for token in (
            "android-standalone/.gradle/",
            "android-standalone/app/build/",
            "android-standalone/build/",
            "android-standalone/local.properties",
            "*.apk",
            "*.keystore",
        ):
            self.assertIn(token, gitignore)
        readme = _read(STANDALONE / "README.md")
        self.assertIn("arm64-v8a", readme)
        self.assertIn("x86_64", readme)
        self.assertIn("com.layeredmemory.standalone", readme)
        self.assertIn("Chaquopy", readme)
        self.assertIn("schema_version=4", readme)
        self.assertIn("0x4D454D33", readme)
        companion = _read(ROOT / "tests" / "test_android_scaffold.py")
        self.assertIn("com.layeredmemory.app", companion)
        self.assertTrue((ROOT / "android" / "build_apk.sh").is_file())
        bash = shutil.which("bash")
        script = STANDALONE / "build_apk.sh"
        self.assertTrue(script.is_file())
        self.assertIn("SPDX-License-Identifier: MIT", _read(script))
        if bash is not None:
            proc = subprocess.run(
                [bash, "-n", str(script)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_github_actions_standalone_apk_job(self) -> None:
        text = _read(WORKFLOW)
        self.assertIn("workflow_dispatch", text)
        self.assertIn("android-standalone/**", text)
        self.assertIn("src/layered_memory/**", text)
        self.assertIn("android/**", text)
        self.assertIn("build-standalone-apk", text)
        self.assertIn("layered-memory-standalone-debug.apk", text)
        self.assertIn("assembleDebug", text)
        self.assertIn("apksigner", text)
        self.assertIn("SHA256SUMS.txt", text)
        self.assertIn("upload-artifact", text)
        self.assertIn("ubuntu-latest", text)
        self.assertIn("layered-memory-debug.apk", text)
        self.assertIn("bash android/build_apk.sh", text)

    def test_study_server_bridge_auth_and_paired_backup(self) -> None:
        import http.client

        runtime = _load_runtime()
        temp = tempfile.TemporaryDirectory(prefix="lm-standalone-study-")
        self.addCleanup(temp.cleanup)
        db_path = Path(temp.name) / "layered_memory.db"
        self.addCleanup(runtime.stop_server)

        runtime.init_and_start_server(str(db_path), "127.0.0.1", 0)
        status = runtime.start_study_server("127.0.0.1", 0)
        self.assertTrue(status["study_ready"])
        self.assertGreater(int(status["study_port"]), 0)
        self.assertTrue(status["study_token"])
        self.assertTrue(str(status["study_url"]).startswith("http://127.0.0.1:"))

        conn = http.client.HTTPConnection("127.0.0.1", int(status["study_port"]), timeout=10)
        try:
            conn.request("GET", "/")
            anon = conn.getresponse()
            body = anon.read()
            self.assertEqual(anon.status, 401)
            self.assertNotIn(status["study_token"].encode("utf-8"), body)

            conn.request("GET", "/", headers={"X-LM-Operator-Token": status["study_token"]})
            ok = conn.getresponse()
            html = ok.read().decode("utf-8")
            self.assertEqual(ok.status, 200)
            self.assertIn("android_standalone_offline", html)
            self.assertIn("window.__studyReceiveNativeInput", html)
        finally:
            conn.close()

        job_dir = Path(temp.name) / "backup_job"
        job_dir.mkdir(mode=0o700)
        prepared = runtime.prepare_backup(str(job_dir))
        self.assertTrue(prepared["ok"])
        self.assertTrue(prepared["has_study"])

        stopped = runtime.stop_server()
        self.assertTrue(stopped["stopped"])
        after = runtime.runtime_status()
        self.assertFalse(after["study_ready"])
        self.assertIsNone(after["study_port"])

    def test_android_studyledger_ocr_scaffold_invariants(self) -> None:
        gradle_text = _read(GRADLE_APP)
        props_text = _read(STANDALONE / "gradle.properties")
        self.assertIn("android.useAndroidX=true", props_text)
        self.assertIn("com.google.mlkit:text-recognition-chinese:16.0.1", gradle_text)
        self.assertIn("androidx.core:core:1.13.1", gradle_text)
        # backupProvider must remain strictly BouncyCastle for :app:checkBackupInterop.
        self.assertIn('add("backupProvider", "org.bouncycastle:bcprov-jdk15to18:1.87")', gradle_text)

        root = ET.parse(MANIFEST).getroot()
        perms = {node.attrib.get(f"{ANDROID_NS}name") for node in root.findall("uses-permission")}
        self.assertIn("android.permission.CAMERA", perms)
        features = {
            node.attrib.get(f"{ANDROID_NS}name"): node.attrib.get(f"{ANDROID_NS}required")
            for node in root.findall("uses-feature")
        }
        self.assertEqual(features.get("android.hardware.camera"), "false")
        app = root.find("application")
        assert app is not None
        providers = [p.attrib.get(f"{ANDROID_NS}name") for p in app.findall("provider")]
        self.assertIn("androidx.core.content.FileProvider", providers)
        self.assertTrue((APP / "src" / "main" / "res" / "xml" / "file_paths.xml").is_file())

        pkg = APP / "src" / "main" / "java" / "com" / "layeredmemory" / "standalone"
        ocr_java = _read(pkg / "OcrCaptureHelper.java")
        activity_java = _read(pkg / "MainActivity.java")
        self.assertIn("SPDX-License-Identifier: MIT", ocr_java)
        self.assertIn("ChineseTextRecognizerOptions", ocr_java)
        self.assertIn("ACTION_RECOGNIZE_SPEECH", ocr_java)
        self.assertNotIn("Log.", ocr_java)
        self.assertIn("start_study_server", activity_java)
        self.assertIn("StudyAndroid", activity_java)
        self.assertIn("__studyReceiveNativeInput", activity_java)

    def test_android_ocr_lifecycle_offline_voice_and_webview_recovery(self) -> None:
        pkg = APP / "src" / "main" / "java" / "com" / "layeredmemory" / "standalone"
        ocr_java = _read(pkg / "OcrCaptureHelper.java")
        activity_java = _read(pkg / "MainActivity.java")
        readme = _read(STANDALONE / "README.md")
        for token in (
            "STATE_PENDING_PHOTO",
            "saveState",
            "restoreState",
            "sweepStaleCaptures",
            "getCanonicalPath",
            "EXTRA_PREFER_OFFLINE",
        ):
            self.assertIn(token, ocr_java)
        self.assertNotIn("Log.", ocr_java)
        for token in (
            "onSaveInstanceState",
            "restoreState",
            "sweepStaleCaptures",
            "isFinishing() && !isChangingConfigurations()",
            "studyHost.removeView(studyView)",
            "studyView = null",
        ):
            self.assertIn(token, activity_java)
        self.assertIn("EXTRA_PREFER_OFFLINE", readme)

    def test_mobile_runtime_on_device_benchmark_isolated(self) -> None:
        runtime = _load_runtime()
        res = runtime.run_on_device_benchmark((10,), compare_wal=True, device_meta={"model": "OPPO-Test"})
        self.assertTrue(res["ok"])
        modes = {row["journal_mode"] for row in res["report"]["results"]}
        self.assertEqual(modes, {"delete", "wal"})
        self.assertIn("OPPO-Test", res["markdown"])
        with self.assertRaises(ValueError):
            runtime.run_on_device_benchmark((2500,))

    def test_share_to_study_grounding_and_logcat_invariants(self) -> None:
        pkg = APP / "src" / "main" / "java" / "com" / "layeredmemory" / "standalone"
        activity_java = _read(pkg / "MainActivity.java")
        layout = _read(APP / "src" / "main" / "res" / "layout" / "activity_main.xml")
        strings = _read(APP / "src" / "main" / "res" / "values" / "strings.xml")
        runtime = _read(RUNTIME)
        study_ui = _read(ROOT / "src" / "layered_memory" / "study_ui.html")
        readme = _read(STANDALONE / "README.md")
        self.assertIn("verify_claim", runtime)
        self.assertIn("from layered_memory.grounding import ground_claim", runtime)
        self.assertIn("btn_verify_claim", layout)
        self.assertIn("claim_query", layout)
        self.assertIn("Verify Claim (Grounding)", strings)
        self.assertIn("btn_share_to_study", layout)
        self.assertIn("Send to StudyLedger Draft", strings)
        self.assertIn('JSONObject.quote("share")', activity_java)
        self.assertIn("__studyReceiveNativeInput", activity_java)
        self.assertIn("verify_claim", activity_java)
        self.assertIn('typeof payload === "string"', study_ui)
        self.assertIn("manual_note", study_ui)
        self.assertNotIn("Log.i(TAG, shared", activity_java)
        self.assertNotIn("Log.d(TAG, shared", activity_java)
        self.assertNotIn("Log.i(TAG, text)", activity_java)
        self.assertNotIn("Log.i(TAG, claim", activity_java)
        self.assertIn("verify_claim", readme)
        self.assertIn("Send to StudyLedger Draft", readme)
        self.assertIn(".lmb", strings)
        gradle_text = _read(GRADLE_APP)
        self.assertIn('add("backupProvider", "org.bouncycastle:bcprov-jdk15to18:1.87")', gradle_text)

    def test_android_zh_cn_polish_collapsible_chrome_and_ocr_thumbnail(self) -> None:
        zh_strings = _read(APP / "src" / "main" / "res" / "values-zh-rCN" / "strings.xml")
        en_strings = _read(APP / "src" / "main" / "res" / "values" / "strings.xml")
        layout = _read(APP / "src" / "main" / "res" / "layout" / "activity_main.xml")
        manifest_text = _read(MANIFEST)
        ocr_java = _read(
            APP / "src" / "main" / "java" / "com" / "layeredmemory" / "standalone" / "OcrCaptureHelper.java"
        )
        activity_java = _read(
            APP / "src" / "main" / "java" / "com" / "layeredmemory" / "standalone" / "MainActivity.java"
        )
        self.assertIn("学迹 StudyLedger", zh_strings)
        self.assertIn("备份/同步", zh_strings)
        self.assertIn("nav_backup_sync", en_strings)
        self.assertIn("dev_chrome_panel", layout)
        self.assertIn("study_loading_overlay", layout)
        self.assertIn("btn_quick_backup_sync", layout)
        self.assertIn('android:hardwareAccelerated="true"', manifest_text)
        self.assertIn("buildThumbnailDataUrl", ocr_java)
        self.assertIn("data:image/jpeg;base64,", ocr_java)
        self.assertIn("android.media.ExifInterface", ocr_java)
        self.assertIn("ORIENTATION_ROTATE_90", ocr_java)
        self.assertIn("lm-ocr-thumbnail", ocr_java)
        self.assertNotIn("Log.", ocr_java)
        self.assertIn("thumbnail_data_url", activity_java)
        self.assertIn("devChromePanel", activity_java)
        self.assertIn("studyLoadingOverlay", activity_java)
        self.assertIn("hideStudyLoadingOverlay", activity_java)
        self.assertIn("onReceivedError", activity_java)
        self.assertIn("onRenderProcessGone", activity_java)
        self.assertIn("engine_starting", en_strings)
        self.assertIn("engine_starting", zh_strings)
        self.assertIn("@string/engine_starting", layout)
        self.assertIn("@string/study_waiting_engine", layout)
        self.assertIn("@string/workbench_idle", layout)
        self.assertNotIn("Starting embedded Python engine", layout)
        self.assertNotIn("Waiting for StudyLedger engine", layout)
        self.assertNotIn("Workbench idle", layout)

    def test_mobile_runtime_lazy_workbench_and_study_ready_startup(self) -> None:
        import http.client

        runtime = _load_runtime()
        temp = tempfile.TemporaryDirectory(prefix="lm-standalone-lazy-")
        self.addCleanup(temp.cleanup)
        db_path = Path(temp.name) / "layered_memory.db"
        self.addCleanup(runtime.stop_server)

        init_status = runtime.init_and_start_server(
            str(db_path), "127.0.0.1", 0, enable_study=False, start_workbench=False
        )
        self.assertTrue(init_status["ok"], init_status)
        self.assertIsNone(init_status["port"])
        self.assertIsNone(init_status["token"])
        self.assertFalse(init_status["study_ready"])

        study_status = runtime.start_study_server("127.0.0.1", 0)
        self.assertTrue(study_status["study_ready"])
        self.assertIsNone(study_status["port"])
        self.assertGreater(int(study_status["study_port"]), 0)
        self.assertTrue(study_status["study_token"])

        conn_study = http.client.HTTPConnection("127.0.0.1", int(study_status["study_port"]), timeout=10)
        try:
            conn_study.request("GET", "/", headers={"X-LM-Operator-Token": study_status["study_token"]})
            resp = conn_study.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("android_standalone_offline", body)
        finally:
            conn_study.close()

        wb_status = runtime.ensure_workbench_server("127.0.0.1", 0)
        self.assertGreater(int(wb_status["port"]), 0)
        self.assertTrue(wb_status["token"])
        self.assertTrue(wb_status["study_ready"])

        conn_wb = http.client.HTTPConnection("127.0.0.1", int(wb_status["port"]), timeout=10)
        try:
            conn_wb.request("GET", "/mobile", headers={"X-LM-Operator-Token": wb_status["token"]})
            resp = conn_wb.getresponse()
            html = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("Watchlist & Alerts", html)
        finally:
            conn_wb.close()

    def test_android_recovery_latch_off_main_ocr_and_recall_hierarchy(self) -> None:
        pkg = APP / "src" / "main" / "java" / "com" / "layeredmemory" / "standalone"
        ocr_java = _read(pkg / "OcrCaptureHelper.java")
        activity_java = _read(pkg / "MainActivity.java")
        layout = _read(APP / "src" / "main" / "res" / "layout" / "activity_main.xml")
        en_strings = _read(APP / "src" / "main" / "res" / "values" / "strings.xml")
        zh_strings = _read(APP / "src" / "main" / "res" / "values-zh-rCN" / "strings.xml")

        # InputImage.fromFilePath must run inside the lm-ocr-thumbnail background thread.
        bg_start = ocr_java.index("new Thread(")
        bg_end = ocr_java.index('"lm-ocr-thumbnail"')
        bg_block = ocr_java[bg_start:bg_end]
        self.assertIn("InputImage.fromFilePath(appContext, uri)", bg_block)
        self.assertIn("buildThumbnailDataUrl(appContext, uri)", bg_block)
        self.assertNotIn("Log.", ocr_java)

        # StudyLedger error recovery latch & retry/fallback buttons + lazy workbench.
        for token in (
            "studyMainFrameError",
            "showStudyLoadError",
            "retryStudyLoad",
            "ensure_workbench_server",
            "workbenchStarting",
            "engineStarting",
            "btn_study_retry",
            "btn_study_fallback",
            "btn_toggle_advanced_diag",
            "advanced_diag_panel",
        ):
            self.assertIn(token, activity_java)
        for token in (
            "study_loading_message",
            "btn_study_retry",
            "btn_study_fallback",
            "btn_toggle_advanced_diag",
            "advanced_diag_panel",
            "section_offline_sync",
            "section_encrypted_backup",
        ):
            self.assertIn(token, layout)
        for key in (
            "action_retry",
            "action_open_native_tools",
            "section_offline_sync",
            "section_encrypted_backup",
            "toggle_advanced_diag",
            "workbench_starting_lazy",
            "ocr_running",
            "ocr_read_failed",
            "ocr_no_text",
            "ocr_failed",
            "ocr_cancelled",
            "ocr_permission_denied",
            "ocr_voice_prompt",
        ):
            self.assertIn(f'name="{key}"', en_strings)
            self.assertIn(f'name="{key}"', zh_strings)

        # Explicit Java 17 host wording across user/judge documentation.
        self.assertIn("Java 17", _read(ROOT / "README.md"))
        self.assertIn("Java 17", _read(ROOT / "docs" / "STUDYLEDGER.md"))
        self.assertIn("Java 17", _read(STANDALONE / "README.md"))
