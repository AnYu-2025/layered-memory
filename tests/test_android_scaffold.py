# SPDX-License-Identifier: MIT
"""Android companion scaffold: manifest, NSC, build scripts, and mobile web polish."""

from __future__ import annotations

import http.client
import json
import shutil
import subprocess
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from http.server import ThreadingHTTPServer
from pathlib import Path

from layered_memory.web import ANDROID_EMULATOR_HOSTS, MemoryWebApp, make_handler, resolve_allowed_hosts


ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "android"
MANIFEST = ANDROID / "AndroidManifest.xml"
NSC = ANDROID / "res" / "xml" / "network_security_config.xml"
WEB_PY = ROOT / "src" / "layered_memory" / "web.py"
WEB_UI = ROOT / "src" / "layered_memory" / "web_ui.html"
WEB_MOBILE = ROOT / "src" / "layered_memory" / "web_mobile.html"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class AndroidScaffoldTests(unittest.TestCase):
    def test_manifest_package_sdk_permission_and_share_target(self) -> None:
        tree = ET.parse(MANIFEST)
        root = tree.getroot()
        self.assertEqual(root.attrib.get("package"), "com.layeredmemory.app")
        uses_sdk = root.find("uses-sdk")
        self.assertIsNotNone(uses_sdk)
        assert uses_sdk is not None
        self.assertEqual(uses_sdk.attrib.get(f"{ANDROID_NS}minSdkVersion"), "24")
        self.assertEqual(uses_sdk.attrib.get(f"{ANDROID_NS}targetSdkVersion"), "33")
        permissions = {
            node.attrib.get(f"{ANDROID_NS}name") for node in root.findall("uses-permission")
        }
        self.assertIn("android.permission.INTERNET", permissions)
        app = root.find("application")
        self.assertIsNotNone(app)
        assert app is not None
        self.assertEqual(
            app.attrib.get(f"{ANDROID_NS}networkSecurityConfig"),
            "@xml/network_security_config",
        )
        self.assertEqual(app.attrib.get(f"{ANDROID_NS}debuggable"), "true")
        activity = app.find("activity")
        self.assertIsNotNone(activity)
        assert activity is not None
        self.assertEqual(activity.attrib.get(f"{ANDROID_NS}name"), ".MainActivity")
        self.assertEqual(activity.attrib.get(f"{ANDROID_NS}exported"), "true")
        self.assertEqual(activity.attrib.get(f"{ANDROID_NS}hardwareAccelerated"), "false")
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

    def test_network_security_config_limits_cleartext_to_local_dev_hosts(self) -> None:
        text = _read(NSC)
        self.assertIn('cleartextTrafficPermitted="true"', text)
        for host in ("localhost", "127.0.0.1", "10.0.2.2"):
            self.assertIn(f">{host}<", text)
        self.assertIn("RFC1918", text)
        tree = ET.parse(NSC)
        base = tree.getroot().find("base-config")
        self.assertIsNotNone(base)
        assert base is not None
        # Debug companion must reach arbitrary LAN IPs; the Java URL validator
        # still rejects public HTTP hosts.
        self.assertEqual(base.attrib.get("cleartextTrafficPermitted"), "true")
        client = _read(ANDROID / "src" / "com" / "layeredmemory" / "app" / "ServerClient.java")
        self.assertIn("isAllowedDevUrl", client)
        self.assertIn("isSiteLocalAddress", client)

    def test_java_sources_cover_dual_mode_offline_sqlite_and_share(self) -> None:
        main = _read(ANDROID / "src" / "com" / "layeredmemory" / "app" / "MainActivity.java")
        helper = _read(ANDROID / "src" / "com" / "layeredmemory" / "app" / "LocalMemoryDbHelper.java")
        client = _read(ANDROID / "src" / "com" / "layeredmemory" / "app" / "ServerClient.java")
        self.assertIn("WebView", main)
        self.assertIn("onRenderProcessGone", main)
        self.assertIn("maybeLoadWorkbench", main)
        self.assertIn("/mobile", main)
        self.assertIn("LAYER_TYPE_SOFTWARE", main)
        self.assertIn("tabs=10", main)
        self.assertIn("Loading workbench", main)
        self.assertIn("http://127.0.0.1:8765", main)
        self.assertIn("http://10.0.2.2:8765", main)
        self.assertIn("http://192.168.1.1:8765", main)
        self.assertIn("/api/workbench/capabilities", main)
        self.assertIn("/api/health", main)
        self.assertIn("/api/record", main)
        self.assertIn("/api/search", main)
        self.assertIn("point_ids", main)
        self.assertIn("ACTION_SEND", main)
        self.assertIn("handleShareIntent", main)
        self.assertIn("if (!shared)", main)
        self.assertIn("SharedPreferences", main)
        self.assertIn("Test Connection", _read(ANDROID / "res" / "values" / "strings.xml"))
        layout = _read(ANDROID / "res" / "layout" / "activity_main.xml")
        self.assertIn("Sync to Server", layout)
        self.assertIn("inspect_pending", layout)
        self.assertIn("clear_synced", layout)
        self.assertIn("retry_failed_sync", layout)
        self.assertIn("doctor_card", layout)
        self.assertIn("doctorCard.setVisibility", main)
        self.assertIn("profile_loopback", layout)
        self.assertIn("profile_emulator", layout)
        self.assertIn("profile_lan", layout)
        self.assertIn("toggle_connection", layout)
        self.assertIn("connection_panel", layout)
        self.assertIn("workbench_status", layout)
        self.assertIn("native_workbench", layout)
        self.assertIn("native_workbench_tabs", layout)
        self.assertIn("showNativeWorkbench", main)
        self.assertIn("currentTab", main)
        self.assertIn("connectionPanelUserOpen", main)
        self.assertIn("clientFromCache", main)
        self.assertIn("snapshotConnection", main)
        self.assertIn("maybeLoadWorkbench(true)", main)
        self.assertIn("uniqueSourceKey", main)
        self.assertIn("android-share-", main)
        self.assertIn("10-tab mobile workbench", layout)
        self.assertIn("SQLiteOpenHelper", helper)
        self.assertIn("layered_memory_mobile.db", helper)
        self.assertIn("listPending", helper)
        self.assertIn("clearSynced", helper)
        self.assertIn("markFailed", helper)
        self.assertIn("syncedCount", helper)
        self.assertIn("HttpURLConnection", client)
        self.assertIn("X-LM-Operator-Token", client)

    def test_build_and_smoke_scripts_are_valid_bash(self) -> None:
        bash = shutil.which("bash")
        for rel in ("android/build_apk.sh", "android/emulator_smoke.sh"):
            path = ROOT / rel
            self.assertTrue(path.is_file(), rel)
            text = _read(path)
            self.assertNotIn("\r\n", text)
            if bash is not None:
                proc = subprocess.run(
                    [bash, "-n", str(path)],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("SPDX-License-Identifier: MIT", text)
        build = _read(ANDROID / "build_apk.sh")
        for token in ("aapt2", "javac", "d8", "zipalign", "apksigner", "layered-memory-debug.apk"):
            self.assertIn(token, build)
        self.assertIn("-parameters", build)
        smoke = _read(ANDROID / "emulator_smoke.sh")
        self.assertIn("adb reverse", smoke)
        self.assertIn("android.intent.action.SEND", smoke)
        self.assertIn("FATAL EXCEPTION", smoke)
        self.assertIn("screencap", smoke)

    def test_gitignore_and_readme_keep_binaries_out_of_git(self) -> None:
        gitignore = _read(ROOT / ".gitignore")
        self.assertIn("android/out/", gitignore)
        self.assertIn("*.keystore", gitignore)
        self.assertIn("*.apk", gitignore)
        readme = _read(ANDROID / "README.md")
        self.assertIn("adb reverse", readme)
        self.assertIn("layered-memory-debug.apk", readme)
        self.assertIn("10.0.2.2", readme)
        self.assertIn("LAN IP", readme)
        self.assertIn("Test Connection", readme)

    def test_web_py_and_workbench_html_include_mobile_viewport(self) -> None:
        web_src = _read(WEB_PY)
        html = _read(WEB_UI)
        mobile = _read(WEB_MOBILE)
        self.assertIn('name="viewport"', web_src)
        self.assertIn("width=device-width, initial-scale=1", web_src)
        self.assertIn("/mobile", web_src)
        self.assertIn('<meta name="viewport" content="width=device-width, initial-scale=1"', html)
        self.assertIn("@media (max-width: 420px)", html)
        self.assertIn("overflow-x: auto", html)
        self.assertIn('<meta name="viewport" content="width=device-width, initial-scale=1"', mobile)
        self.assertIn("overflow-x: hidden", mobile)
        self.assertIn("flex-wrap: wrap", mobile)
        for label in (
            "Overview & Health",
            "Context Packer",
            "Timeline & Digest",
            "Policy & Secret Scan",
            "Graph & Consolidate",
            "Handoff & Export",
            "Explain / Why-Not",
            "Staging Review Queue",
            "Federation",
            "Watchlist & Alerts",
        ):
            self.assertIn(label, mobile)
        temp = tempfile.TemporaryDirectory(prefix="lm-android-html-")
        self.addCleanup(temp.cleanup)
        app = MemoryWebApp(Path(temp.name) / "unused.db", owner="alice")
        rendered = app.render_index_html()
        self.assertIn('name="viewport"', rendered)
        self.assertIn("width=device-width", rendered)
        mobile_rendered = app.render_mobile_html()
        self.assertIn("Overview & Health", mobile_rendered)
        self.assertIn("Watchlist & Alerts", mobile_rendered)
        self.assertIn("alice", mobile_rendered)

    def test_emulator_host_is_allowed_without_widening_bind_loopback(self) -> None:
        self.assertEqual(ANDROID_EMULATOR_HOSTS, frozenset({"10.0.2.2"}))
        allowed = resolve_allowed_hosts("127.0.0.1")
        self.assertIn("10.0.2.2", allowed)
        self.assertIn("127.0.0.1", allowed)

    def test_android_http_clients_can_probe_record_and_search(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix="lm-android-web-")
        self.addCleanup(temp.cleanup)
        db_path = Path(temp.name) / "mobile.db"
        app = MemoryWebApp(db_path, owner="alice", operator_token="tok-android")
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        host, port = "127.0.0.1", int(server.server_address[1])

        def request(
            method: str,
            path: str,
            *,
            token: str | None = None,
            payload: dict | None = None,
            override_host: str | None = None,
            origin: str | None = None,
        ) -> tuple[int, dict | str]:
            conn = http.client.HTTPConnection(host, port, timeout=10)
            try:
                headers = {"Accept": "application/json"}
                body = None
                if payload is not None:
                    body = json.dumps(payload).encode("utf-8")
                    headers["Content-Type"] = "application/json"
                    headers["Content-Length"] = str(len(body))
                if token is not None:
                    headers["X-LM-Operator-Token"] = token
                if origin is not None:
                    headers["Origin"] = origin
                conn.putrequest(method, path, skip_host=override_host is not None, skip_accept_encoding=True)
                if override_host is not None:
                    conn.putheader("Host", override_host)
                for key, value in headers.items():
                    conn.putheader(key, value)
                conn.endheaders(body)
                resp = conn.getresponse()
                raw = resp.read()
                ctype = resp.getheader("Content-Type", "")
                if "json" in ctype:
                    return resp.status, json.loads(raw.decode("utf-8"))
                return resp.status, raw.decode("utf-8")
            finally:
                conn.close()

        status, health = request("GET", "/api/health")
        self.assertEqual(status, 200)
        assert isinstance(health, dict)
        self.assertTrue(health["ok"])

        status, denied = request("GET", "/api/workbench/capabilities")
        self.assertIn(status, {401, 403})
        assert isinstance(denied, dict)
        self.assertFalse(denied.get("ok", True))

        status, caps = request("GET", "/api/workbench/capabilities", token="tok-android")
        self.assertEqual(status, 200)
        assert isinstance(caps, dict)
        self.assertTrue(caps["ok"])
        self.assertIn("read_only", caps)

        status, recorded = request(
            "POST",
            "/api/record",
            token="tok-android",
            payload={"question": "android meal", "answer": "艇仔粥", "source_key": "android"},
        )
        self.assertEqual(status, 200, recorded)
        assert isinstance(recorded, dict)
        self.assertTrue(recorded["ok"])

        status, searched = request(
            "GET",
            "/api/search?query=%E8%89%87%E4%BB%94%E7%B2%A5&limit=5",
            token="tok-android",
        )
        self.assertEqual(status, 200, searched)
        assert isinstance(searched, dict)
        self.assertTrue(searched["ok"])

        status, posted = request(
            "POST",
            "/api/search",
            token="tok-android",
            payload={"query": "艇仔粥", "limit": 5},
        )
        self.assertEqual(status, 200, posted)

        status, html = request("GET", "/", override_host=f"10.0.2.2:{port}")
        self.assertEqual(status, 200)
        assert isinstance(html, str)
        self.assertIn("viewport", html)

        status, mobile_html = request("GET", "/mobile")
        self.assertEqual(status, 200)
        assert isinstance(mobile_html, str)
        self.assertIn("10-tab mobile workbench", mobile_html)
        self.assertIn("Watchlist & Alerts", mobile_html)

        status, caps_emu = request(
            "GET",
            "/api/workbench/capabilities",
            token="tok-android",
            override_host=f"10.0.2.2:{port}",
            origin=f"http://10.0.2.2:{port}",
        )
        self.assertEqual(status, 200, caps_emu)

        status, health_loop = request("GET", "/api/health", override_host=f"127.0.0.1:{port}")
        self.assertEqual(status, 200, health_loop)

    def test_github_actions_android_apk_workflow(self) -> None:
        workflow = ROOT / ".github" / "workflows" / "android-apk.yml"
        self.assertTrue(workflow.is_file())
        text = _read(workflow)
        self.assertIn("workflow_dispatch", text)
        self.assertIn("android/**", text)
        self.assertIn("src/layered_memory/web.py", text)
        self.assertIn("src/layered_memory/web_mobile.html", text)
        self.assertIn("ubuntu-latest", text)
        self.assertIn("bash android/build_apk.sh", text)
        self.assertIn("apksigner", text)
        self.assertIn("layered-memory-debug.apk", text)
        self.assertIn("SHA256SUMS.txt", text)
        self.assertIn("upload-artifact", text)
        ci = _read(ROOT / ".github" / "workflows" / "ci.yml")
        self.assertNotIn("layered-memory-debug.apk", ci)
        self.assertIn("./scripts/ci.sh", ci)

    def test_web_startup_prints_operator_token_for_phone_setup(self) -> None:
        web_src = _read(WEB_PY)
        self.assertIn('print(f"  Token   : {app.operator_token}")', web_src)
        self.assertIn("X-LM-Operator-Token", web_src)

    def test_offline_queue_and_connection_profile_strings(self) -> None:
        strings = _read(ANDROID / "res" / "values" / "strings.xml")
        for token in (
            "profile_loopback",
            "profile_emulator",
            "profile_lan",
            "test_connection",
            "inspect_pending",
            "retry_failed_sync",
            "clear_synced",
        ):
            self.assertIn(token, strings)
        main = _read(ANDROID / "src" / "com" / "layeredmemory" / "app" / "MainActivity.java")
        self.assertIn("retry_failed_sync", main)
        self.assertIn("clearSynced", main)
        self.assertIn("inspectPendingOnly", main)
        self.assertIn("connection_profile", main)
        self.assertIn("textPassword", _read(ANDROID / "res" / "layout" / "activity_main.xml"))
        readme = _read(ANDROID / "README.md")
        self.assertIn("Clear synced", readme)
        self.assertIn("Retry failed", readme)
