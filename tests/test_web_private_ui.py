# SPDX-License-Identifier: MIT
"""Loopback workbench bootstrap access for hosts sharing a device with other apps."""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from layered_memory import __version__
from layered_memory.web import create_server


UI_PATHS = ("/", "/index.html", "/mobile", "/mobile.html")
HEADER = "X-LM-Operator-Token"


class PrivateWorkbenchTests(unittest.TestCase):
    def start(self, *, require_ui_token: bool | None = None) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db_path = Path(temp.name) / "private-ui.db"
        if require_ui_token is None:
            app, server = create_server(db_path)
        else:
            app, server = create_server(db_path, require_ui_token=require_ui_token)
        self.port = server.server_port
        self.token = app.operator_token
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)

    def get(self, path: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", path, headers=headers or {})
            response = conn.getresponse()
            body = response.read()
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            if response.status != 200:
                self.assertNotIn(self.token.encode(), body)
                self.assertNotIn(b"private-ui.db", body)
            return response.status, body
        finally:
            conn.close()

    def test_no_bootstrap_alias_accepts_anonymous_or_ambiguous_requests(self) -> None:
        self.start(require_ui_token=True)
        for path in UI_PATHS:
            with self.subTest(path=path):
                for headers in ({}, {HEADER: "wrong"}, {HEADER: "é"}, {HEADER: self.token, HEADER.lower(): "other"}):
                    status, body = self.get(path, headers)
                    self.assertEqual(status, 401)
                    self.assertEqual(json.loads(body)["type"], "Unauthorized")
                self.assertEqual(self.get(f"{path}?token={self.token}")[0], 401)

    def test_authorized_bootstrap_and_workbench_api(self) -> None:
        self.start(require_ui_token=True)
        headers = {HEADER: self.token, "Sec-Fetch-Site": "none"}
        for path in UI_PATHS:
            with self.subTest(path=path):
                status, body = self.get(path, headers)
                self.assertEqual(status, 200)
                self.assertIn(self.token.encode(), body)
                self.assertIn(b"Watchlist & Alerts" if "mobile" in path else b"MiniReact", body)
        self.assertEqual(self.get("/api/workbench/capabilities", headers)[0], 200)

    def test_duplicate_token_rejected_for_reads_and_writes(self) -> None:
        self.start(require_ui_token=True)
        for method, path in (("GET", "/api/state"), ("POST", "/api/remember"), ("DELETE", "/api/watches")):
            with self.subTest(method=method), closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)) as conn:
                conn.request(method, path, headers={HEADER: self.token, HEADER.lower(): "extra"})
                response = conn.getresponse()
                self.assertEqual(response.status, 403)
                self.assertEqual(json.loads(response.read())["type"], "CSRFError")

    def test_private_ui_still_checks_host_and_origin(self) -> None:
        self.start(require_ui_token=True)
        for extra in ({"Host": "example.org"}, {"Origin": "https://example.org"},
                      {"Origin": "http://127.0.0.1:invalid"}, {"Sec-Fetch-Site": "cross-site"}):
            with self.subTest(extra=extra):
                self.assertEqual(self.get("/mobile", {HEADER: self.token, **extra})[0], 403)

    def test_public_health_contains_no_private_bootstrap_state(self) -> None:
        self.start(require_ui_token=True)
        status, body = self.get("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"ok": True, "version": __version__})
        self.assertEqual(self.get("/api/workbench/capabilities")[0], 401)
        self.assertEqual(self.get("/api/state")[0], 403)

    def test_default_desktop_bootstrap_remains_available(self) -> None:
        self.start()
        for path in UI_PATHS:
            with self.subTest(path=path):
                status, body = self.get(path)
                self.assertEqual(status, 200)
                self.assertIn(self.token.encode(), body)
