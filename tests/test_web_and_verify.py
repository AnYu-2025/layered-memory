# SPDX-License-Identifier: MIT
"""Integration & security tests for layered_memory.web and scripts/verify_all.py."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from io import StringIO
from pathlib import Path

from layered_memory import DAY
from layered_memory.web import MemoryWebApp, main as web_main, make_handler


ROOT = Path(__file__).resolve().parents[1]


def _load_verify_module():
    spec = importlib.util.spec_from_file_location("verify_all", ROOT / "scripts" / "verify_all.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class WebConsoleAndVerifyGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-test-web-")
        self.addCleanup(self.temp.cleanup)
        self.db_path = Path(self.temp.name) / "web.db"

    def _start_http(self, app: MemoryWebApp) -> tuple[str, ThreadingHTTPServer]:
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        # LIFO cleanup order: shutdown() first, join thread, then server_close()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        host, port = server.server_address[0], server.server_address[1]
        return f"http://{host}:{port}", server

    def _http_json(
        self,
        url: str,
        *,
        method: str = "GET",
        payload: dict | None = None,
        token: str | None = None,
    ) -> tuple[int, dict]:
        headers = {"Accept": "application/json"}
        data = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["X-LM-Operator-Token"] = token
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_web_index_health_and_csrf_protection(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice", operator_token="tok-secret-123")
        base_url, _ = self._start_http(app)

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{base_url}/", timeout=10) as resp:
            html = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("MiniReact", html)
            self.assertIn("tok-secret-123", html)

        code, health = self._http_json(f"{base_url}/api/health")
        self.assertEqual(code, 200)
        self.assertTrue(health["ok"])

        # POST without operator token must be rejected with 403 CSRFError
        code, denied = self._http_json(
            f"{base_url}/api/record",
            method="POST",
            payload={"question": "q", "answer": "a", "source_key": "k"},
        )
        self.assertEqual(code, 403)
        self.assertEqual(denied["type"], "CSRFError")

    def test_web_enforces_trusted_owner_and_permission_subset(self) -> None:
        app = MemoryWebApp(
            self.db_path,
            owner="trusted-op",
            allowed_permissions=frozenset({"conversation:write", "memory:write"}),
        )
        # Attempt to escalate with memory:confirm or spoof owner in payload
        acc, dropped = app.resolve_access({
            "owner": "attacker",
            "session": "s2",
            "active_permissions": ["memory:write", "memory:confirm", "memory:decay_owner"],
        })
        self.assertEqual(acc.owner, "trusted-op")
        self.assertEqual(acc.session, "s2")
        self.assertEqual(acc.permissions, frozenset({"memory:write"}))
        self.assertEqual(dropped, ["memory:confirm", "memory:decay_owner"])

        # Attempting to run decay without memory:decay_owner raises PermissionError -> HTTP 403
        base_url, _ = self._start_http(app)
        code, err = self._http_json(
            f"{base_url}/api/decay",
            method="POST",
            payload={},
            token=app.operator_token,
        )
        self.assertEqual(code, 403)
        self.assertEqual(err["type"], "PermissionError")

    def test_web_in_process_ticket_issue_redeem_and_version_void(self) -> None:
        app = MemoryWebApp(self.db_path, owner="u", default_session="s", default_project="p")
        base_url, _ = self._start_http(app)
        tok = app.operator_token

        code, rec = self._http_json(
            f"{base_url}/api/record",
            method="POST",
            token=tok,
            payload={
                "question": "q",
                "answer": "猪脚饭",
                "source_key": "tkt-1",
                "summary": "猪脚饭门店",
                "details": [{"key": "addr", "value": "新港西路", "depth": 2}],
            },
        )
        self.assertEqual(code, 200)
        mid = rec["admission"]["memory_id"]

        code, cat = self._http_json(
            f"{base_url}/api/catalog",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 1, "query": "猪脚饭", "max_depth": 5},
        )
        self.assertEqual(code, 200)
        self.assertIsNotNone(cat["token"])
        self.assertEqual(cat["ticket_keys"], ["addr"])

        # Redeem with zero permissions (capability ticket bound to location)
        code, opened = self._http_json(
            f"{base_url}/api/open-details",
            method="POST",
            token=tok,
            payload={"token": cat["token"], "keys": ["addr"], "active_permissions": []},
        )
        self.assertEqual(code, 200)
        self.assertTrue(opened["redeemed"])
        self.assertEqual(opened["values"], {"addr": "新港西路"})

        # Confirming bumps version and voids the ticket
        code, conf = self._http_json(
            f"{base_url}/api/confirm",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 1, "keys": ["addr"], "include_summary": False},
        )
        self.assertEqual(code, 200)
        self.assertEqual(conf["version"], 2)

        code, voided = self._http_json(
            f"{base_url}/api/open-details",
            method="POST",
            token=tok,
            payload={"token": cat["token"], "keys": ["addr"]},
        )
        self.assertEqual(code, 200)
        self.assertFalse(voided["redeemed"])

        code, perm = self._http_json(
            f"{base_url}/api/read-permanent",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 2, "keys": ["addr"], "max_depth": 5},
        )
        self.assertEqual(code, 200)
        self.assertEqual(perm["values"], {"addr": "新港西路"})

    def test_web_search_decay_audit_batch_and_reset_guard(self) -> None:
        app = MemoryWebApp(self.db_path, allow_reset=False)
        base_url, _ = self._start_http(app)
        tok = app.operator_token

        # Reset blocked when allow_reset=False
        code, reset_denied = self._http_json(
            f"{base_url}/api/reset-demo", method="POST", token=tok, payload={}
        )
        self.assertEqual(code, 403)
        self.assertEqual(reset_denied["type"], "PermissionError")

        # Batch import -> search -> get-memory -> audit -> export -> decay -> forget(--erase-text)
        jsonl = json.dumps({
            "op": "record",
            "question": "q-batch",
            "answer": "艇仔粥",
            "source_key": "b-1",
            "summary": "夜宵艇仔粥",
            "fields": {"price": "18"},
        }, ensure_ascii=False)
        code, imp = self._http_json(
            f"{base_url}/api/batch/import", method="POST", token=tok, payload={"jsonl": jsonl}
        )
        self.assertEqual(code, 200)
        self.assertEqual(imp["applied"], 1)
        mid = imp["results"][0]["admission"]["memory_id"]
        pid = imp["results"][0]["point_id"]

        code, srch = self._http_json(
            f"{base_url}/api/search", method="POST", token=tok, payload={"query": "艇仔粥"}
        )
        self.assertEqual(code, 200)
        self.assertEqual(len(srch["hits"]), 1)

        code, gm = self._http_json(
            f"{base_url}/api/get-memory", method="POST", token=tok, payload={"memory_id": mid}
        )
        self.assertEqual(code, 200)
        self.assertEqual(gm["hit"]["level"], "ID")

        # Exercise state, clock, append/classify/correct-detail/correct-summary/attest/adopt/erase-point & 404
        code, st = self._http_json(f"{base_url}/api/state?session=s-main")
        self.assertEqual(code, 200)
        self.assertEqual(st["stats"]["active_memories"], 1)

        code, clk = self._http_json(
            f"{base_url}/api/clock", method="POST", token=tok, payload={"now": float(100 * DAY + 60)}
        )
        self.assertEqual(code, 200)

        code, cls_out = self._http_json(
            f"{base_url}/api/classify-details",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 1, "details": {"extra": "yes"}},
        )
        self.assertEqual(code, 200)
        self.assertIsNotNone(cls_out["classification"])

        code, app_out = self._http_json(
            f"{base_url}/api/append-details",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 1, "details": {"extra": "yes"}},
        )
        self.assertEqual(code, 200)
        self.assertEqual(app_out["version"], 2)

        code, cd_out = self._http_json(
            f"{base_url}/api/correct-detail",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 2, "key": "price", "value": "20"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(cd_out["version"], 3)

        code, cs_out = self._http_json(
            f"{base_url}/api/correct-summary",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 3, "summary": "夜宵生滚艇仔粥"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(cs_out["version"], 4)
        self.assertTrue(cs_out["observed_preserved"])

        code, att_out = self._http_json(
            f"{base_url}/api/attest",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 4, "evidence_key": "receipt-1"},
        )
        self.assertEqual(code, 200)
        self.assertTrue(att_out["attested"])

        code, p_extra = self._http_json(
            f"{base_url}/api/record",
            method="POST",
            token=tok,
            payload={"question": "q2", "answer": "a2", "source_key": "b-adopt"},
        )
        self.assertEqual(code, 200)
        code, adp_out = self._http_json(
            f"{base_url}/api/adopt",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 4, "point_id": p_extra["point_id"]},
        )
        self.assertEqual(code, 200)
        self.assertTrue(adp_out["adopted"])

        code, ep_out = self._http_json(
            f"{base_url}/api/erase-point",
            method="POST",
            token=tok,
            payload={"point_id": p_extra["point_id"]},
        )
        self.assertEqual(code, 200)
        self.assertTrue(ep_out["erased"])

        code, _ = self._http_json(f"{base_url}/api/no-such-route")
        self.assertEqual(code, 404)
        code, _ = self._http_json(
            f"{base_url}/api/unknown-post", method="POST", token=tok, payload={}
        )
        self.assertEqual(code, 404)

        code, exp = self._http_json(
            f"{base_url}/api/batch/export",
            method="POST",
            token=tok,
            payload={"all_owner": True, "field_keys": ["price"]},
        )
        self.assertEqual(code, 200)
        self.assertEqual(exp["rows"][0]["fields"], {"price": "20"})

        code, dec = self._http_json(
            f"{base_url}/api/decay",
            method="POST",
            token=tok,
            payload={"now": float(135 * DAY)},
        )
        self.assertEqual(code, 200)
        self.assertGreaterEqual(dec["count"], 1)

        code, fgt = self._http_json(
            f"{base_url}/api/forget",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "erase_text": True},
        )
        self.assertEqual(code, 200)
        self.assertTrue(fgt["forgotten"])

        code, aud = self._http_json(
            f"{base_url}/api/audit",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "point_id": pid},
        )
        self.assertEqual(code, 200)
        self.assertEqual(aud["point"]["point"]["answer"], "")

    def test_web_all_six_react_scenarios_isolated_and_live(self) -> None:
        app = MemoryWebApp(self.db_path, allow_reset=True)
        iso = app.run_scenarios("all", target="isolated")
        self.assertTrue(iso["all_passed"])
        self.assertEqual(len(iso["scenarios"]), 6)

        live = app.run_scenarios("all", target="live")
        self.assertTrue(live["all_passed"])
        state = app.get_state()
        self.assertGreater(state["stats"]["total_points"], 5)

    def test_web_cli_refuses_non_loopback_without_allow_remote(self) -> None:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                web_main(["--host", "0.0.0.0", "--ephemeral"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--allow-remote", err.getvalue())

    def test_verify_all_scratch_guard_rejects_unsafe_paths(self) -> None:
        verify_mod = _load_verify_module()
        tmp = Path(self.temp.name)
        fake_parent = tmp / "lm-wheel-parent"
        fake_proj = fake_parent / "lm-wheel-proj"
        fake_inside = fake_proj / "lm-wheel-inside"
        fake_inside.mkdir(parents=True)

        # Valid scratch path succeeds
        ok_dir = verify_mod.assert_safe_scratch_dir(
            "WHEEL_DIR", tmp / "lm-wheel-valid", root=fake_proj, temp_root=tmp
        )
        self.assertEqual(ok_dir.name, "lm-wheel-valid")

        # Temp root itself rejected
        with self.assertRaisesRegex(ValueError, "refusing to rm -rf"):
            verify_mod.assert_safe_scratch_dir("WHEEL_DIR", tmp, root=fake_proj, temp_root=tmp)

        # Bad basename rejected
        with self.assertRaisesRegex(ValueError, "basename must be lm-wheel"):
            verify_mod.assert_safe_scratch_dir("WHEEL_DIR", tmp / "wrong-name", root=fake_proj, temp_root=tmp)

        # Ancestor of project root rejected
        with self.assertRaisesRegex(ValueError, "project root or a parent"):
            verify_mod.assert_safe_scratch_dir("WHEEL_DIR", fake_parent, root=fake_proj, temp_root=tmp)

        # Inside project tree rejected
        with self.assertRaisesRegex(ValueError, "inside the project tree"):
            verify_mod.assert_safe_scratch_dir("WHEEL_DIR", fake_inside, root=fake_proj, temp_root=tmp)

    def test_verify_all_gates_pass_on_current_tree(self) -> None:
        verify_mod = _load_verify_module()
        verify_mod.check_baseline_hashes(ROOT, verify_service_sha=True)
        verify_mod.check_spdx_headers(ROOT)
        self.assertEqual(verify_mod.check_version_sync(ROOT), "0.4.2")
        self.assertGreaterEqual(verify_mod.check_doc_counts(ROOT), 153)
        verify_mod.check_secret_hygiene(ROOT)


if __name__ == "__main__":
    unittest.main()
