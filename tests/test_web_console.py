# SPDX-License-Identifier: MIT
"""Security & integration tests for the opt-in local React Web Acceptance Console."""

from __future__ import annotations

import http.client
import json
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from io import StringIO
from pathlib import Path

from layered_memory import DAY
from layered_memory.web import (
    MemoryWebApp,
    format_listen_url,
    main as web_main,
    make_handler,
    make_http_server,
    resolve_allowed_hosts,
)


class WebConsoleSecurityAndApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-test-web-")
        self.addCleanup(self.temp.cleanup)
        self.db_path = Path(self.temp.name) / "web.db"

    def _start_http(self, app: MemoryWebApp) -> tuple[str, int, ThreadingHTTPServer]:
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        host, port = str(server.server_address[0]), int(server.server_address[1])
        return host, port, server

    def _raw_request(
        self,
        host: str,
        port: int,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        override_host: str | None = None,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            req_headers = dict(headers or {})
            skip_host = override_host is not None
            conn.putrequest(method, path, skip_host=skip_host, skip_accept_encoding=True)
            if override_host is not None and override_host != "__OMIT__":
                conn.putheader("Host", override_host)
            has_cl = any(k.lower() == "content-length" for k in req_headers)
            has_te = any(k.lower() == "transfer-encoding" for k in req_headers)
            if body is not None and not has_cl and not has_te:
                conn.putheader("Content-Length", str(len(body)))
            for k, v in req_headers.items():
                conn.putheader(k, v)
            conn.endheaders(body)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, resp.headers, data
        finally:
            conn.close()

    def _http_json(
        self,
        host: str,
        port: int,
        path: str,
        *,
        method: str = "GET",
        payload: dict | None = None,
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
        override_host: str | None = None,
    ) -> tuple[int, dict]:
        headers = {"Accept": "application/json"}
        body = None
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["X-LM-Operator-Token"] = token
        if extra_headers:
            headers.update(extra_headers)
        status, _hdrs, raw = self._raw_request(
            host, port, method, path, body=body, headers=headers, override_host=override_host
        )
        return status, json.loads(raw.decode("utf-8"))

    def test_web_index_health_and_security_headers(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice", operator_token="tok-secret-123")
        host, port, _ = self._start_http(app)

        status, hdrs, raw = self._raw_request(host, port, "GET", "/")
        html = raw.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("MiniReact", html)
        self.assertIn("tok-secret-123", html)
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
        self.assertIn("frame-ancestors 'none'", hdrs.get("Content-Security-Policy", ""))

        code, health = self._http_json(host, port, "/api/health")
        self.assertEqual(code, 200)
        self.assertTrue(health["ok"])

    def test_web_blocks_dns_rebinding_host_headers(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice", operator_token="tok-never-leak")
        host, port, _ = self._start_http(app)

        for bad_host in ("evil.example", f"evil.example:{port}", "127.0.0.1:9999", "127.0.0.1.evil.example", "__OMIT__"):
            status, _hdrs, raw = self._raw_request(host, port, "GET", "/", override_host=bad_host)
            self.assertEqual(status, 403, bad_host)
            self.assertNotIn(b"tok-never-leak", raw)
            body = json.loads(raw.decode("utf-8"))
            self.assertEqual(body["type"], "HostError")

            code_s, st = self._http_json(
                host, port, "/api/state", token=app.operator_token, override_host=bad_host
            )
            self.assertEqual(code_s, 403, bad_host)
            self.assertEqual(st["type"], "HostError")

            code_p, post = self._http_json(
                host, port, "/api/record",
                method="POST",
                token=app.operator_token,
                payload={"question": "q", "answer": "a", "source_key": "k"},
                override_host=bad_host,
            )
            self.assertEqual(code_p, 403, bad_host)
            self.assertEqual(post["type"], "HostError")

    def test_web_blocks_disallowed_origin_and_cross_site_fetch(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice", operator_token="tok-origin-1")
        host, port, _ = self._start_http(app)
        tok = app.operator_token

        for bad_headers in (
            {"Origin": "http://evil.example"},
            {"Origin": f"http://evil.example:{port}"},
            {"Origin": "https://127.0.0.1:" + str(port)},
            {"Origin": "null"},
            {"Sec-Fetch-Site": "cross-site"},
            {"Sec-Fetch-Site": "same-site"},
        ):
            code_g, res_g = self._http_json(host, port, "/api/state", token=tok, extra_headers=bad_headers)
            self.assertEqual(code_g, 403, bad_headers)
            self.assertEqual(res_g["type"], "OriginError")

            code_p, res_p = self._http_json(
                host, port, "/api/clock",
                method="POST",
                token=tok,
                payload={"now": float(101 * DAY)},
                extra_headers=bad_headers,
            )
            self.assertEqual(code_p, 403, bad_headers)
            self.assertEqual(res_p["type"], "OriginError")

        # Legitimate same-origin request succeeds
        code_ok, res_ok = self._http_json(
            host, port, "/api/state",
            token=tok,
            extra_headers={"Origin": f"http://127.0.0.1:{port}", "Sec-Fetch-Site": "same-origin"},
        )
        self.assertEqual(code_ok, 200)
        self.assertTrue(res_ok["ok"])

    def test_web_get_state_requires_token_and_never_mutates_clock(self) -> None:
        initial = float(100 * DAY)
        app = MemoryWebApp(self.db_path, owner="alice", initial_now=initial)
        host, port, _ = self._start_http(app)

        # Unauthenticated GET /api/state must be denied (no plaintext leak, no clock mutation)
        code, denied = self._http_json(host, port, f"/api/state?now={int(200 * DAY)}")
        self.assertEqual(code, 403)
        self.assertEqual(denied["type"], "CSRFError")
        self.assertEqual(app.current_now, initial)

        # Authenticated GET /api/state?now=... previews timestamp WITHOUT mutating app.current_now
        code2, preview = self._http_json(
            host, port, f"/api/state?now={int(150 * DAY)}", token=app.operator_token
        )
        self.assertEqual(code2, 200)
        self.assertEqual(preview["now"], float(150 * DAY))
        self.assertEqual(app.current_now, initial)

    def test_web_rejects_non_ascii_operator_token_without_500(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice")
        host, port, _ = self._start_http(app)

        # Latin-1 non-ASCII header bytes must return clean 403 CSRFError instead of TypeError 500
        status_g, _h, raw_g = self._raw_request(
            host, port, "GET", "/api/state", headers={"X-LM-Operator-Token": "bad-tok-\xe9"}
        )
        self.assertEqual(status_g, 403)
        self.assertEqual(json.loads(raw_g.decode("utf-8"))["type"], "CSRFError")

        status_p, _h2, raw_p = self._raw_request(
            host, port, "POST", "/api/clock",
            body=b"{}",
            headers={"Content-Type": "application/json", "X-LM-Operator-Token": "bad-tok-\xe9"},
        )
        self.assertEqual(status_p, 403)
        self.assertEqual(json.loads(raw_p.decode("utf-8"))["type"], "CSRFError")

    def test_web_rejects_invalid_negative_and_oversized_content_length(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice", max_body_bytes=128)
        host, port, _ = self._start_http(app)
        tok = app.operator_token

        for bad_cl in ("abc", "-1", "-50", "+10", "1.5", ""):
            status, _h, raw = self._raw_request(
                host, port, "POST", "/api/clock",
                body=b"",
                headers={
                    "Content-Type": "application/json",
                    "X-LM-Operator-Token": tok,
                    "Content-Length": bad_cl,
                },
            )
            self.assertEqual(status, 400, bad_cl)
            self.assertEqual(json.loads(raw.decode("utf-8"))["type"], "ContentLengthError")

        # Transfer-Encoding: chunked rejected cleanly
        status_te, _h_te, raw_te = self._raw_request(
            host, port, "POST", "/api/clock",
            body=b"0\r\n\r\n",
            headers={
                "Content-Type": "application/json",
                "X-LM-Operator-Token": tok,
                "Transfer-Encoding": "chunked",
            },
        )
        self.assertEqual(status_te, 400)
        self.assertEqual(json.loads(raw_te.decode("utf-8"))["type"], "ContentLengthError")

        # Body larger than max_body_bytes rejected with 413 PayloadTooLargeError
        big_payload = json.dumps({"pad": "x" * 256}).encode("utf-8")
        status_big, _h_big, raw_big = self._raw_request(
            host, port, "POST", "/api/clock",
            body=big_payload,
            headers={
                "Content-Type": "application/json",
                "X-LM-Operator-Token": tok,
                "Content-Length": str(len(big_payload)),
            },
        )
        self.assertEqual(status_big, 413)
        self.assertEqual(json.loads(raw_big.decode("utf-8"))["type"], "PayloadTooLargeError")

    def test_web_csrf_missing_token_on_post(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice")
        host, port, _ = self._start_http(app)
        code, denied = self._http_json(
            host, port, "/api/record",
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
        acc, dropped = app.resolve_access({
            "owner": "attacker",
            "session": "s2",
            "active_permissions": ["memory:write", "memory:confirm", "memory:decay_owner"],
        })
        self.assertEqual(acc.owner, "trusted-op")
        self.assertEqual(acc.session, "s2")
        self.assertEqual(acc.permissions, frozenset({"memory:write"}))
        self.assertEqual(dropped, ["memory:confirm", "memory:decay_owner"])

        host, port, _ = self._start_http(app)
        code, err = self._http_json(
            host, port, "/api/decay", method="POST", payload={}, token=app.operator_token
        )
        self.assertEqual(code, 403)
        self.assertEqual(err["type"], "PermissionError")

    def test_web_in_process_ticket_issue_redeem_and_version_void(self) -> None:
        app = MemoryWebApp(self.db_path, owner="u", default_session="s", default_project="p")
        host, port, _ = self._start_http(app)
        tok = app.operator_token

        code, rec = self._http_json(
            host, port, "/api/record",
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
            host, port, "/api/catalog",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 1, "query": "猪脚饭", "max_depth": 5},
        )
        self.assertEqual(code, 200)
        self.assertIsNotNone(cat["token"])
        self.assertEqual(cat["ticket_keys"], ["addr"])

        code, opened = self._http_json(
            host, port, "/api/open-details",
            method="POST",
            token=tok,
            payload={"token": cat["token"], "keys": ["addr"], "active_permissions": []},
        )
        self.assertEqual(code, 200)
        self.assertTrue(opened["redeemed"])
        self.assertEqual(opened["values"], {"addr": "新港西路"})

        code, conf = self._http_json(
            host, port, "/api/confirm",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 1, "keys": ["addr"], "include_summary": False},
        )
        self.assertEqual(code, 200)
        self.assertEqual(conf["version"], 2)

        code, voided = self._http_json(
            host, port, "/api/open-details",
            method="POST",
            token=tok,
            payload={"token": cat["token"], "keys": ["addr"]},
        )
        self.assertEqual(code, 200)
        self.assertFalse(voided["redeemed"])

        code, perm = self._http_json(
            host, port, "/api/read-permanent",
            method="POST",
            token=tok,
            payload={"memory_id": mid, "version": 2, "keys": ["addr"], "max_depth": 5},
        )
        self.assertEqual(code, 200)
        self.assertEqual(perm["values"], {"addr": "新港西路"})

    def test_web_search_decay_audit_batch_and_reset_guard(self) -> None:
        app = MemoryWebApp(self.db_path, allow_reset=False)
        host, port, _ = self._start_http(app)
        tok = app.operator_token

        code, reset_denied = self._http_json(
            host, port, "/api/reset-demo", method="POST", token=tok, payload={}
        )
        self.assertEqual(code, 403)
        self.assertEqual(reset_denied["type"], "PermissionError")

        jsonl = json.dumps({
            "op": "record",
            "question": "q-batch",
            "answer": "艇仔粥",
            "source_key": "b-1",
            "summary": "夜宵艇仔粥",
            "fields": {"price": "18"},
        }, ensure_ascii=False)
        code, imp = self._http_json(
            host, port, "/api/batch/import", method="POST", token=tok, payload={"jsonl": jsonl}
        )
        self.assertEqual(code, 200)
        self.assertEqual(imp["applied"], 1)
        mid = imp["results"][0]["admission"]["memory_id"]
        pid = imp["results"][0]["point_id"]

        code, srch = self._http_json(
            host, port, "/api/search", method="POST", token=tok, payload={"query": "艇仔粥"}
        )
        self.assertEqual(code, 200)
        self.assertEqual(len(srch["hits"]), 1)

        code, gm = self._http_json(
            host, port, "/api/get-memory", method="POST", token=tok, payload={"memory_id": mid}
        )
        self.assertEqual(code, 200)
        self.assertEqual(gm["hit"]["level"], "ID")

        code, st = self._http_json(host, port, "/api/state?session=s-main", token=tok)
        self.assertEqual(code, 200)
        self.assertEqual(st["stats"]["active_memories"], 1)

        code, _ = self._http_json(
            host, port, "/api/clock", method="POST", token=tok, payload={"now": float(100 * DAY + 60)}
        )
        self.assertEqual(code, 200)
        self.assertEqual(app.current_now, float(100 * DAY + 60))

        code, cls_out = self._http_json(
            host, port, "/api/classify-details",
            method="POST", token=tok,
            payload={"memory_id": mid, "version": 1, "details": {"extra": "yes"}},
        )
        self.assertEqual(code, 200)
        self.assertIsNotNone(cls_out["classification"])

        code, app_out = self._http_json(
            host, port, "/api/append-details",
            method="POST", token=tok,
            payload={"memory_id": mid, "version": 1, "details": {"extra": "yes"}},
        )
        self.assertEqual(code, 200)
        self.assertEqual(app_out["version"], 2)

        code, cd_out = self._http_json(
            host, port, "/api/correct-detail",
            method="POST", token=tok,
            payload={"memory_id": mid, "version": 2, "key": "price", "value": "20"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(cd_out["version"], 3)

        code, cs_out = self._http_json(
            host, port, "/api/correct-summary",
            method="POST", token=tok,
            payload={"memory_id": mid, "version": 3, "summary": "夜宵生滚艇仔粥"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(cs_out["version"], 4)
        self.assertTrue(cs_out["observed_preserved"])

        code, att_out = self._http_json(
            host, port, "/api/attest",
            method="POST", token=tok,
            payload={"memory_id": mid, "version": 4, "evidence_key": "receipt-1"},
        )
        self.assertEqual(code, 200)
        self.assertTrue(att_out["attested"])

        code, p_extra = self._http_json(
            host, port, "/api/record",
            method="POST", token=tok,
            payload={"question": "q2", "answer": "a2", "source_key": "b-adopt"},
        )
        self.assertEqual(code, 200)
        code, adp_out = self._http_json(
            host, port, "/api/adopt",
            method="POST", token=tok,
            payload={"memory_id": mid, "version": 4, "point_id": p_extra["point_id"]},
        )
        self.assertEqual(code, 200)
        self.assertTrue(adp_out["adopted"])

        code, ep_out = self._http_json(
            host, port, "/api/erase-point",
            method="POST", token=tok,
            payload={"point_id": p_extra["point_id"]},
        )
        self.assertEqual(code, 200)
        self.assertTrue(ep_out["erased"])

        code, _ = self._http_json(host, port, "/api/no-such-route")
        self.assertEqual(code, 404)
        code, _ = self._http_json(host, port, "/api/unknown-post", method="POST", token=tok, payload={})
        self.assertEqual(code, 404)

        code, exp = self._http_json(
            host, port, "/api/batch/export",
            method="POST", token=tok,
            payload={"all_owner": True, "field_keys": ["price"]},
        )
        self.assertEqual(code, 200)
        self.assertEqual(exp["rows"][0]["fields"], {"price": "20"})

        code, dec = self._http_json(
            host, port, "/api/decay",
            method="POST", token=tok,
            payload={"now": float(135 * DAY)},
        )
        self.assertEqual(code, 200)
        self.assertGreaterEqual(dec["count"], 1)

        code, fgt = self._http_json(
            host, port, "/api/forget",
            method="POST", token=tok,
            payload={"memory_id": mid, "erase_text": True},
        )
        self.assertEqual(code, 200)
        self.assertTrue(fgt["forgotten"])

        code, aud = self._http_json(
            host, port, "/api/audit",
            method="POST", token=tok,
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

    def test_web_rejects_duplicate_sec_fetch_site_and_bad_post_param_types(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice")
        host, port, _ = self._start_http(app)
        tok = app.operator_token

        # Duplicate Sec-Fetch-Site headers must be rejected with 403 OriginError
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.putrequest("GET", "/api/state")
            conn.putheader("X-LM-Operator-Token", tok)
            conn.putheader("Sec-Fetch-Site", "same-origin")
            conn.putheader("Sec-Fetch-Site", "cross-site")
            conn.endheaders()
            resp = conn.getresponse()
            raw = resp.read()
            self.assertEqual(resp.status, 403)
            self.assertEqual(json.loads(raw.decode("utf-8"))["type"], "OriginError")
        finally:
            conn.close()

        # Wrong parameter types on authenticated POST must return clean 400 TypeError (not 500)
        for endpoint, bad_payload in (
            ("/api/catalog", {"memory_id": "m1", "version": None}),
            ("/api/confirm", {"memory_id": "m1", "version": ["bad"]}),
            ("/api/erase-point", {"point_id": {"bad": 1}}),
            ("/api/search", {"query": "q", "limit": None}),
        ):
            code, res = self._http_json(host, port, endpoint, method="POST", token=tok, payload=bad_payload)
            self.assertEqual(code, 400, (endpoint, bad_payload))
            self.assertEqual(res["type"], "TypeError")

    def test_web_request_body_read_timeout_returns_408(self) -> None:
        app = MemoryWebApp(self.db_path, owner="alice", request_timeout_sec=0.15)
        host, port, _ = self._start_http(app)
        tok = app.operator_token

        # Send headers promising 64 bytes but deliver only 2 bytes so rfile.read times out
        raw_req = (
            f"POST /api/clock HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"X-LM-Operator-Token: {tok}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: 64\r\n"
            f"\r\n"
            f"{{"
        ).encode("ascii")
        with socket.create_connection((host, port), timeout=5) as sock:
            sock.sendall(raw_req)
            chunks: list[bytes] = []
            sock.settimeout(3.0)
            while True:
                try:
                    part = sock.recv(4096)
                except TimeoutError:
                    break
                if not part:
                    break
                chunks.append(part)
                if b"}" in part:
                    break
        response_text = b"".join(chunks).decode("utf-8", errors="replace")
        self.assertIn("408", response_text)
        self.assertIn("TimeoutError", response_text)

    def test_web_resolve_allowed_hosts_with_allow_remote(self) -> None:
        # Wildcard bind keeps strict loopback allowlist unless --allowed-host is explicitly passed
        self.assertEqual(
            resolve_allowed_hosts("0.0.0.0"),
            frozenset({"127.0.0.1", "localhost", "::1", "10.0.2.2"}),
        )
        self.assertEqual(
            resolve_allowed_hosts("::"),
            frozenset({"127.0.0.1", "localhost", "::1", "10.0.2.2"}),
        )
        # Explicit non-wildcard bind host and --allowed-host entries are included
        self.assertEqual(
            resolve_allowed_hosts("192.168.1.20", ["ops.internal", "[::1]"]),
            frozenset({"127.0.0.1", "localhost", "::1", "10.0.2.2", "192.168.1.20", "ops.internal"}),
        )
        # Port or malformed host in --allowed-host is rejected
        with self.assertRaises(ValueError):
            resolve_allowed_hosts("0.0.0.0", ["ops.internal:8765"])
        with self.assertRaises(ValueError):
            resolve_allowed_hosts("0.0.0.0", ["bad host"])

    def test_format_listen_url_and_ipv6_server_binding(self) -> None:
        self.assertEqual(format_listen_url("127.0.0.1", 8765), "http://127.0.0.1:8765/")
        self.assertEqual(format_listen_url("0.0.0.0", 8765), "http://127.0.0.1:8765/")
        self.assertEqual(format_listen_url("::1", 8765), "http://[::1]:8765/")
        self.assertEqual(format_listen_url("::", 8765), "http://[::1]:8765/")

        app = MemoryWebApp(self.db_path)
        try:
            srv = make_http_server("::1", 0, make_handler(app))
        except OSError as exc:
            self.skipTest(f"IPv6 loopback unavailable in this environment: {exc}")
        try:
            self.assertEqual(srv.address_family, socket.AF_INET6)
            port = int(srv.server_address[1])
            self.assertEqual(format_listen_url("::1", port), f"http://[::1]:{port}/")
        finally:
            srv.server_close()

    def test_web_state_rejects_non_finite_now_query(self) -> None:
        app = MemoryWebApp(self.db_path)
        host, port, _ = self._start_http(app)
        tok = app.operator_token
        for bad_now in ("nan", "inf", "-inf"):
            code, res = self._http_json(host, port, f"/api/state?now={bad_now}", token=tok)
            self.assertEqual(code, 400, msg=bad_now)
            self.assertEqual(res["type"], "ValueError")

    def test_post_clock_rejects_non_finite_and_bool_now(self) -> None:
        app = MemoryWebApp(self.db_path)
        host, port, _ = self._start_http(app)
        tok = app.operator_token
        orig_now = app.current_now
        for bad_now in ("nan", "inf", "-inf", True, False):
            code, res = self._http_json(
                host, port, "/api/clock", method="POST", token=tok, payload={"now": bad_now}
            )
            self.assertEqual(code, 400, msg=repr(bad_now))
            self.assertEqual(res["type"], "ValueError")
        self.assertEqual(app.current_now, orig_now)

    def test_read_only_blocks_reset_and_all_mutations_without_touching_db(self) -> None:
        from layered_memory.service import MemoryService

        MemoryService(self.db_path)
        before_bytes = self.db_path.read_bytes()
        app = MemoryWebApp(
            self.db_path,
            owner="alice",
            allow_reset=True,
            read_only=True,
            initial_now=float(100 * DAY),
        )
        host, port, _ = self._start_http(app)
        tok = app.operator_token

        for endpoint, payload in (
            ("/api/reset-demo", {}),
            ("/api/scenarios/run", {"scenario": "l1_search", "target": "live"}),
            ("/api/decay", {"dry_run": False}),
            ("/api/record", {"question": "q", "answer": "a", "source_key": "k"}),
            ("/api/graph/link", {"src_id": "a", "dst_id": "b", "relation": "related"}),
            ("/api/graph/unlink", {"src_id": "a", "dst_id": "b"}),
            ("/api/snapshots/create", {"label": "blocked"}),
            ("/api/consolidate/apply", {"dry_run": False}),
            ("/api/handoff/import", {"packet": {}, "dry_run": False}),
            ("/api/ingest", {"content": "# note", "dry_run": False}),
        ):
            code, res = self._http_json(
                host, port, endpoint, method="POST", token=tok, payload=payload
            )
            self.assertEqual(code, 403, msg=(endpoint, res))
            self.assertEqual(res["type"], "PermissionError")

        self.assertTrue(self.db_path.exists())
        self.assertEqual(self.db_path.read_bytes(), before_bytes)

    def test_web_rejects_bool_and_non_finite_numeric_inputs(self) -> None:
        import math
        from layered_memory.web import _parse_details

        with self.assertRaises(ValueError):
            MemoryWebApp(self.db_path, initial_now=math.nan)
        with self.assertRaises(ValueError):
            _parse_details([{"key": "k", "value": "v", "depth": True}])
        with self.assertRaises(ValueError):
            _parse_details([{"key": "k", "value": "v", "expires_at": math.inf}])

        app = MemoryWebApp(self.db_path, owner="alice", initial_now=float(100 * DAY))
        host, port, _ = self._start_http(app)
        tok = app.operator_token

        for endpoint, payload in (
            ("/api/search", {"query": "q", "limit": True}),
            (
                "/api/record",
                {"question": "q", "answer": "a", "source_key": "s1", "summary": "sum", "admission_score": "nan"},
            ),
            (
                "/api/attest",
                {"memory_id": "m1", "version": 1, "observed_at": True},
            ),
            (
                "/api/consolidate/apply",
                {"dry_run": True, "threshold": "inf"},
            ),
        ):
            code, res = self._http_json(
                host, port, endpoint, method="POST", token=tok, payload=payload
            )
            self.assertEqual(code, 400, msg=(endpoint, payload, res))
            self.assertEqual(res["type"], "ValueError")

        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request("DELETE", "/api/watches?name=w1&now=nan", headers={"X-LM-Operator-Token": tok})
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 400)
            self.assertEqual(body["type"], "ValueError")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
