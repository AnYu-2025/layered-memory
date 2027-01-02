# SPDX-License-Identifier: MIT
"""Security and end-to-end HTTP tests for StudyLedger's local web server."""

from __future__ import annotations

import hashlib
import http.client
import json
import socket
import sqlite3
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

from layered_memory import DAY
from layered_memory.study_web import StudyWebApp, build_study_parser, make_study_handler
from layered_memory.web import resolve_allowed_hosts


class StudyWebServerTest(unittest.TestCase):
    def _start_server(
        self,
        *,
        max_body_bytes: int = 2 * 1024 * 1024,
        request_timeout_sec: float = 10.0,
        allowed_hosts: frozenset[str] | None = None,
        seed_demo: bool = False,
    ) -> tuple[StudyWebApp, int]:
        tmp = tempfile.TemporaryDirectory(prefix="lm-study-web-test-")
        self.addCleanup(tmp.cleanup)
        db_path = Path(tmp.name) / "study.db"
        app = StudyWebApp(
            db_path,
            initial_now=100.0 * DAY,
            max_body_bytes=max_body_bytes,
            request_timeout_sec=request_timeout_sec,
            allowed_hosts=allowed_hosts,
        )
        if seed_demo:
            app.seed_demo()
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_study_handler(app))
        port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        # LIFO order: shutdown -> join -> server_close
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        return app, port

    def _req(
        self,
        port: int,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 5.0,
    ) -> tuple[int, dict[str, str], dict[str, Any] | str]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            try:
                parsed: dict[str, Any] | str = json.loads(raw)
            except json.JSONDecodeError:
                parsed = raw
            return resp.status, hdrs, parsed
        finally:
            conn.close()

    def test_index_csp_headers_and_bootstrap_token(self) -> None:
        app, port = self._start_server()
        status, hdrs, body = self._req(port, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIsInstance(body, str)
        self.assertIn(app.operator_token, body)
        self.assertIn("frame-ancestors 'none'", hdrs.get("content-security-policy", ""))
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
        # Verify partial ticket countdown IDs and two-step physical erase controls exist
        self.assertIn("ticket-rem-pill", body)
        self.assertIn("ticket-rem-bar", body)
        self.assertIn("arm-erase", body)
        self.assertIn("cancel-erase", body)

    def test_dns_rebinding_host_header_rejected_on_get_and_post(self) -> None:
        app, port = self._start_server()
        st1, _, b1 = self._req(port, "GET", "/", headers={"Host": "evil.example"})
        self.assertEqual(st1, 403)
        self.assertIsInstance(b1, dict)
        self.assertEqual(b1["type"], "HostError")

        st2, _, b2 = self._req(
            port,
            "POST",
            "/api/study/seed-demo",
            headers={"Host": f"127.0.0.1:{port + 1}", "X-LM-Operator-Token": app.operator_token},
            body=b"{}",
        )
        self.assertEqual(st2, 403)
        self.assertIsInstance(b2, dict)
        self.assertEqual(b2["type"], "HostError")

    def test_origin_and_duplicate_sec_fetch_site_rejected(self) -> None:
        app, port = self._start_server()
        st1, _, b1 = self._req(
            port,
            "GET",
            "/api/study/state",
            headers={
                "X-LM-Operator-Token": app.operator_token,
                "Origin": "http://evil.example",
            },
        )
        self.assertEqual(st1, 403)
        self.assertIsInstance(b1, dict)
        self.assertEqual(b1["type"], "OriginError")

        # Raw socket to send duplicate Sec-Fetch-Site headers
        raw_req = (
            f"GET /api/study/state HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-LM-Operator-Token: {app.operator_token}\r\n"
            f"Sec-Fetch-Site: same-origin\r\n"
            f"Sec-Fetch-Site: cross-site\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            sock.sendall(raw_req)
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            resp = b"".join(chunks).decode("utf-8", errors="replace")
        self.assertIn("403", resp.splitlines()[0])
        self.assertIn("OriginError", resp)

        for bad_origin in ("http://[::1", "http://127.0.0.1:abc", "http://127.0.0.1:99999"):
            st_mal, _, b_mal = self._req(
                port,
                "GET",
                "/api/study/state",
                headers={
                    "X-LM-Operator-Token": app.operator_token,
                    "Origin": bad_origin,
                },
            )
            self.assertEqual(st_mal, 403, msg=f"malformed Origin {bad_origin!r} must return 403")
            self.assertIsInstance(b_mal, dict)
            self.assertEqual(b_mal["type"], "OriginError")

    def test_state_requires_token_rejects_non_ascii_and_is_read_only(self) -> None:
        app, port = self._start_server()
        st_missing, _, _ = self._req(port, "GET", "/api/study/state")
        self.assertEqual(st_missing, 403)

        st_non_ascii, _, b_na = self._req(
            port,
            "GET",
            "/api/study/state",
            headers={"X-LM-Operator-Token": "令牌-非ASCII".encode("utf-8").decode("latin-1")},
        )
        self.assertEqual(st_non_ascii, 403)
        self.assertIsInstance(b_na, dict)
        self.assertEqual(b_na["type"], "CSRFError")

        orig_now = app.current_now
        preview_now = orig_now + 45 * DAY
        st_ok, _, state = self._req(
            port,
            "GET",
            f"/api/study/state?now={preview_now}",
            headers={"X-LM-Operator-Token": app.operator_token},
        )
        self.assertEqual(st_ok, 200)
        self.assertIsInstance(state, dict)
        self.assertTrue(state["clock_is_preview"])
        self.assertEqual(app.current_now, orig_now)

    def test_post_framing_body_limit_and_type_error_handling(self) -> None:
        app, port = self._start_server(max_body_bytes=64)
        base_h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        # Transfer-Encoding rejected
        st_te, _, _ = self._req(
            port, "POST", "/api/study/clock", headers={**base_h, "Transfer-Encoding": "chunked"}, body=b"0\r\n\r\n"
        )
        self.assertEqual(st_te, 400)

        # Negative Content-Length rejected
        raw_cl = (
            f"POST /api/study/clock HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-LM-Operator-Token: {app.operator_token}\r\n"
            f"Content-Length: -5\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            sock.sendall(raw_cl)
            resp = sock.recv(4096).decode("utf-8", errors="replace")
        self.assertIn("400", resp.splitlines()[0])

        # Exceeds max_body_bytes -> 413
        big = json.dumps({"note": "x" * 200}).encode("utf-8")
        st_big, _, _ = self._req(port, "POST", "/api/study/clock", headers=base_h, body=big)
        self.assertEqual(st_big, 413)

        # Invalid parameter type -> 400 (never 500)
        bad_type = json.dumps({"advance_days": []}).encode("utf-8")
        st_type, _, _ = self._req(port, "POST", "/api/study/clock", headers=base_h, body=bad_type)
        self.assertEqual(st_type, 400)

    def test_stalled_post_body_returns_408_timeout(self) -> None:
        app, port = self._start_server(request_timeout_sec=0.3)
        req = (
            f"POST /api/study/clock HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-LM-Operator-Token: {app.operator_token}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: 50\r\n"
            f"Connection: close\r\n\r\n"
            f"{{\"advance_days\": "
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
            sock.sendall(req)
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            resp = b"".join(chunks).decode("utf-8", errors="replace")
        self.assertIn("408", resp.splitlines()[0])
        self.assertIn("TimeoutError", resp)

    def test_allow_remote_keeps_host_validation_with_allowed_host(self) -> None:
        parser = build_study_parser()
        args = parser.parse_args(["--host", "0.0.0.0", "--allow-remote", "--allowed-host", "study.lan"])
        allowed = resolve_allowed_hosts(args.host, args.allowed_host)
        self.assertIn("study.lan", allowed)
        self.assertNotIn("0.0.0.0", allowed)
        app, port = self._start_server(allowed_hosts=allowed)
        st_ok, _, _ = self._req(port, "GET", "/api/health", headers={"Host": f"study.lan:{port}"})
        self.assertEqual(st_ok, 200)
        st_bad, _, _ = self._req(port, "GET", "/api/health", headers={"Host": f"evil.lan:{port}"})
        self.assertEqual(st_bad, 403)

    def test_end_to_end_demo_seed_correction_quiz_ticket_search_and_decay(self) -> None:
        app, port = self._start_server(seed_demo=True)
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        st, _, state = self._req(port, "GET", "/api/study/state", headers=h)
        self.assertEqual(st, 200)
        self.assertIsInstance(state, dict)
        self.assertGreaterEqual(len(state["cards"]), 4)
        self.assertTrue(all(c["is_demo"] for c in state["cards"]))

        # Hybrid search finds TLB note from English alias not present in summary
        st_s, _, sres = self._req(
            port,
            "POST",
            "/api/study/search/hybrid",
            headers=h,
            body=json.dumps({"query": "Translation Lookaside Buffer"}).encode("utf-8"),
        )
        self.assertEqual(st_s, 200)
        self.assertIsInstance(sres, dict)
        self.assertGreaterEqual(sres["result"]["hybrid"]["expanded_only_count"], 1)

        # Dual-column OCR correction on page-fault card
        pf_card = [c for c in state["cards"] if c["canonical_key"] == "page-fault"][0]
        st_c, _, cres = self._req(
            port,
            "POST",
            "/api/study/correct",
            headers=h,
            body=json.dumps({
                "memory_id": pf_card["memory_id"],
                "version": pf_card["version"],
                "new_summary": "缺页中断发生后，系统从磁盘调入目标页并更新页表",
                "reason": "修正 OCR 错字",
            }).encode("utf-8"),
        )
        self.assertEqual(st_c, 200)
        self.assertIsInstance(cres, dict)
        self.assertTrue(cres["result"]["updated"])
        new_ver = cres["result"]["version"]

        # Open 5s ticket reflection field
        st_t, _, tres = self._req(
            port,
            "POST",
            "/api/study/ticket/reflection",
            headers=h,
            body=json.dumps({"memory_id": pf_card["memory_id"], "version": new_ver}).encode("utf-8"),
        )
        self.assertEqual(st_t, 200)
        self.assertIsInstance(tres, dict)
        self.assertTrue(tres["result"]["opened"])
        self.assertIn("trap", tres["result"]["values"]["reflection"])

        # Quiz start hides answer, passing attempt enables confirm
        st_q, _, qres = self._req(
            port,
            "POST",
            "/api/study/quiz/start",
            headers=h,
            body=json.dumps({"memory_id": pf_card["memory_id"]}).encode("utf-8"),
        )
        self.assertEqual(st_q, 200)
        self.assertIsInstance(qres, dict)
        self.assertTrue(qres["result"]["answer_hidden"])

        st_sub, _, sub_res = self._req(
            port,
            "POST",
            "/api/study/quiz/submit",
            headers=h,
            body=json.dumps({
                "memory_id": pf_card["memory_id"],
                "response_text": "磁盘调入，更新页表，恢复执行",
            }).encode("utf-8"),
        )
        self.assertEqual(st_sub, 200)
        self.assertIsInstance(sub_res, dict)
        self.assertTrue(sub_res["result"]["passed"])

        st_cf, _, cf_res = self._req(
            port,
            "POST",
            "/api/study/confirm",
            headers=h,
            body=json.dumps({"memory_id": pf_card["memory_id"], "version": new_ver}).encode("utf-8"),
        )
        self.assertEqual(st_cf, 200)
        self.assertIsInstance(cf_res, dict)
        self.assertTrue(cf_res["result"]["confirmed"])

        # Export relay bundle
        st_exp, _, exp_res = self._req(port, "POST", "/api/study/relay/export", headers=h, body=b"{}")
        self.assertEqual(st_exp, 200)
        self.assertIsInstance(exp_res, dict)
        self.assertEqual(exp_res["result"]["format"], "studyledger.course_bundle.v1")

        # Advance clock +30d and run scoped decay
        self._req(port, "POST", "/api/study/clock", headers=h, body=json.dumps({"advance_days": 30}).encode("utf-8"))
        st_d, _, d_res = self._req(
            port, "POST", "/api/study/decay", headers=h, body=json.dumps({"scoped": True}).encode("utf-8")
        )
        self.assertEqual(st_d, 200)
        self.assertIsInstance(d_res, dict)
        self.assertGreaterEqual(d_res["result"]["action_count"], 1)

    def test_forget_erase_endpoint_and_unknown_endpoint_404(self) -> None:
        app, port = self._start_server(seed_demo=True)
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}
        _, _, state = self._req(port, "GET", "/api/study/state", headers=h)
        assert isinstance(state, dict)
        aging = [c for c in state["cards"] if c["canonical_key"] == "legacy-batch-note"][0]
        st_f, _, f_res = self._req(
            port,
            "POST",
            "/api/study/forget",
            headers=h,
            body=json.dumps({"memory_id": aging["memory_id"], "erase_text": True}).encode("utf-8"),
        )
        self.assertEqual(st_f, 200)
        self.assertIsInstance(f_res, dict)
        self.assertTrue(f_res["result"]["sidecar_erased"])

        st_404, _, _ = self._req(port, "POST", "/api/study/does-not-exist", headers=h, body=b"{}")
        self.assertEqual(st_404, 404)

    def test_capture_reflection_denied_403_and_malicious_bundle_rejected_400(self) -> None:
        app, port = self._start_server()
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        # Narrowed permissions lacking memory:read_pinned must return 403 (fail-closed)
        st_refl, _, b_refl = self._req(
            port,
            "POST",
            "/api/study/capture",
            headers=h,
            body=json.dumps({
                "question": "Q",
                "raw_transcript": "Raw",
                "summary": "Sum",
                "canonical_key": "k-refl",
                "reflection": "sensitive reflection",
                "permissions": ["conversation:write", "memory:write"],
            }).encode("utf-8"),
        )
        self.assertEqual(st_refl, 403)
        self.assertIsInstance(b_refl, dict)
        self.assertEqual(b_refl["type"], "PermissionError")

        # Malicious bundle containing forget op or bare-string aliases must return 400
        st_bad_op, _, _ = self._req(
            port,
            "POST",
            "/api/study/relay/import",
            headers=h,
            body=json.dumps({
                "bundle": {
                    "format": "studyledger.course_bundle.v1",
                    "glossary_terms": [],
                    "import_ops": [{"op": "forget", "memory_id": "m1", "erase_text": True}],
                }
            }).encode("utf-8"),
        )
        self.assertEqual(st_bad_op, 400)

        st_bad_alias, _, _ = self._req(
            port,
            "POST",
            "/api/study/relay/import",
            headers=h,
            body=json.dumps({
                "bundle": {
                    "format": "studyledger.course_bundle.v1",
                    "glossary_terms": [{"canonical_key": "tlb", "term": "TLB", "aliases": "快表"}],
                    "import_ops": [],
                }
            }).encode("utf-8"),
        )
        self.assertEqual(st_bad_alias, 400)

    def test_delta_relay_markdown_and_tamper_rejection_endpoints(self) -> None:
        app, port = self._start_server(seed_demo=True)
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        # Export delta packet
        st_exp, _, exp_res = self._req(
            port,
            "POST",
            "/api/study/relay/delta-export",
            headers=h,
            body=json.dumps({"source_device": "phone-qa", "packet_id": "pkt-web-1"}).encode("utf-8"),
        )
        self.assertEqual(st_exp, 200)
        assert isinstance(exp_res, dict)
        packet = exp_res["result"]
        self.assertEqual(packet["format"], "studyledger.delta.v1")
        self.assertNotIn("trap", json.dumps(packet, ensure_ascii=False))

        # Tampered packet rejected with 400
        tampered = json.loads(json.dumps(packet))
        tampered["import_ops"][0]["summary"] = "tampered summary"
        st_bad, _, _ = self._req(
            port,
            "POST",
            "/api/study/relay/delta-import",
            headers=h,
            body=json.dumps({"packet": tampered}).encode("utf-8"),
        )
        self.assertEqual(st_bad, 400)

        # Cross-course import rejected with 400
        st_course_mismatch, _, _ = self._req(
            port,
            "POST",
            "/api/study/relay/delta-import",
            headers=h,
            body=json.dumps({"course": "CS-OTHER", "packet": packet}).encode("utf-8"),
        )
        self.assertEqual(st_course_mismatch, 400)

        # Valid delta import succeeds and second call is idempotent
        st_imp1, _, imp1 = self._req(
            port,
            "POST",
            "/api/study/relay/delta-import",
            headers=h,
            body=json.dumps({"packet": packet}).encode("utf-8"),
        )
        self.assertEqual(st_imp1, 200)
        assert isinstance(imp1, dict)
        self.assertFalse(imp1["result"]["already_applied"])

        st_imp2, _, imp2 = self._req(
            port,
            "POST",
            "/api/study/relay/delta-import",
            headers=h,
            body=json.dumps({"packet": packet}).encode("utf-8"),
        )
        self.assertEqual(st_imp2, 200)
        assert isinstance(imp2, dict)
        self.assertTrue(imp2["result"]["already_applied"])

        # Markdown export excludes sensitive reflection
        st_md, _, md_res = self._req(
            port,
            "POST",
            "/api/study/relay/markdown",
            headers=h,
            body=json.dumps({"permanent_only": False}).encode("utf-8"),
        )
        self.assertEqual(st_md, 200)
        assert isinstance(md_res, dict)
        self.assertNotIn("trap", md_res["result"]["markdown"])
        self.assertIn("[演示数据]", md_res["result"]["markdown"])

        with self.subTest("F2 analytics endpoint auth, validation, and read-only shape"):
            st_a_no_tok, _, _ = self._req(port, "GET", "/api/study/analytics")
            self.assertEqual(st_a_no_tok, 403)
            st_a_bad_orig, _, _ = self._req(
                port,
                "GET",
                "/api/study/analytics",
                headers={"X-LM-Operator-Token": app.operator_token, "Origin": "http://evil.example"},
            )
            self.assertEqual(st_a_bad_orig, 403)
            for bad_days in ("6", "366", "true", "84.0", "-5", "abc"):
                st_bd, _, _ = self._req(
                    port,
                    "GET",
                    f"/api/study/analytics?days={bad_days}",
                    headers=h,
                )
                self.assertEqual(st_bd, 400, msg=f"days={bad_days!r} must be rejected")
            st_an, _, an_res = self._req(port, "GET", "/api/study/analytics?days=14", headers=h)
            self.assertEqual(st_an, 200)
            assert isinstance(an_res, dict)
            self.assertTrue(an_res["ok"])
            self.assertTrue(an_res["read_only"])
            body = an_res["result"]
            self.assertEqual(body["days"], 14)
            self.assertEqual(len(body["daily_counts"]), 14)
            self.assertEqual(body["daily_counts"][-1]["day_offset"], 0)
            self.assertEqual(body["daily_counts"][0]["day_offset"], -13)
            self.assertGreaterEqual(len(body["lecture_breakdown"]), 1)
            self.assertNotIn("trap", json.dumps(an_res, ensure_ascii=False))

        with self.subTest("F3 anki-tsv export endpoint auth, strict bool, and redaction"):
            st_t_no_tok, _, _ = self._req(port, "POST", "/api/study/export/anki-tsv", body=b"{}")
            self.assertEqual(st_t_no_tok, 403)
            st_t_bad_bool, _, _ = self._req(
                port,
                "POST",
                "/api/study/export/anki-tsv",
                headers=h,
                body=json.dumps({"permanent_only": "false"}).encode("utf-8"),
            )
            self.assertEqual(st_t_bad_bool, 400)
            st_t_def, _, t_def = self._req(
                port, "POST", "/api/study/export/anki-tsv", headers=h, body=b"{}"
            )
            self.assertEqual(st_t_def, 200)
            assert isinstance(t_def, dict)
            self.assertTrue(t_def["read_only"])
            self.assertEqual(t_def["result"]["format"], "studyledger.anki_tsv.v1")
            self.assertTrue(t_def["result"]["permanent_only"])
            self.assertNotIn("trap", t_def["result"]["tsv"])
            st_t_all, _, t_all = self._req(
                port,
                "POST",
                "/api/study/export/anki-tsv",
                headers=h,
                body=json.dumps({"permanent_only": False}).encode("utf-8"),
            )
            self.assertEqual(st_t_all, 200)
            assert isinstance(t_all, dict)
            self.assertGreaterEqual(t_all["result"]["card_count"], 1)
            self.assertNotIn("trap", t_all["result"]["tsv"])
            for row in t_all["result"]["tsv"].splitlines():
                self.assertEqual(len(row.split("\t")), 3)

    def test_eval_smoke_endpoint_is_isolated_from_live_db(self) -> None:
        app, port = self._start_server(seed_demo=True)
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        _, _, before_state = self._req(port, "GET", "/api/study/state", headers=h)
        assert isinstance(before_state, dict)
        before_count = len(before_state["cards"])

        st_ev, _, ev_res = self._req(
            port, "POST", "/api/study/eval/smoke", headers=h, body=b"{}", timeout=30.0
        )
        self.assertEqual(st_ev, 200)
        assert isinstance(ev_res, dict)
        report = ev_res["result"]["report"]
        self.assertEqual(report["corpus_origin"], "synthetic_smoke")
        self.assertIn("SYNTHETIC SMOKE", report["honesty_notice"])

        _, _, after_state = self._req(port, "GET", "/api/study/state", headers=h)
        assert isinstance(after_state, dict)
        self.assertEqual(len(after_state["cards"]), before_count)

    def test_manifest_webmanifest_csp_and_host_guard(self) -> None:
        app, port = self._start_server()
        st_idx, hdrs, html = self._req(port, "GET", "/")
        self.assertEqual(st_idx, 200)
        self.assertIn("manifest-src 'self'", hdrs.get("content-security-policy", ""))
        self.assertIsInstance(html, str)
        self.assertIn("/manifest.webmanifest", html)

        st_ok, m_hdrs, manifest = self._req(port, "GET", "/manifest.webmanifest")
        self.assertEqual(st_ok, 200)
        self.assertIn("application/manifest+json", m_hdrs.get("content-type", ""))
        assert isinstance(manifest, dict)
        self.assertEqual(manifest["short_name"], "StudyLedger")

        st_evil, _, _ = self._req(port, "GET", "/manifest.webmanifest", headers={"Host": "evil.example"})
        self.assertEqual(st_evil, 403)

    def test_ingest_draft_and_socratic_hint_endpoints(self) -> None:
        app, port = self._start_server(seed_demo=True)
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        st_d, _, dres = self._req(
            port,
            "POST",
            "/api/study/ingest/draft",
            headers=h,
            body=json.dumps({
                "raw_text": "缺页中段发生时调入页面，联系 13800138000",
                "source_type": "ocr_board",
            }).encode("utf-8"),
        )
        self.assertEqual(st_d, 200)
        assert isinstance(dres, dict)
        self.assertEqual(dres["result"]["canonical_key"], "page-fault")
        self.assertEqual(dres["result"]["desensitization"]["redaction_count"], 1)
        self.assertNotIn("13800138000", dres["result"]["sanitized_preview"])

        _, _, state = self._req(port, "GET", "/api/study/state", headers=h)
        assert isinstance(state, dict)
        pf = [c for c in state["cards"] if c["canonical_key"] == "page-fault"][0]

        for lvl in (1, 2):
            st_h, _, hres = self._req(
                port,
                "POST",
                "/api/study/quiz/hint",
                headers=h,
                body=json.dumps({"memory_id": pf["memory_id"], "hint_level": lvl}).encode("utf-8"),
            )
            self.assertEqual(st_h, 200)
            assert isinstance(hres, dict)
            self.assertTrue(hres["result"]["answer_hidden"])
            self.assertNotIn("trap", hres["result"]["hint_text"])

        st_bad, _, _ = self._req(
            port,
            "POST",
            "/api/study/quiz/hint",
            headers=h,
            body=json.dumps({"memory_id": pf["memory_id"], "hint_level": 4}).encode("utf-8"),
        )
        self.assertEqual(st_bad, 400)

    def test_pilot_endpoints_and_isolated_smoke(self) -> None:
        app, port = self._start_server(seed_demo=True)
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        _, _, before_state = self._req(port, "GET", "/api/study/state", headers=h)
        assert isinstance(before_state, dict)
        before_count = len(before_state["cards"])
        pf = [c for c in before_state["cards"] if c["canonical_key"] == "page-fault"][0]

        st_enr, _, enr = self._req(
            port,
            "POST",
            "/api/study/pilot/enroll",
            headers=h,
            body=json.dumps({"participant_code": "CAMPUS-WEB-01"}).encode("utf-8"),
        )
        self.assertEqual(st_enr, 200)
        assert isinstance(enr, dict)
        ph = enr["result"]["participant_hash"]

        st_ev, _, _ = self._req(
            port,
            "POST",
            "/api/study/pilot/event",
            headers=h,
            body=json.dumps({"participant_hash": ph, "event_type": "correction_completed", "duration_sec": 12.5}).encode("utf-8"),
        )
        self.assertEqual(st_ev, 200)

        st_q, _, qres = self._req(
            port,
            "POST",
            "/api/study/pilot/quiz",
            headers=h,
            body=json.dumps({
                "participant_hash": ph,
                "memory_id": pf["memory_id"],
                "response_text": "磁盘调入 更新页表",
                "study_ts": app.current_now - 50 * 3600.0,
                "quiz_ts": app.current_now,
            }).encode("utf-8"),
        )
        self.assertEqual(st_q, 200)
        assert isinstance(qres, dict)
        self.assertTrue(qres["result"]["eligible_48h"])

        st_rpt, _, rpt_res = self._req(port, "POST", "/api/study/pilot/report", headers=h, body=b"{}")
        self.assertEqual(st_rpt, 200)
        assert isinstance(rpt_res, dict)
        self.assertEqual(rpt_res["result"]["report"]["data_origin"], "pilot_recorded")
        self.assertIsNone(rpt_res["result"]["report"]["p_value"])

        st_sm, _, sm_res = self._req(
            port, "POST", "/api/study/pilot/smoke", headers=h, body=b"{}", timeout=30.0
        )
        self.assertEqual(st_sm, 200)
        assert isinstance(sm_res, dict)
        self.assertEqual(sm_res["result"]["report"]["data_origin"], "synthetic_smoke")
        self.assertIn("SYNTHETIC SMOKE", sm_res["result"]["report"]["honesty_notice"])

        _, _, after_state = self._req(port, "GET", "/api/study/state", headers=h)
        assert isinstance(after_state, dict)
        self.assertEqual(len(after_state["cards"]), before_count)

    def test_deployment_mode_bootstrap_and_state(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="lm-study-lan-test-")
        self.addCleanup(tmp.cleanup)
        app = StudyWebApp(
            Path(tmp.name) / "lan.db",
            allowed_hosts=frozenset({"127.0.0.1", "localhost", "study.lan"}),
            deployment_mode="lan_bridge_preliminary",
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_study_handler(app))
        port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)

        st_idx, _, html = self._req(port, "GET", "/")
        self.assertEqual(st_idx, 200)
        self.assertIsInstance(html, str)
        self.assertIn("lan_bridge_preliminary", html)

        st_s, _, state = self._req(
            port, "GET", "/api/study/state", headers={"X-LM-Operator-Token": app.operator_token}
        )
        self.assertEqual(st_s, 200)
        assert isinstance(state, dict)
        self.assertEqual(state["deployment_mode"], "lan_bridge_preliminary")

    def test_strict_boolean_rejection_and_courses_and_relay_cursor(self) -> None:
        app, port = self._start_server(seed_demo=True)
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        _, _, state = self._req(port, "GET", "/api/study/state", headers=h)
        assert isinstance(state, dict)
        self.assertIn("CS-OS-2026Fall", state["available_courses"])
        self.assertEqual(state["last_export_until_ts"], 0.0)
        pf = [c for c in state["cards"] if c["canonical_key"] == "page-fault"][0]

        # JSON booleans must be rejected with 400 (never coerced to 1/1.0)
        for path, body_obj in (
            ("/api/study/quiz/hint", {"memory_id": pf["memory_id"], "hint_level": True}),
            ("/api/study/pilot/quiz", {"participant_hash": "deadbeef", "memory_id": pf["memory_id"], "response_text": "x", "study_ts": True}),
            ("/api/study/correct", {"memory_id": pf["memory_id"], "version": True, "new_summary": "x"}),
            ("/api/study/clock", {"advance_days": True}),
            ("/api/study/forget", {"memory_id": pf["memory_id"], "erase_text": "false"}),
            ("/api/study/capture", {"question": "q", "raw_transcript": "r", "summary": "s", "canonical_key": "k-bool", "is_demo": "false"}),
            ("/api/study/errata", {"canonical_key": "k-bool", "question": "q", "raw_errata_text": "r", "new_summary": "s", "is_demo": "false"}),
            ("/api/study/relay/markdown", {"permanent_only": "false"}),
            ("/api/study/relay/delta-export", {"use_cursor": "false"}),
        ):
            st, _, _ = self._req(port, "POST", path, headers=h, body=json.dumps(body_obj).encode("utf-8"))
            self.assertEqual(st, 400, msg=f"{path} should reject bool")

        # Export delta advances cursor and use_cursor skips already-exported unchanged notes
        st_e1, _, e1 = self._req(
            port, "POST", "/api/study/relay/delta-export", headers=h, body=json.dumps({"use_cursor": True}).encode("utf-8")
        )
        self.assertEqual(st_e1, 200)
        assert isinstance(e1, dict)
        self.assertGreaterEqual(len(e1["result"]["import_ops"]), 1)

        _, _, state_after = self._req(port, "GET", "/api/study/state", headers=h)
        assert isinstance(state_after, dict)
        self.assertGreater(state_after["last_export_until_ts"], 0.0)

        # Export immediately again at the exact same timestamp -> must skip items created at <= cursor
        st_e_same, _, e_same = self._req(
            port, "POST", "/api/study/relay/delta-export", headers=h, body=json.dumps({"use_cursor": True}).encode("utf-8")
        )
        self.assertEqual(st_e_same, 200)
        assert isinstance(e_same, dict)
        self.assertEqual(len(e_same["result"]["import_ops"]), 0)

        self._req(port, "POST", "/api/study/clock", headers=h, body=json.dumps({"advance_days": 1}).encode("utf-8"))
        st_e2, _, e2 = self._req(
            port, "POST", "/api/study/relay/delta-export", headers=h, body=json.dumps({"use_cursor": True}).encode("utf-8")
        )
        self.assertEqual(st_e2, 200)
        assert isinstance(e2, dict)
        self.assertEqual(e2["result"]["since_ts"], state_after["last_export_until_ts"])
        self.assertEqual(len(e2["result"]["import_ops"]), 0)

    def test_study_ui_compat_guards_and_memo_fixes(self) -> None:
        app, port = self._start_server()
        st, _, html = self._req(port, "GET", "/")
        self.assertEqual(st, 200)
        assert isinstance(html, str)
        self.assertIn("s.available_courses.slice()", html)
        self.assertIn('StudyStore.relayExportText = "";', html)
        self.assertIn("StudyStore.pilotSmokeResult = null;", html)
        self.assertIn("StudyStore.armedEraseId = null;", html)
        self.assertIn("font-size: 16px;", html)
        self.assertIn("AbortController", html)

    def test_state_rejects_non_finite_now_query(self) -> None:
        app, port = self._start_server()
        h = {"X-LM-Operator-Token": app.operator_token}
        for bad_now in ("nan", "inf", "-inf"):
            st, _, body = self._req(port, "GET", f"/api/study/state?now={bad_now}", headers=h)
            self.assertEqual(st, 400, msg=bad_now)
            assert isinstance(body, dict)
            self.assertEqual(body["type"], "ValueError")

    def test_mobile_ui_upgrade_elements_present(self) -> None:
        app, port = self._start_server()
        st, _, html = self._req(port, "GET", "/")
        self.assertEqual(st, 200)
        assert isinstance(html, str)
        for token in (
            'id="tb-net"',
            'id="bn-due-badge"',
            'id="fab-capture"',
            "touch-action: manipulation",
            "min-height: 44px",
            "100dvh",
            "data-filter=",
            "StudyNet",
            "touchstart",
        ):
            self.assertIn(token, html)

    def test_preferences_endpoints_bootstrap_state_and_strict_validation(self) -> None:
        app, port = self._start_server()
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        st_idx, _, html = self._req(port, "GET", "/")
        self.assertEqual(st_idx, 200)
        assert isinstance(html, str)
        self.assertIn('"preferences"', html)

        st_upd, _, upd = self._req(
            port,
            "POST",
            "/api/study/preferences",
            headers=h,
            body=json.dumps({
                "preferences": {
                    "theme": "sepia",
                    "pass_threshold": 0.8,
                    "device_name": "qa-tablet",
                    "compact_banner": True,
                }
            }).encode("utf-8"),
        )
        self.assertEqual(st_upd, 200)
        assert isinstance(upd, dict)
        self.assertEqual(upd["result"]["theme"], "sepia")
        self.assertEqual(upd["result"]["pass_threshold"], 0.8)
        self.assertEqual(upd["result"]["device_name"], "qa-tablet")

        st_state, _, state = self._req(port, "GET", "/api/study/state", headers=h)
        self.assertEqual(st_state, 200)
        assert isinstance(state, dict)
        self.assertEqual(state["preferences"]["theme"], "sepia")
        self.assertTrue(state["preferences"]["compact_banner"])

        for bad_body in (
            {"preferences": "not-an-object"},
            {"preferences": {"theme": "invalid"}},
            {"preferences": {"pass_threshold": True}},
            {"preferences": {"search_limit": 99}},
        ):
            st_bad, _, _ = self._req(
                port, "POST", "/api/study/preferences", headers=h, body=json.dumps(bad_body).encode("utf-8")
            )
            self.assertEqual(st_bad, 400, msg=str(bad_body))

        st_rst, _, rst = self._req(port, "POST", "/api/study/preferences/reset", headers=h, body=b"{}")
        self.assertEqual(st_rst, 200)
        assert isinstance(rst, dict)
        self.assertEqual(rst["result"]["theme"], "light")
        self.assertEqual(rst["result"]["pass_threshold"], 0.6)

    def test_strict_required_string_and_limit_validation(self) -> None:
        app, port = self._start_server()
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}
        for path, body in (
            ("/api/study/capture", {"question": "   ", "raw_transcript": "r", "summary": "s", "canonical_key": "k"}),
            ("/api/study/capture", {"question": ["bad"], "raw_transcript": "r", "summary": "s", "canonical_key": "k"}),
            ("/api/study/glossary/upsert", {"canonical_key": "k", "term": "   "}),
            ("/api/study/search/hybrid", {"query": "tlb", "limit": 0}),
            ("/api/study/search/hybrid", {"query": "tlb", "limit": 101}),
            ("/api/study/ingest/draft", {"raw_text": "   "}),
        ):
            st, _, _ = self._req(port, "POST", path, headers=h, body=json.dumps(body).encode("utf-8"))
            self.assertEqual(st, 400, msg=f"{path} {body}")

    def test_seed_demo_persists_across_restart_and_returns_course(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="lm-study-seed-persist-")
        self.addCleanup(tmp.cleanup)
        db_path = Path(tmp.name) / "persist.db"

        app1 = StudyWebApp(db_path, initial_now=100.0 * DAY)
        r1 = app1.seed_demo()
        self.assertFalse(r1["already_seeded"])
        self.assertEqual(r1["course"], app1.default_course)

        # New StudyWebApp instance on same DB must detect existing demo seed
        app2 = StudyWebApp(db_path, initial_now=100.0 * DAY)
        r2 = app2.seed_demo()
        self.assertTrue(r2["already_seeded"])
        self.assertEqual(r2["course"], app2.default_course)

    def test_settings_tab_and_interactive_ui_elements_present(self) -> None:
        app, port = self._start_server()
        st, _, html = self._req(port, "GET", "/")
        self.assertEqual(st, 200)
        assert isinstance(html, str)
        for token in (
            'data-route="settings"',
            'html[data-theme="dark"]',
            'html[data-theme="sepia"]',
            'html[data-theme="high_contrast"]',
            'id="input-card-search"',
            'id="draft-feedback-slot"',
            'id="btn-apply-ocr-fix"',
            'id="correct-diff-badge"',
            'id="btn-copy-relay"',
            'id="btn-download-relay"',
            'id="btn-upload-relay-file"',
            'id="btn-save-settings"',
            'id="btn-reset-settings"',
            'id="btn-native-camera-ocr"',
            'id="btn-native-gallery-ocr"',
            'id="btn-native-voice-asr"',
            'window.__studyReceiveNativeInput',
        ):
            self.assertIn(token, html)

    def test_require_ui_token_and_android_deployment_mode(self) -> None:
        from layered_memory.study_web import create_study_server

        tmp = tempfile.TemporaryDirectory(prefix="lm-study-priv-")
        self.addCleanup(tmp.cleanup)
        db_path = Path(tmp.name) / "priv.db"
        app, server = create_study_server(
            db_path,
            host="127.0.0.1",
            port=0,
            require_ui_token=True,
            deployment_mode="android_standalone_offline",
        )
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        port = server.server_port

        for path in ("/", "/index.html"):
            st_anon, _, body_anon = self._req(port, "GET", path)
            self.assertEqual(st_anon, 401)
            self.assertNotIn(app.operator_token, str(body_anon))

            st_bad, _, _ = self._req(port, "GET", path, headers={"X-LM-Operator-Token": "wrong"})
            self.assertEqual(st_bad, 401)

            st_dup, _, _ = self._req(
                port,
                "GET",
                path,
                headers={"X-LM-Operator-Token": app.operator_token, "x-lm-operator-token": "extra"},
            )
            self.assertEqual(st_dup, 403)

            st_ok, _, html = self._req(port, "GET", path, headers={"X-LM-Operator-Token": app.operator_token})
            self.assertEqual(st_ok, 200)
            assert isinstance(html, str)
            self.assertIn("android_standalone_offline", html)
            self.assertIn(app.operator_token, html)

        st_cross, _, _ = self._req(
            port,
            "GET",
            "/",
            headers={"X-LM-Operator-Token": app.operator_token, "Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(st_cross, 403)

    def test_eval_benchmark_endpoint_isolated_and_validates_counts(self) -> None:
        app, port = self._start_server()
        h = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}
        st, _, data = self._req(
            port,
            "POST",
            "/api/study/eval/benchmark",
            headers=h,
            body=json.dumps({"counts": [10], "compare_wal": True, "device_meta": {"model": "TestHandset"}}).encode("utf-8"),
            timeout=30.0,
        )
        self.assertEqual(st, 200)
        assert isinstance(data, dict)
        modes = {r["journal_mode"] for r in data["result"]["report"]["results"]}
        self.assertEqual(modes, {"delete", "wal"})
        self.assertIn("TestHandset", data["result"]["markdown"])
        for bad in ({"counts": []}, {"counts": [True]}, {"counts": [2001]}, {"counts": [1, 2, 3, 4, 5, 6]}):
            st_bad, _, _ = self._req(
                port, "POST", "/api/study/eval/benchmark", headers=h, body=json.dumps(bad).encode("utf-8")
            )
            self.assertEqual(st_bad, 400, msg=str(bad))

    def _table_names(self, db_path: Path) -> set[str]:
        conn = sqlite3.connect(str(db_path))
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
            return {str(row[0]) for row in rows}
        finally:
            conn.close()

    def _db_sha256(self, db_path: Path) -> str:
        digest = hashlib.sha256()
        digest.update(db_path.read_bytes())
        return digest.hexdigest()

    def _capture_and_confirm(
        self,
        app: StudyWebApp,
        port: int,
        *,
        summary: str,
        source_key: str,
        canonical_key: str,
    ) -> str:
        headers = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}
        st, _, body = self._req(
            port,
            "POST",
            "/api/study/capture",
            headers=headers,
            body=json.dumps({
                "question": summary,
                "raw_transcript": summary,
                "summary": summary,
                "canonical_key": canonical_key,
                "source_key": source_key,
            }).encode("utf-8"),
        )
        self.assertEqual(st, 200)
        assert isinstance(body, dict)
        memory_id = str(body["result"]["memory_id"])
        version = int(body["result"]["version"])
        acc = app.build_access()
        app.svc.confirm_memory(acc, memory_id, version, include_summary=True, now=app.current_now)
        return memory_id

    def test_ground_claim_endpoint_auth_guards(self) -> None:
        app, port = self._start_server()
        payload = json.dumps({"claim": "lunch special is pork rice"}).encode("utf-8")

        st_missing, _, body_missing = self._req(
            port, "POST", "/api/study/ground-claim", body=payload
        )
        self.assertEqual(st_missing, 403)
        self.assertIsInstance(body_missing, dict)
        self.assertEqual(body_missing["type"], "CSRFError")

        st_bad, _, body_bad = self._req(
            port,
            "POST",
            "/api/study/ground-claim",
            headers={"X-LM-Operator-Token": "wrong-token", "Content-Type": "application/json"},
            body=payload,
        )
        self.assertEqual(st_bad, 403)
        self.assertIsInstance(body_bad, dict)
        self.assertEqual(body_bad["type"], "CSRFError")

        st_origin, _, body_origin = self._req(
            port,
            "POST",
            "/api/study/ground-claim",
            headers={
                "X-LM-Operator-Token": app.operator_token,
                "Origin": "http://evil.example",
                "Content-Type": "application/json",
            },
            body=payload,
        )
        self.assertEqual(st_origin, 403)
        self.assertIsInstance(body_origin, dict)
        self.assertEqual(body_origin["type"], "OriginError")

        st_fetch, _, body_fetch = self._req(
            port,
            "POST",
            "/api/study/ground-claim",
            headers={
                "X-LM-Operator-Token": app.operator_token,
                "Sec-Fetch-Site": "cross-site",
                "Content-Type": "application/json",
            },
            body=payload,
        )
        self.assertEqual(st_fetch, 403)
        self.assertIsInstance(body_fetch, dict)
        self.assertEqual(body_fetch["type"], "OriginError")

        from layered_memory.study_web import create_study_server

        tmp = tempfile.TemporaryDirectory(prefix="lm-study-ground-priv-")
        self.addCleanup(tmp.cleanup)
        priv_app, server = create_study_server(
            Path(tmp.name) / "priv.db",
            host="127.0.0.1",
            port=0,
            require_ui_token=True,
        )
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        priv_port = int(server.server_port)
        st_ui, _, body_ui = self._req(priv_port, "GET", "/")
        self.assertEqual(st_ui, 401)
        self.assertIsInstance(body_ui, dict)
        self.assertEqual(body_ui["type"], "Unauthorized")
        self.assertNotIn(priv_app.operator_token, str(body_ui))

    def test_ground_claim_endpoint_input_validation(self) -> None:
        app, port = self._start_server()
        headers = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}
        cases = (
            {"claim": ""},
            {"claim": "   "},
            {"claim": ["not-a-string"]},
            {"claim": "x" * 2001},
            {"claim": "valid claim text", "limit": True},
            {"claim": "valid claim text", "limit": False},
            {"claim": "valid claim text", "limit": 0},
            {"claim": "valid claim text", "limit": 21},
            {"claim": "valid claim text", "limit": 1.5},
            {"claim": "valid claim text", "include_unconfirmed": "yes"},
        )
        for body in cases:
            st, _, parsed = self._req(
                port,
                "POST",
                "/api/study/ground-claim",
                headers=headers,
                body=json.dumps(body).encode("utf-8"),
            )
            self.assertEqual(st, 400, msg=repr(body))
            self.assertIsInstance(parsed, dict)
            self.assertFalse(parsed.get("ok", True))

    def test_ground_claim_endpoint_read_only_verdicts_and_ui(self) -> None:
        app, port = self._start_server()
        headers = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

        st_html, _, html = self._req(port, "GET", "/")
        self.assertEqual(st_html, 200)
        assert isinstance(html, str)
        self.assertIn("声明核验（Grounding）", html)
        self.assertIn('id="form-ground-claim"', html)
        self.assertIn('id="grounding-verdict-pill"', html)
        self.assertIn("/api/study/ground-claim", html)
        self.assertIn("esc(report.claim", html)
        self.assertIn("esc(item.summary", html)
        self.assertIn("esc(verdict)", html)

        self._capture_and_confirm(
            app, port,
            summary="lunch special is pork rice",
            source_key="ground-meal",
            canonical_key="ground-meal",
        )
        self._capture_and_confirm(
            app, port,
            summary="feature flag is enabled",
            source_key="ground-flag",
            canonical_key="ground-flag",
        )

        before_tables = self._table_names(app.db_path)
        before_hash = self._db_sha256(app.db_path)
        sidecar = Path(str(app.study.sidecar_path))
        before_sidecar_tables = self._table_names(sidecar) if sidecar.is_file() else set()

        st_ok, _, supported = self._req(
            port,
            "POST",
            "/api/study/ground-claim",
            headers=headers,
            body=json.dumps({"claim": "lunch special is pork rice", "limit": 5}).encode("utf-8"),
        )
        self.assertEqual(st_ok, 200)
        assert isinstance(supported, dict)
        result = supported["result"]
        self.assertEqual(result["verdict"], "supported")
        self.assertGreaterEqual(float(result["confidence"]), 0.7)
        self.assertTrue(result["matches"])
        self.assertEqual(result["contradictions"], [])
        self.assertTrue(result["read_only"])
        self.assertIn("pork rice", result["matches"][0]["summary"])

        st_contra, _, contra = self._req(
            port,
            "POST",
            "/api/study/ground-claim",
            headers=headers,
            body=json.dumps({"claim": "feature flag is disabled"}).encode("utf-8"),
        )
        self.assertEqual(st_contra, 200)
        assert isinstance(contra, dict)
        self.assertEqual(contra["result"]["verdict"], "contradicted")
        self.assertTrue(contra["result"]["contradictions"])

        st_miss, _, missing = self._req(
            port,
            "POST",
            "/api/study/ground-claim",
            headers=headers,
            body=json.dumps({"claim": "quantum bananas orbit pluto"}).encode("utf-8"),
        )
        self.assertEqual(st_miss, 200)
        assert isinstance(missing, dict)
        self.assertEqual(missing["result"]["verdict"], "ungrounded")
        self.assertEqual(missing["result"]["matches"], [])
        self.assertEqual(missing["result"]["contradictions"], [])

        self.assertEqual(self._table_names(app.db_path), before_tables)
        self.assertEqual(self._db_sha256(app.db_path), before_hash)
        if sidecar.is_file():
            self.assertEqual(self._table_names(sidecar), before_sidecar_tables)
        for lazy in ("memory_links", "memory_audit_log", "memory_proposals", "memory_watches"):
            self.assertNotIn(lazy, self._table_names(app.db_path))

    def test_ground_claim_endpoint_course_isolation_and_reflection_redaction(self) -> None:
        app, port = self._start_server()
        headers = {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}
        secret = "WEB_REFLECTION_SECRET_DO_NOT_LEAK_91c2"
        st_cap, _, captured = self._req(
            port,
            "POST",
            "/api/study/capture",
            headers=headers,
            body=json.dumps({
                "question": "What is demand paging?",
                "raw_transcript": "Demand paging loads a page only on fault.",
                "summary": "demand paging loads a page only on fault",
                "canonical_key": "demand-paging",
                "source_key": "ground-reflect",
                "reflection": secret,
                "course": app.default_course,
            }).encode("utf-8"),
        )
        self.assertEqual(st_cap, 200, captured)
        assert isinstance(captured, dict)
        memory_id = str(captured["result"]["memory_id"])
        version = int(captured["result"]["version"])
        acc = app.build_access()
        app.svc.confirm_memory(acc, memory_id, version, include_summary=True, now=app.current_now)

        st_ok, _, grounded = self._req(
            port,
            "POST",
            "/api/study/ground-claim",
            headers=headers,
            body=json.dumps({
                "claim": "demand paging loads a page only on fault",
                "course": app.default_course,
            }).encode("utf-8"),
        )
        self.assertEqual(st_ok, 200, grounded)
        assert isinstance(grounded, dict)
        blob = json.dumps(grounded, ensure_ascii=False)
        self.assertEqual(grounded["result"]["verdict"], "supported")
        self.assertEqual(grounded["result"]["course_id"], app.default_course)
        self.assertNotIn(secret, blob)
        self.assertNotIn('"reflection"', blob)

        other_course = "CS-NET-ISOLATION"
        st_other_cap, _, other_captured = self._req(
            port,
            "POST",
            "/api/study/capture",
            headers=headers,
            body=json.dumps({
                "question": "What is a subnet mask?",
                "raw_transcript": "subnet mask isolates the CS-NET lab network",
                "summary": "subnet mask isolates the CS-NET lab network",
                "canonical_key": "subnet-mask",
                "source_key": "ground-net",
                "course": other_course,
            }).encode("utf-8"),
        )
        self.assertEqual(st_other_cap, 200, other_captured)
        assert isinstance(other_captured, dict)
        other_id = str(other_captured["result"]["memory_id"])
        other_version = int(other_captured["result"]["version"])
        other_acc = app.build_access(course=other_course)
        app.svc.confirm_memory(
            other_acc, other_id, other_version, include_summary=True, now=app.current_now
        )

        st_isolated, _, isolated = self._req(
            port,
            "POST",
            "/api/study/ground-claim",
            headers=headers,
            body=json.dumps({
                "claim": "subnet mask isolates the CS-NET lab network",
                "course": app.default_course,
            }).encode("utf-8"),
        )
        self.assertEqual(st_isolated, 200, isolated)
        assert isinstance(isolated, dict)
        isolated_blob = json.dumps(isolated, ensure_ascii=False)
        self.assertEqual(isolated["result"]["verdict"], "ungrounded")
        self.assertEqual(isolated["result"]["matches"], [])
        self.assertEqual(isolated["result"]["citations"], [])
        self.assertNotIn(other_id, isolated_blob)

        st_visible, _, visible = self._req(
            port,
            "POST",
            "/api/study/ground-claim",
            headers=headers,
            body=json.dumps({
                "claim": "subnet mask isolates the CS-NET lab network",
                "course": other_course,
            }).encode("utf-8"),
        )
        self.assertEqual(st_visible, 200, visible)
        assert isinstance(visible, dict)
        self.assertEqual(visible["result"]["verdict"], "supported")
        self.assertEqual(visible["result"]["matches"][0]["memory_id"], other_id)

        for body in ({"claim": ""}, {"claim": "   "}, {"claim": "x" * 2001}):
            st_bad, _, parsed = self._req(
                port,
                "POST",
                "/api/study/ground-claim",
                headers=headers,
                body=json.dumps(body).encode("utf-8"),
            )
            self.assertEqual(st_bad, 400, msg=repr(body))
            self.assertIsInstance(parsed, dict)
            self.assertFalse(parsed.get("ok", True))

    def test_ground_claim_ui_clears_on_course_switch_and_guards_input(self) -> None:
        app, _port = self._start_server()
        html = app.render_index_html()
        self.assertIn("function clearGroundingState()", html)
        self.assertIn("function setGroundingBusy(busy)", html)
        self.assertIn("function normalizeGroundingClaim(raw)", html)
        self.assertIn("if (StudyStore.groundingBusy) return;", html)
        self.assertIn("claim.length > 2000", html)
        switch_idx = html.index("function switchCourse(nextCourse)")
        switch_body = html[switch_idx:switch_idx + 2200]
        self.assertIn("clearGroundingState();", switch_body)
        self.assertIn("clearSyncState();", switch_body)

    def _auth_headers(self, app: StudyWebApp) -> dict[str, str]:
        return {"X-LM-Operator-Token": app.operator_token, "Content-Type": "application/json"}

    def _post_json(
        self,
        port: int,
        path: str,
        app: StudyWebApp,
        payload: dict[str, Any],
    ) -> tuple[int, dict[str, Any] | str]:
        st, _, body = self._req(
            port,
            "POST",
            path,
            headers=self._auth_headers(app),
            body=json.dumps(payload).encode("utf-8"),
        )
        return st, body

    def test_sync_bundle_endpoints_auth_guards(self) -> None:
        app, port = self._start_server()
        payload = json.dumps({}).encode("utf-8")
        for path in (
            "/api/study/sync/export",
            "/api/study/sync/preview",
            "/api/study/sync/apply",
        ):
            st_missing, _, body_missing = self._req(port, "POST", path, body=payload)
            self.assertEqual(st_missing, 403, msg=path)
            self.assertIsInstance(body_missing, dict)
            self.assertEqual(body_missing["type"], "CSRFError")

            st_bad, _, body_bad = self._req(
                port,
                "POST",
                path,
                headers={"X-LM-Operator-Token": "wrong-token", "Content-Type": "application/json"},
                body=payload,
            )
            self.assertEqual(st_bad, 403, msg=path)
            self.assertIsInstance(body_bad, dict)
            self.assertEqual(body_bad["type"], "CSRFError")

            st_origin, _, body_origin = self._req(
                port,
                "POST",
                path,
                headers={
                    "X-LM-Operator-Token": app.operator_token,
                    "Origin": "http://evil.example",
                    "Content-Type": "application/json",
                },
                body=payload,
            )
            self.assertEqual(st_origin, 403, msg=path)
            self.assertIsInstance(body_origin, dict)
            self.assertEqual(body_origin["type"], "OriginError")

            st_fetch, _, body_fetch = self._req(
                port,
                "POST",
                path,
                headers={
                    "X-LM-Operator-Token": app.operator_token,
                    "Sec-Fetch-Site": "cross-site",
                    "Content-Type": "application/json",
                },
                body=payload,
            )
            self.assertEqual(st_fetch, 403, msg=path)
            self.assertIsInstance(body_fetch, dict)
            self.assertEqual(body_fetch["type"], "OriginError")

        from layered_memory.study_web import create_study_server

        tmp = tempfile.TemporaryDirectory(prefix="lm-study-sync-priv-")
        self.addCleanup(tmp.cleanup)
        priv_app, server = create_study_server(
            Path(tmp.name) / "priv.db",
            host="127.0.0.1",
            port=0,
            require_ui_token=True,
        )
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(server.shutdown)
        priv_port = int(server.server_port)
        st_ui, _, body_ui = self._req(priv_port, "GET", "/")
        self.assertEqual(st_ui, 401)
        self.assertIsInstance(body_ui, dict)
        self.assertEqual(body_ui["type"], "Unauthorized")
        self.assertNotIn(priv_app.operator_token, str(body_ui))

    def test_sync_bundle_endpoints_reject_tamper_policy_and_bool_limit(self) -> None:
        app, port = self._start_server()
        self._capture_and_confirm(
            app, port,
            summary="sync export lunch is pork rice",
            source_key="sync-meal",
            canonical_key="sync-meal",
        )
        st_export, exported = self._post_json(port, "/api/study/sync/export", app, {})
        self.assertEqual(st_export, 200)
        assert isinstance(exported, dict)
        bundle = dict(exported["result"])

        tampered = dict(bundle)
        tampered["sha256"] = "0" * 64
        st_preview, preview_body = self._post_json(
            port, "/api/study/sync/preview", app, {"bundle": tampered}
        )
        self.assertEqual(st_preview, 400)
        assert isinstance(preview_body, dict)
        self.assertFalse(preview_body.get("ok", True))

        st_apply_bad, apply_bad = self._post_json(
            port, "/api/study/sync/apply", app, {"bundle": tampered, "conflict_policy": "skip"}
        )
        self.assertEqual(st_apply_bad, 400)
        assert isinstance(apply_bad, dict)
        self.assertFalse(apply_bad.get("ok", True))

        st_policy, policy_body = self._post_json(
            port,
            "/api/study/sync/apply",
            app,
            {"bundle": bundle, "conflict_policy": "overwrite"},
        )
        self.assertEqual(st_policy, 400)
        assert isinstance(policy_body, dict)
        self.assertFalse(policy_body.get("ok", True))

        for bad_limit in (True, False, 0, 501, 1.5, "10"):
            st_limit, limit_body = self._post_json(
                port, "/api/study/sync/export", app, {"limit": bad_limit}
            )
            self.assertEqual(st_limit, 400, msg=repr(bad_limit))
            assert isinstance(limit_body, dict)
            self.assertFalse(limit_body.get("ok", True))

    def test_sync_bundle_export_preview_are_read_only_and_ui(self) -> None:
        app, port = self._start_server()
        st_html, _, html = self._req(port, "GET", "/")
        self.assertEqual(st_html, 200)
        assert isinstance(html, str)
        self.assertIn("手机↔电脑离线同步包（Sync Bundle）", html)
        self.assertIn('id="btn-export-sync-bundle"', html)
        self.assertIn('id="btn-preview-sync-bundle"', html)
        self.assertIn('id="btn-apply-sync-bundle"', html)
        self.assertIn("/api/study/sync/export", html)
        self.assertIn("/api/study/sync/preview", html)
        self.assertIn("/api/study/sync/apply", html)
        self.assertIn("esc(exported.item_count)", html)
        self.assertIn("esc(shaPrefix)", html)
        self.assertIn("esc(counts.new)", html)
        self.assertIn("esc(row.summary", html)
        self.assertIn("invalidateSyncPreview", html)
        self.assertIn("clearSyncState", html)
        self.assertIn("SYNC_BUNDLE_MAX_BYTES", html)
        self.assertIn("setSyncBusy", html)
        self.assertIn("readAsArrayBuffer", html)
        self.assertIn("fatal: true", html)
        self.assertIn("bundle_json", html)
        self.assertIn("readSyncImportRaw", html)
        self.assertIn('{ bundle: raw }', html)

        self._capture_and_confirm(
            app, port,
            summary="readonly sync memory about tlb",
            source_key="sync-ro",
            canonical_key="sync-ro",
        )
        before_tables = self._table_names(app.db_path)
        before_hash = self._db_sha256(app.db_path)
        sidecar = Path(str(app.study.sidecar_path))
        before_sidecar_tables = self._table_names(sidecar) if sidecar.is_file() else set()

        st_export, exported = self._post_json(
            port, "/api/study/sync/export", app, {"limit": 10}
        )
        self.assertEqual(st_export, 200)
        assert isinstance(exported, dict)
        self.assertTrue(exported["read_only"])
        bundle = exported["result"]
        self.assertEqual(bundle["format_version"], 1)
        self.assertEqual(bundle["schema_version"], 4)
        self.assertGreaterEqual(len(bundle["items"]), 1)
        self.assertEqual(len(str(bundle["sha256"])), 64)

        st_preview, preview = self._post_json(
            port, "/api/study/sync/preview", app, {"bundle": bundle}
        )
        self.assertEqual(st_preview, 200)
        assert isinstance(preview, dict)
        result = preview["result"]
        self.assertTrue(result["read_only"])
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["counts"]["identical"], len(bundle["items"]))
        self.assertEqual(result["counts"]["new"], 0)
        self.assertIn("items", result)

        self.assertEqual(self._table_names(app.db_path), before_tables)
        self.assertEqual(self._db_sha256(app.db_path), before_hash)
        if sidecar.is_file():
            self.assertEqual(self._table_names(sidecar), before_sidecar_tables)
        for lazy in ("memory_links", "memory_audit_log", "memory_proposals", "memory_watches"):
            self.assertNotIn(lazy, self._table_names(app.db_path))

    def test_sync_bundle_http_two_db_round_trip(self) -> None:
        app_a, port_a = self._start_server()
        app_b, port_b = self._start_server()
        self._capture_and_confirm(
            app_a, port_a,
            summary="phone lunch is pork rice",
            source_key="sync-http-meal",
            canonical_key="sync-http-meal",
        )
        self._capture_and_confirm(
            app_a, port_a,
            summary="phone tea is milk tea",
            source_key="sync-http-tea",
            canonical_key="sync-http-tea",
        )
        local_id = self._capture_and_confirm(
            app_b, port_b,
            summary="desktop lunch is wonton noodles",
            source_key="sync-http-local-meal",
            canonical_key="sync-http-meal",
        )

        st_export, exported = self._post_json(port_a, "/api/study/sync/export", app_a, {})
        self.assertEqual(st_export, 200)
        assert isinstance(exported, dict)
        bundle = exported["result"]

        st_preview, preview = self._post_json(
            port_b, "/api/study/sync/preview", app_b, {"bundle": bundle}
        )
        self.assertEqual(st_preview, 200)
        assert isinstance(preview, dict)
        counts = preview["result"]["counts"]
        self.assertEqual(counts["conflict"], 1)
        self.assertEqual(counts["new"], 1)

        st_apply, applied = self._post_json(
            port_b,
            "/api/study/sync/apply",
            app_b,
            {"bundle": bundle, "conflict_policy": "skip"},
        )
        self.assertEqual(st_apply, 200)
        assert isinstance(applied, dict)
        self.assertEqual(applied["result"]["created"], 1)
        self.assertGreaterEqual(applied["result"]["protected_permanent"], 1)
        hit = app_b.svc.get_memory(app_b.build_access(), local_id)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit.summary, "desktop lunch is wonton noodles")
        self.assertTrue(hit.permanent)

        st_again, again = self._post_json(
            port_b,
            "/api/study/sync/apply",
            app_b,
            {"bundle": bundle, "conflict_policy": "skip"},
        )
        self.assertEqual(st_again, 200)
        assert isinstance(again, dict)
        self.assertEqual(again["result"]["created"], 0)
        self.assertEqual(again["result"]["writes"], 0)
        hit_again = app_b.svc.get_memory(app_b.build_access(), local_id)
        self.assertIsNotNone(hit_again)
        assert hit_again is not None
        self.assertEqual(hit_again.summary, "desktop lunch is wonton noodles")

    def test_sync_bundle_ui_clears_preview_on_course_or_content_change(self) -> None:
        app, _port = self._start_server()
        html = app.render_index_html()
        self.assertIn("function invalidateSyncPreview()", html)
        self.assertIn("function clearSyncState()", html)
        self.assertIn("clearSyncState();", html)
        self.assertIn("StudyStore.syncPreviewFingerprint !== syncImportFingerprint", html)
        self.assertIn("f.size > SYNC_BUNDLE_MAX_BYTES", html)
        self.assertIn("if (StudyStore.syncBusy) return;", html)
        switch_idx = html.index("function switchCourse(nextCourse)")
        switch_body = html[switch_idx:switch_idx + 1800]
        self.assertIn("clearSyncState();", switch_body)
        self.assertIn("invalidateSyncPreview();", html)

    def test_sync_bundle_transport_preserves_integral_and_fractional_timestamps(self) -> None:
        from layered_memory.sync_bundle import dump_sync_bundle, verify_sync_bundle

        def js_rewrite(text: str) -> str:
            def convert(value: object) -> object:
                if isinstance(value, float) and value.is_integer():
                    return int(value)
                if isinstance(value, dict):
                    return {str(key): convert(item) for key, item in value.items()}
                if isinstance(value, list):
                    return [convert(item) for item in value]
                return value

            return json.dumps(convert(json.loads(text)), ensure_ascii=False)

        for label, now in (("integral", 1798565094.0), ("fractional", 1798565094.25)):
            app, port = self._start_server()
            app.current_now = now
            self._capture_and_confirm(
                app, port,
                summary=f"{label} timestamp lunch",
                source_key=f"sync-ts-{label}",
                canonical_key=f"sync-ts-{label}",
            )
            st_export, exported = self._post_json(port, "/api/study/sync/export", app, {})
            self.assertEqual(st_export, 200, exported)
            assert isinstance(exported, dict)
            bundle_json = exported["bundle_json"]
            self.assertIsInstance(bundle_json, str)
            self.assertEqual(bundle_json, dump_sync_bundle(exported["result"]))
            self.assertTrue(verify_sync_bundle(bundle_json)["valid"])
            started = json.loads(bundle_json)["items"][0]["started"]
            self.assertEqual(started, now)
            if label == "integral":
                self.assertIn("1798565094.0", bundle_json)
                rewritten = js_rewrite(bundle_json)
                st_bad, bad = self._post_json(
                    port, "/api/study/sync/preview", app, {"bundle": rewritten}
                )
                self.assertEqual(st_bad, 400, bad)
            st_preview, preview = self._post_json(
                port, "/api/study/sync/preview", app, {"bundle": bundle_json}
            )
            self.assertEqual(st_preview, 200, preview)
            assert isinstance(preview, dict)
            self.assertEqual(preview["result"]["counts"]["identical"], 1)
            # Existing object callers remain accepted when Python preserved floats.
            st_obj, preview_obj = self._post_json(
                port, "/api/study/sync/preview", app, {"bundle": json.loads(bundle_json)}
            )
            self.assertEqual(st_obj, 200, preview_obj)

    def test_modular_study_ui_inlines_assets_and_folds_advanced_tools(self) -> None:
        app, port = self._start_server()
        st_html, _, html = self._req(port, "GET", "/")
        self.assertEqual(st_html, 200)
        assert isinstance(html, str)
        for marker in ("/*__STUDY_UI_CSS__*/", "/*__STUDY_UI_JS__*/", "__STUDY_BOOTSTRAP_JSON__"):
            self.assertNotIn(marker, html)
        for token in (
            'id="advanced-eval-tools"',
            'class="card advanced-tools"',
            'id="card-sync-bundle"',
            'id="btn-run-eval-smoke"',
            'id="sel-bench-preset"',
            'id="btn-run-scale-bench"',
            'id="form-pilot-enroll"',
            'id="btn-run-pilot-smoke"',
            'id="form-pilot-quiz"',
            "bindSyncBundleEvents();",
            "bindGlobalEvents();",
            "window.__studyReceiveNativeInput",
        ):
            self.assertIn(token, html)
        # Ensure the <details id="advanced-eval-tools"> is collapsed by default when no results exist
        self.assertIn(
            'StudyStore.advancedToolsOpen || StudyStore.benchResult || StudyStore.evalSmokeResult || StudyStore.pilotSmokeResult || StudyStore.lastPilotEnroll',
            html,
        )

    def test_capture_thumbnail_preference_validation_and_ui_hooks(self) -> None:
        app, port = self._start_server()
        valid_png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        st_html, _, html = self._req(port, "GET", "/")
        self.assertEqual(st_html, 200)
        assert isinstance(html, str)
        for token in ("thumb-preview", 'id="input-board-thumb"', 'data-pref-bool="keep_ocr_thumbnail"', "delete body.thumbnail_data_url;"):
            self.assertIn(token, html)

        # Reject SVG / unsafe thumbnail URLs with 400
        st_bad, _ = self._post_json(
            port,
            "/api/study/capture",
            app,
            {
                "canonical_key": "bad-thumb",
                "question": "Q",
                "raw_transcript": "raw",
                "summary": "summary",
                "thumbnail_data_url": "data:image/svg+xml;base64,PHN2Zy8+",
            },
        )
        self.assertEqual(st_bad, 400)

        # Store valid PNG when keep_ocr_thumbnail=True
        st_ok, body_ok = self._post_json(
            port,
            "/api/study/capture",
            app,
            {
                "canonical_key": "good-thumb",
                "source_key": "good-thumb-1",
                "question": "Q",
                "raw_transcript": "raw",
                "summary": "valid thumb summary",
                "thumbnail_data_url": valid_png,
            },
        )
        self.assertEqual(st_ok, 200, body_ok)
        assert isinstance(body_ok, dict)
        self.assertTrue(body_ok["result"]["has_thumbnail"])

        # Drop thumbnail when keep_ocr_thumbnail=False
        st_pref, _ = self._post_json(
            port,
            "/api/study/preferences",
            app,
            {"preferences": {"keep_ocr_thumbnail": False}},
        )
        self.assertEqual(st_pref, 200)
        st_drop, body_drop = self._post_json(
            port,
            "/api/study/capture",
            app,
            {
                "canonical_key": "dropped-thumb",
                "source_key": "dropped-thumb-1",
                "question": "Q2",
                "raw_transcript": "raw2",
                "summary": "dropped thumb summary",
                "thumbnail_data_url": valid_png,
            },
        )
        self.assertEqual(st_drop, 200, body_drop)
        assert isinstance(body_drop, dict)
        self.assertFalse(body_drop["result"]["has_thumbnail"])

    def test_render_index_html_replaces_asset_markers_once(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="lm-study-web-replace-")
        self.addCleanup(tmp.cleanup)
        ui_dir = Path(tmp.name) / "ui"
        assets = ui_dir / "study_assets"
        assets.mkdir(parents=True)
        src_assets = Path(__file__).resolve().parents[1] / "src" / "layered_memory" / "study_assets"
        for name in (
            "study_ui.css",
            "study_ui_store.js",
            "study_ui_views_core.js",
            "study_ui_views_tools.js",
            "study_ui_events.js",
        ):
            shutil_src = src_assets / name
            (assets / name).write_text(shutil_src.read_text(encoding="utf-8"), encoding="utf-8")
        (assets / "study_ui.css").write_text(
            "/* css-head */\nbody{color:#111}\n",
            encoding="utf-8",
        )
        html_path = ui_dir / "study_ui.html"
        html_path.write_text(
            "<style>\n/*__STUDY_UI_CSS__*/\n/* leftover-css-marker /*__STUDY_UI_CSS__*/ */\n</style>\n"
            "<script>\n/*__STUDY_UI_JS__*/\n/* leftover-js-marker /*__STUDY_UI_JS__*/ */\n"
            "window.__BOOT__ = __STUDY_BOOTSTRAP_JSON__;\n</script>\n",
            encoding="utf-8",
        )
        db_path = Path(tmp.name) / "study.db"
        app = StudyWebApp(db_path, ui_html_path=html_path)
        rendered = app.render_index_html()
        self.assertIn("/* css-head */", rendered)
        self.assertIn("body{color:#111}", rendered)
        self.assertEqual(rendered.count("/* leftover-css-marker /*__STUDY_UI_CSS__*/ */"), 1)
        self.assertEqual(rendered.count("/* leftover-js-marker /*__STUDY_UI_JS__*/ */"), 1)
        self.assertNotIn("__STUDY_BOOTSTRAP_JSON__", rendered)
        source = Path(__file__).resolve().parents[1] / "src" / "layered_memory" / "study_web.py"
        text = source.read_text(encoding="utf-8")
        self.assertIn('html.replace("/*__STUDY_UI_CSS__*/", css_text, 1)', text)
        self.assertIn('html.replace("/*__STUDY_UI_JS__*/", "\\n".join(js_parts), 1)', text)

    def test_native_input_unconditionally_resets_pending_thumbnail(self) -> None:
        source = Path(__file__).resolve().parents[1] / "src" / "layered_memory" / "study_ui.html"
        html = source.read_text(encoding="utf-8")
        self.assertIn("window.__studyReceiveNativeInput", html)
        self.assertIn("StudyStore.pendingThumbnailDataUrl = thumbUrl;", html)
        self.assertNotIn("if (thumbUrl) {\n      StudyStore.pendingThumbnailDataUrl = thumbUrl;", html)
        assign_at = html.index("StudyStore.pendingThumbnailDataUrl = thumbUrl;")
        empty_guard_at = html.index("if (!rawText)")
        self.assertLess(assign_at, empty_guard_at)
        self.assertIn('if (!thumbUrl)', html)
        self.assertIn('getElementById("capture-thumb-preview-slot")', html)
        self.assertIn("thumbSlot.innerHTML = \"\";", html)

        app, port = self._start_server()
        st, _, rendered = self._req(port, "GET", "/")
        self.assertEqual(st, 200)
        assert isinstance(rendered, str)
        self.assertIn("StudyStore.pendingThumbnailDataUrl = thumbUrl;", rendered)
        self.assertNotIn(
            "if (thumbUrl) {\n      StudyStore.pendingThumbnailDataUrl = thumbUrl;",
            rendered,
        )


if __name__ == "__main__":
    unittest.main()

