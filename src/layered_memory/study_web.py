"""Local security-hardened web server for the StudyLedger frontend framework.

Reuses the DNS-rebinding, Origin/Sec-Fetch-Site, constant-time operator token,
Content-Length, body-size, and socket-timeout hardening primitives from
``layered_memory.web`` while keeping ``service.py`` untouched and storing
StudyLedger workflow state in a sidecar SQLite database.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import json
import math
import secrets
import sqlite3
import tempfile
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from layered_memory import DAY, Access, Detail, MemoryService, __version__
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.grounding import ground_claim
from layered_memory.mcp_study import sanitize_study_payload
from layered_memory.study_eval import (
    format_benchmark_markdown,
    format_eval_markdown,
    run_controlled_eval,
    run_scale_benchmark,
)
from layered_memory.study_guardrail import StudyLedgerService
from layered_memory.study_ingest import StudyIngestService
from layered_memory.study_pilot import StudyPilotService, format_pilot_markdown, run_pilot_smoke
from layered_memory.study_relay import StudyRelayService
from layered_memory.sync_bundle import (
    CONFLICT_POLICIES,
    MAX_BUNDLE_BYTES,
    MAX_LIMIT as SYNC_MAX_LIMIT,
    apply_sync_import,
    dump_sync_bundle,
    export_sync_bundle,
    preview_sync_import,
    verify_sync_bundle,
)
from layered_memory.web import (
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_REQUEST_TIMEOUT_SEC,
    LOOPBACK_HOSTS,
    _DIGITS_RE,
    _decay_request,
    _normalize_host_label,
    _parse_host_header,
    _verify_operator_token,
    format_listen_url,
    make_http_server,
    resolve_allowed_hosts,
)


def _opt_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        raise ValueError("numeric parameter must not be a boolean")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError("numeric parameter must be finite")
    return num


def _req_float(val: Any, name: str) -> float:
    if val is None or isinstance(val, bool):
        raise ValueError(f"{name} must be a finite number (not boolean or null)")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be a finite number")
    return num


def _req_bool(val: Any, name: str) -> bool:
    if not isinstance(val, bool):
        raise ValueError(f"{name} must be a boolean")
    return val


def _req_int(val: Any, name: str) -> int:
    if val is None or isinstance(val, bool):
        raise ValueError(f"{name} must be an integer (not boolean or null)")
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"{name} must be an integer")
        return int(val)
    if isinstance(val, str):
        raw = val.strip()
        if not raw:
            raise ValueError(f"{name} must be an integer")
        return int(raw)
    raise ValueError(f"{name} must be an integer")


def _opt_str(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    return s if s else None


def _req_str(val: Any, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(val, str):
        raise ValueError(f"{name} must be a string")
    if not allow_empty and not val.strip():
        raise ValueError(f"{name} must not be empty")
    return val if allow_empty else val.strip()


STUDY_GROUND_CLAIM_MAX_CHARS = 2000
STUDY_GROUND_CLAIM_MAX_LIMIT = 20
STUDY_GROUND_CLAIM_DEFAULT_LIMIT = 5
STUDY_SYNC_MAX_LIMIT = SYNC_MAX_LIMIT
STUDY_SYNC_CONFLICT_POLICIES = CONFLICT_POLICIES


def _req_ground_limit(val: Any) -> int:
    if val is None:
        return STUDY_GROUND_CLAIM_DEFAULT_LIMIT
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError("limit must be an integer (not boolean)")
    if val < 1 or val > STUDY_GROUND_CLAIM_MAX_LIMIT:
        raise ValueError(f"limit must be within [1, {STUDY_GROUND_CLAIM_MAX_LIMIT}]; got {val}")
    return val


def _req_ground_claim(val: Any) -> str:
    if not isinstance(val, str):
        raise ValueError("claim must be a string")
    text = val.strip()
    if not text:
        raise ValueError("claim must not be empty")
    if len(text) > STUDY_GROUND_CLAIM_MAX_CHARS:
        raise ValueError(f"claim exceeds {STUDY_GROUND_CLAIM_MAX_CHARS} characters")
    return text


def _req_sync_limit(val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError("limit must be an integer (not boolean)")
    if val < 1 or val > STUDY_SYNC_MAX_LIMIT:
        raise ValueError(f"limit must be within [1, {STUDY_SYNC_MAX_LIMIT}]; got {val}")
    return val


def _opt_sync_since(val: Any) -> float | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        raise ValueError("since must be a finite number (not boolean)")
    if not isinstance(val, (int, float)):
        raise ValueError("since must be a finite number")
    number = float(val)
    if not math.isfinite(number):
        raise ValueError("since must be a finite number")
    return number


def _req_sync_bundle(val: Any) -> dict[str, Any]:
    payload: Any = val
    if isinstance(val, str):
        encoded = val.encode("utf-8")
        if len(encoded) > MAX_BUNDLE_BYTES:
            raise ValueError(f"sync bundle payload exceeds {MAX_BUNDLE_BYTES} bytes")
        if "\x00" in val:
            raise ValueError("sync bundle payload contains NUL bytes")
        try:
            payload = json.loads(val)
        except json.JSONDecodeError as exc:
            raise ValueError(f"bundle is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("bundle must be a JSON object")
    try:
        serialized = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"bundle is not JSON-serializable: {exc}") from exc
    if len(serialized.encode("utf-8")) > MAX_BUNDLE_BYTES:
        raise ValueError(f"sync bundle payload exceeds {MAX_BUNDLE_BYTES} bytes")
    verified = verify_sync_bundle(payload)
    if not verified["valid"]:
        errors = verified.get("errors") or ["invalid sync bundle"]
        raise ValueError("sync bundle failed verification: " + "; ".join(str(e) for e in errors))
    return payload


def _req_conflict_policy(val: Any) -> str:
    if val is None:
        return "skip"
    if not isinstance(val, str) or val not in STUDY_SYNC_CONFLICT_POLICIES:
        raise ValueError("conflict_policy must be skip, keep_local, or record_as_point")
    return val


def _as_str_list(val: Any) -> list[str]:
    if val is None or val == "":
        return []
    if isinstance(val, str):
        return [p.strip() for p in val.replace("，", ",").split(",") if p.strip()]
    if isinstance(val, list):
        return [str(p).strip() for p in val if str(p).strip()]
    raise ValueError("expected a string list or comma-separated string")


def _parse_details(items: Any) -> tuple[Detail, ...]:
    if not items:
        return ()
    if isinstance(items, dict):
        return tuple(Detail(str(k), str(k), str(v)) for k, v in items.items())
    if not isinstance(items, list):
        raise ValueError("details must be a list or object")
    out: list[Detail] = []
    for raw in items:
        if not isinstance(raw, dict):
            raise ValueError("each detail item must be an object")
        key = _req_str(raw.get("key"), "detail.key")
        value = _req_str(raw.get("value"), "detail.value", allow_empty=True)
        label = str(raw.get("label") or key)
        depth = _req_int(raw.get("depth", 1), "depth")
        perm = _opt_str(raw.get("permission"))
        exp = _opt_float(raw.get("expires_at") if "expires_at" in raw else raw.get("expires"))
        out.append(Detail(key=key, label=label, value=value, depth=depth, permission=perm, expires_at=exp))
    return tuple(out)


class StudyWebApp:
    """In-process StudyLedger web application holding MemoryService & StudyLedgerService."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        owner: str = "student",
        default_course: str = "CS-OS-2026Fall",
        default_lecture: str = "Lec08-VirtualMemory",
        allowed_permissions: frozenset[str] = frozenset(DEFAULT_PERMS),
        initial_now: float = float(100 * DAY),
        allowed_hosts: frozenset[str] | None = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        request_timeout_sec: float = DEFAULT_REQUEST_TIMEOUT_SEC,
        ui_html_path: Path | None = None,
        deployment_mode: str = "loopback_local",
        require_ui_token: bool = False,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.owner = owner
        self.default_course = default_course
        self.default_lecture = default_lecture
        self.allowed_permissions = frozenset(allowed_permissions)
        init_now = float(initial_now)
        if not math.isfinite(init_now):
            raise ValueError("initial_now must be a finite number")
        self.current_now = init_now
        self.allowed_hosts = (
            frozenset(_normalize_host_label(h) for h in allowed_hosts)
            if allowed_hosts is not None
            else frozenset(LOOPBACK_HOSTS)
        )
        if int(max_body_bytes) < 1:
            raise ValueError("max_body_bytes must be >= 1")
        self.max_body_bytes = int(max_body_bytes)
        if float(request_timeout_sec) <= 0:
            raise ValueError("request_timeout_sec must be > 0")
        self.request_timeout_sec = float(request_timeout_sec)
        self.deployment_mode = str(deployment_mode or "loopback_local")
        self.operator_token = secrets.token_urlsafe(24)
        self.require_ui_token = bool(require_ui_token)
        self.ui_html_path = ui_html_path or (Path(__file__).resolve().with_name("study_ui.html"))
        self._lock = threading.RLock()
        self.svc = MemoryService(str(self.db_path))
        self.study = StudyLedgerService(self.svc)
        self.relay = StudyRelayService(self.study)
        self.ingest = StudyIngestService(self.study)
        self.pilot = StudyPilotService(self.study)
        self._demo_seeded = False

    def build_access(
        self,
        *,
        course: str | None = None,
        lecture: str | None = None,
        requested_perms: list[str] | None = None,
    ) -> Access:
        proj = self.default_course if course is None else (_opt_str(course))
        sess = _opt_str(lecture) or self.default_lecture
        if requested_perms is None:
            perms = self.allowed_permissions
        else:
            req_set = frozenset(str(p) for p in requested_perms)
            perms = req_set & self.allowed_permissions
        return Access(self.owner, sess, proj, perms)

    def render_index_html(self) -> str:
        html = self.ui_html_path.read_text(encoding="utf-8")
        assets_dir = self.ui_html_path.parent / "study_assets"
        if "/*__STUDY_UI_CSS__*/" in html:
            css_text = (assets_dir / "study_ui.css").read_text(encoding="utf-8")
            html = html.replace("/*__STUDY_UI_CSS__*/", css_text, 1)
        if "/*__STUDY_UI_JS__*/" in html:
            js_parts = [
                (assets_dir / name).read_text(encoding="utf-8")
                for name in (
                    "study_ui_store.js",
                    "study_ui_views_core.js",
                    "study_ui_views_tools.js",
                    "study_ui_events.js",
                )
            ]
            html = html.replace("/*__STUDY_UI_JS__*/", "\n".join(js_parts), 1)
        bootstrap = {
            "version": __version__,
            "owner": self.owner,
            "default_course": self.default_course,
            "default_lecture": self.default_lecture,
            "allowed_permissions": sorted(self.allowed_permissions),
            "initial_now": self.current_now,
            "operator_token": self.operator_token,
            "demo_seeded": self._demo_seeded,
            "deployment_mode": self.deployment_mode,
            "preferences": self.study.get_preferences(self.owner),
        }
        payload = json.dumps(bootstrap, ensure_ascii=False).replace("</", "<\\/")
        return html.replace("__STUDY_BOOTSTRAP_JSON__", payload)

    def seed_demo(self) -> dict[str, Any]:
        """Seed an explicitly demo-badged 《操作系统 CS-OS-2026Fall》 study scenario."""
        with self._lock:
            if self._demo_seeded:
                return {"ok": True, "already_seeded": True, "is_demo": True, "course": self.default_course}
            conn_chk = sqlite3.connect(str(self.study.sidecar_path), timeout=10.0)
            conn_chk.execute("PRAGMA busy_timeout = 10000;")
            try:
                existing_demo = conn_chk.execute(
                    """SELECT 1 FROM study_cards
                       WHERE owner = ? AND course_id = ? AND source_key = ?
                       LIMIT 1""",
                    (self.owner, self.default_course, "demo-os-tlb-w3"),
                ).fetchone()
            finally:
                conn_chk.close()
            if existing_demo is not None:
                self._demo_seeded = True
                return {"ok": True, "already_seeded": True, "is_demo": True, "course": self.default_course}

            t_base = self.current_now
            course = self.default_course
            acc_w3 = self.build_access(course=course, lecture="Lec03-Paging")
            acc_w8 = self.build_access(course=course, lecture="Lec08-VirtualMemory")
            acc_old = self.build_access(course=course, lecture="Lec01-Intro")

            # 1. Bilingual course glossary
            self.study.glossary.upsert_term(
                self.owner, course, "tlb-lookup", "TLB",
                ["快表", "Translation Lookaside Buffer", "相联存储器"],
                definition_hint="高速缓存页表项以加速虚拟地址到物理地址转换",
                now=t_base - 20 * DAY,
            )
            self.study.glossary.upsert_term(
                self.owner, course, "virtual-memory", "虚拟内存",
                ["Virtual Memory", "分页管理", "地址空间抽象"],
                definition_hint="为进程提供连续且隔离的逻辑地址空间",
                now=t_base - 20 * DAY,
            )
            self.study.glossary.upsert_term(
                self.owner, course, "page-fault", "缺页中断",
                ["Page Fault", "缺页异常"],
                definition_hint="访问未驻留物理内存的页面时触发操作系统调页",
                now=t_base - 20 * DAY,
            )

            # 2. Week 3 TLB note (confirmed, later overridden by Week 8 errata)
            c_tlb_old = self.study.capture_note(
                acc_w3,
                question="TLB 未命中时操作系统需要做哪些操作？（第 3 周旧笔记）",
                raw_transcript="板书 OCR：TLB 未命中时直接终止当前进程并返回段错误。",
                source_key="demo-os-tlb-w3",
                summary="【旧笔记·待勘误】TLB 未命中时直接终止进程",
                canonical_key="tlb-lookup",
                source_type="ocr_board",
                source_ref="第3周课件 P18（演示数据）",
                key_concepts=["页表", "回填TLB"],
                now=t_base - 14 * DAY,
                is_demo=True,
            )
            self.svc.confirm_memory(
                acc_w3, c_tlb_old["memory_id"], c_tlb_old["version"], include_summary=True, now=t_base - 14 * DAY
            )

            # 3. Week 8 Errata with newer evidence overriding Week 3
            errata_res = self.study.submit_errata(
                acc_w8,
                canonical_key="tlb-lookup",
                question="TLB 未命中时正确的地址转换流程是什么？",
                raw_errata_text="教师第 8 周勘误 PPT：TLB 未命中并非段错误，而是查询内存多级页表并将页表项回填 TLB。",
                source_key="demo-os-tlb-w8-errata",
                new_summary="TLB（快表）未命中时先查内存多级页表，再将映射回填 TLB；仅缺页时触发缺页中断",
                evidence_key="demo-ppt-w8-errata-p42",
                source_ref="第8周勘误 PPT P42（演示数据）",
                key_concepts=["多级页表", "回填TLB", "缺页中断"],
                verified_at=t_base - 2 * DAY,
                now=t_base - 2 * DAY,
                is_demo=True,
            )

            # 4. OCR typo note + sensitive reflection field behind 5s ticket
            c_ocr = self.study.capture_note(
                acc_w8,
                question="什么是缺页中断？触发后内核如何处理？",
                raw_transcript="板书 OCR（含识别错字）：缺页中段发生后，操作系统从磁盘交换区调入页面并更新页表项。",
                source_key="demo-os-pagefault-ocr",
                summary="缺页中段发生后，系统从磁盘调入目标页并更新页表",
                canonical_key="page-fault",
                source_type="ocr_board",
                source_ref="第8周板书拍照 OCR（演示数据）",
                key_concepts=["磁盘调入", "更新页表", "恢复执行"],
                reflection="上次小测把缺页中断和普通系统调用混淆了，需重点对比 trap 与 page fault 的恢复地址差异。",
                now=t_base - 3 * DAY,
                is_demo=True,
            )

            # 5. Aging fragment approaching the 30-day decay milestone
            c_aging = self.study.capture_note(
                acc_old,
                question="课堂顺带提及的早年批处理磁带调度细节（临近 30 天衰减）",
                raw_transcript="随堂口述记录：早年单道批处理磁带机需人工挂载作业卡。",
                source_key="demo-os-aging-w1",
                summary="早年单道批处理使用磁带机人工顺序挂载作业",
                canonical_key="legacy-batch-note",
                source_type="asr_voice",
                source_ref="第1周随堂录音（演示数据）",
                key_concepts=["单道批处理", "磁带机"],
                details=[
                    Detail("slide_hint", "幻灯片补充", "仅作为历史背景了解，非期末重点", depth=4),
                    Detail("extra_example", "课外例子", "IBM 7094 早期卡片机", depth=5),
                ],
                now=t_base - 27 * DAY,
                is_demo=True,
            )

            self._demo_seeded = True
            return {
                "ok": True,
                "is_demo": True,
                "already_seeded": False,
                "course": course,
                "seeded_ids": [
                    c_tlb_old["memory_id"],
                    errata_res["errata_card"]["memory_id"],
                    c_ocr["memory_id"],
                    c_aging["memory_id"],
                ],
                "errata_overrode_previous": errata_res["overrode_previous"],
            }

    def _list_available_courses(self, active_course: str | None) -> list[str]:
        courses: set[str] = {self.default_course}
        if active_course and active_course.strip():
            courses.add(active_course.strip())
        conn = sqlite3.connect(str(self.study.sidecar_path), timeout=10.0)
        conn.execute("PRAGMA busy_timeout = 10000;")
        try:
            for tbl in ("study_cards", "study_terms"):
                for row in conn.execute(
                    f"SELECT DISTINCT course_id FROM {tbl} WHERE owner = ?",
                    (self.owner,),
                ).fetchall():
                    cid = str(row[0] or "").strip()
                    if cid and cid != "__global__":
                        courses.add(cid)
        finally:
            conn.close()
        return sorted(courses)

    def get_state(
        self,
        *,
        course: str | None = None,
        lecture: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Strictly read-only state snapshot (``now`` previews without mutating clock)."""
        with self._lock:
            eff_now = self.current_now if now is None else float(now)
            acc = self.build_access(course=course, lecture=lecture)
            snap = self.study.get_workspace_snapshot(acc, now=eff_now)
            snap["ok"] = True
            snap["version"] = __version__
            snap["server_clock_now"] = self.current_now
            snap["clock_is_preview"] = now is not None and float(now) != self.current_now
            snap["demo_seeded"] = self._demo_seeded
            snap["allowed_permissions"] = sorted(self.allowed_permissions)
            snap["deployment_mode"] = self.deployment_mode
            snap["available_courses"] = self._list_available_courses(course)
            snap["last_export_until_ts"] = self.relay.get_last_export_cursor(acc)
            snap["relay_history"] = self.relay.list_relay_history(acc)
            snap["pilot_report"] = self.pilot.generate_pilot_report(acc)
            snap["preferences"] = self.study.get_preferences(self.owner)
            return snap

    def get_analytics(
        self,
        *,
        course: str | None = None,
        lecture: str | None = None,
        now: float | None = None,
        days: int = 84,
    ) -> dict[str, Any]:
        """Strictly read-only study analytics payload."""
        with self._lock:
            eff_now = self.current_now if now is None else float(now)
            acc = self.build_access(course=course, lecture=lecture)
            analytics = self.study.get_study_analytics(acc, now=eff_now, days=days)
            return {"ok": True, "read_only": True, "result": analytics}

    def dispatch_post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        # Run synthetic smoke evaluation outside the global lock; it uses an
        # isolated TemporaryDirectory and never touches self.svc/self.study/self.relay.
        if path == "/api/study/eval/smoke":
            report = run_controlled_eval(None)
            return {
                "ok": True,
                "result": {
                    "report": report,
                    "markdown": format_eval_markdown(report),
                },
            }

        if path == "/api/study/eval/benchmark":
            raw_counts = payload.get("counts", [100, 500])
            if not isinstance(raw_counts, list) or not raw_counts or len(raw_counts) > 5:
                raise ValueError("counts must be a non-empty list of 1 to 5 integers")
            counts: list[int] = []
            for item in raw_counts:
                if isinstance(item, bool) or not isinstance(item, int):
                    raise ValueError("counts entries must be integers (not booleans)")
                if item < 1 or item > 2000:
                    raise ValueError(f"benchmark count {item} out of range [1, 2000]")
                counts.append(item)
            compare_wal = _req_bool(payload.get("compare_wal", True), "compare_wal")
            raw_meta = payload.get("device_meta")
            device_meta: dict[str, str] = {}
            if raw_meta is not None:
                if not isinstance(raw_meta, dict) or len(raw_meta) > 12:
                    raise ValueError("device_meta must be a JSON object with at most 12 entries")
                for k, v in raw_meta.items():
                    ks = str(k).strip()[:32]
                    vs = str(v).strip()[:128]
                    if ks and vs:
                        device_meta[ks] = vs
            bench_report = run_scale_benchmark(
                counts,
                compare_wal=compare_wal,
                device_meta=device_meta or None,
            )
            return {
                "ok": True,
                "result": {
                    "report": bench_report,
                    "markdown": format_benchmark_markdown(bench_report),
                },
            }

        if path == "/api/study/pilot/smoke":
            pilot_report = run_pilot_smoke()
            return {
                "ok": True,
                "result": {
                    "report": pilot_report,
                    "markdown": format_pilot_markdown(pilot_report),
                },
            }

        with self._lock:
            eff_now = _opt_float(payload.get("now"))
            if eff_now is None:
                eff_now = self.current_now
            course = payload.get("course") if "course" in payload else self.default_course
            lecture = _opt_str(payload.get("lecture")) or self.default_lecture
            req_perms = payload.get("permissions")
            if req_perms is not None and not isinstance(req_perms, list):
                raise ValueError("permissions must be a list of strings")
            acc = self.build_access(
                course=(str(course) if course is not None else None),
                lecture=lecture,
                requested_perms=[str(p) for p in req_perms] if req_perms is not None else None,
            )

            if path == "/api/study/clock":
                if "advance_days" in payload and payload["advance_days"] is not None:
                    self.current_now += _req_float(payload["advance_days"], "advance_days") * DAY
                elif "now" in payload and payload["now"] is not None:
                    self.current_now = _req_float(payload["now"], "now")
                else:
                    raise ValueError("clock requires now or advance_days")
                return {"ok": True, "now": self.current_now}

            if path == "/api/study/seed-demo":
                return self.seed_demo()

            if path == "/api/study/preferences":
                if "preferences" in payload:
                    raw_patch = payload["preferences"]
                    if not isinstance(raw_patch, dict):
                        raise ValueError("preferences must be a JSON object")
                    patch = raw_patch
                else:
                    patch = {
                        k: v for k, v in payload.items()
                        if k not in ("course", "lecture", "now", "permissions")
                    }
                updated = self.study.update_preferences(self.owner, patch, now=eff_now)
                return {"ok": True, "result": updated}

            if path == "/api/study/preferences/reset":
                reset_prefs = self.study.reset_preferences(self.owner, now=eff_now)
                return {"ok": True, "result": reset_prefs}

            if path == "/api/study/capture":
                keep_thumb = bool(self.study.get_preferences(self.owner).get("keep_ocr_thumbnail", True))
                raw_thumb = payload.get("thumbnail_data_url") if keep_thumb else ""
                res = self.study.capture_note(
                    acc,
                    question=_req_str(payload.get("question"), "question"),
                    raw_transcript=_req_str(payload.get("raw_transcript"), "raw_transcript"),
                    source_key=_opt_str(payload.get("source_key")) or f"cap-{secrets.token_hex(4)}",
                    summary=_req_str(payload.get("summary"), "summary"),
                    canonical_key=_req_str(payload.get("canonical_key"), "canonical_key"),
                    source_type=str(payload.get("source_type") or "ocr_board"),
                    source_ref=str(payload.get("source_ref") or ""),
                    key_concepts=_as_str_list(payload.get("key_concepts")),
                    details=_parse_details(payload.get("details")),
                    reflection=_opt_str(payload.get("reflection")),
                    thumbnail_data_url=raw_thumb,
                    observed_at=_opt_float(payload.get("observed_at")),
                    expires_at=_opt_float(payload.get("expires_at")),
                    now=eff_now,
                    is_demo=_req_bool(payload.get("is_demo", False), "is_demo"),
                )
                return {"ok": True, "result": res}

            if path == "/api/study/correct":
                detail_updates_raw = payload.get("detail_updates")
                detail_updates: dict[str, str] | None = None
                if detail_updates_raw is not None:
                    if not isinstance(detail_updates_raw, dict):
                        raise ValueError("detail_updates must be an object")
                    detail_updates = {str(k): str(v) for k, v in detail_updates_raw.items()}
                raw_concepts = payload.get("key_concepts")
                if isinstance(raw_concepts, list) and not all(isinstance(c, str) for c in raw_concepts):
                    raise ValueError("key_concepts must contain strings")
                res = self.study.correct_note(
                    acc,
                    _req_str(payload.get("memory_id"), "memory_id"),
                    _req_int(payload["version"], "version"),
                    new_summary=(_req_str(payload["new_summary"], "new_summary")
                                 if payload.get("new_summary") not in (None, "") else None),
                    key_concepts=_as_str_list(raw_concepts) if raw_concepts is not None else None,
                    detail_updates=detail_updates,
                    reason=str(payload.get("reason") or ""),
                    observed_at=_opt_float(payload.get("observed_at")),
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/errata":
                res = self.study.submit_errata(
                    acc,
                    canonical_key=_req_str(payload.get("canonical_key"), "canonical_key"),
                    question=_req_str(payload.get("question"), "question"),
                    raw_errata_text=_req_str(payload.get("raw_errata_text"), "raw_errata_text"),
                    source_key=_opt_str(payload.get("source_key")) or f"err-{secrets.token_hex(4)}",
                    new_summary=_req_str(payload.get("new_summary"), "new_summary"),
                    evidence_key=_opt_str(payload.get("evidence_key")) or f"ev-{secrets.token_hex(4)}",
                    source_ref=str(payload.get("source_ref") or ""),
                    key_concepts=_as_str_list(payload.get("key_concepts")),
                    details=_parse_details(payload.get("details")),
                    verified_at=_opt_float(payload.get("verified_at")),
                    now=eff_now,
                    is_demo=_req_bool(payload.get("is_demo", False), "is_demo"),
                )
                return {"ok": True, "result": res}

            if path == "/api/study/quiz/start":
                quiz = self.study.get_recall_quiz(
                    acc, _req_str(payload.get("memory_id"), "memory_id"), now=eff_now
                )
                if quiz is None:
                    return {"ok": False, "error": "Memory not live or study card not found", "type": "NotFoundError"}
                return {"ok": True, "result": quiz}

            if path == "/api/study/quiz/submit":
                res = self.study.submit_recall_attempt(
                    acc,
                    _req_str(payload.get("memory_id"), "memory_id"),
                    _req_str(payload.get("response_text", ""), "response_text", allow_empty=True),
                    now=eff_now,
                    version=_req_int(payload["version"], "version") if "version" in payload else None,
                    auto_confirm=_req_bool(payload.get("auto_confirm", False), "auto_confirm"),
                    pass_threshold=_req_float(payload.get("pass_threshold", 0.60), "pass_threshold"),
                )
                return {"ok": True, "result": res}

            if path == "/api/study/confirm":
                res = self.study.confirm_after_recall(
                    acc,
                    _req_str(payload.get("memory_id"), "memory_id"),
                    _req_int(payload["version"], "version"),
                    field_keys=_as_str_list(payload.get("field_keys")),
                    now=eff_now,
                    force_unverified=_req_bool(payload.get("force_unverified", False), "force_unverified"),
                )
                return {"ok": True, "result": res}

            if path == "/api/study/ticket/reflection":
                fkeys = _as_str_list(payload.get("field_keys")) or ["reflection"]
                res = self.study.reveal_reflection_ticket(
                    acc,
                    _req_str(payload.get("memory_id"), "memory_id"),
                    _req_int(payload["version"], "version"),
                    query=str(payload.get("query") or ""),
                    field_keys=fkeys,
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/glossary/upsert":
                entry = self.study.glossary.upsert_term(
                    self.owner,
                    _opt_str(payload.get("term_course")) if "term_course" in payload else acc.project,
                    _req_str(payload.get("canonical_key"), "canonical_key"),
                    _req_str(payload.get("term"), "term"),
                    _as_str_list(payload.get("aliases")),
                    definition_hint=str(payload.get("definition_hint") or ""),
                    now=eff_now,
                )
                return {"ok": True, "result": entry.to_dict()}

            if path == "/api/study/glossary/delete":
                deleted = self.study.glossary.delete_term(
                    self.owner,
                    _opt_str(payload.get("term_course")) if "term_course" in payload else acc.project,
                    _req_str(payload.get("canonical_key"), "canonical_key"),
                )
                return {"ok": True, "result": {"deleted": deleted}}

            if path == "/api/study/ground-claim":
                claim = _req_ground_claim(payload.get("claim"))
                limit = _req_ground_limit(payload.get("limit") if "limit" in payload else None)
                include_unconfirmed = payload.get("include_unconfirmed", True)
                if not isinstance(include_unconfirmed, bool):
                    raise ValueError("include_unconfirmed must be a boolean")
                report = ground_claim(
                    self.svc,
                    claim,
                    acc,
                    limit=limit,
                    now=eff_now,
                    include_unconfirmed=include_unconfirmed,
                )
                citations = list(report.get("citations") or [])
                matches = [item for item in citations if not item.get("conflict_signals")]
                contradictions = [item for item in citations if item.get("conflict_signals")]
                result = dict(report)
                result["matches"] = matches
                result["contradictions"] = contradictions
                result["read_only"] = True
                result["course_id"] = acc.project
                return {"ok": True, "result": sanitize_study_payload(result)}

            if path == "/api/study/sync/export":
                export_kwargs: dict[str, Any] = {}
                if "limit" in payload and payload["limit"] is not None:
                    export_kwargs["limit"] = _req_sync_limit(payload["limit"])
                if "since" in payload:
                    export_kwargs["since"] = _opt_sync_since(payload["since"])
                readonly = MemoryService(str(self.db_path), read_only=True)
                bundle = export_sync_bundle(readonly, acc, **export_kwargs)
                verified = verify_sync_bundle(bundle)
                if not verified["valid"]:
                    raise ValueError(
                        "exported sync bundle failed verification: "
                        + "; ".join(str(e) for e in (verified.get("errors") or []))
                    )
                bundle_json = dump_sync_bundle(bundle)
                return {
                    "ok": True,
                    "result": bundle,
                    "bundle_json": bundle_json,
                    "item_count": len(bundle.get("items") or []),
                    "sha256": bundle.get("sha256"),
                    "read_only": True,
                }

            if path == "/api/study/sync/preview":
                sync_preview_bundle = _req_sync_bundle(payload.get("bundle"))
                readonly = MemoryService(str(self.db_path), read_only=True)
                preview = preview_sync_import(readonly, acc, sync_preview_bundle)
                return {
                    "ok": True,
                    "result": {
                        "counts": {
                            "new": int(preview["new"]),
                            "identical": int(preview["identical"]),
                            "conflict": int(preview["conflict"]),
                        },
                        "items": preview["items"],
                        "item_count": preview["item_count"],
                        "sha256": preview["sha256"],
                        "source_fingerprint": preview["source_fingerprint"],
                        "dry_run": True,
                        "read_only": True,
                    },
                }

            if path == "/api/study/sync/apply":
                sync_apply_bundle = _req_sync_bundle(payload.get("bundle"))
                policy = _req_conflict_policy(
                    payload["conflict_policy"] if "conflict_policy" in payload else None
                )
                applied = apply_sync_import(
                    self.svc, acc, sync_apply_bundle, conflict_policy=policy
                )
                return {"ok": True, "result": applied}

            if path == "/api/study/search/hybrid":
                query = _req_str(payload.get("query", ""), "query", allow_empty=True)
                limit = _req_int(payload.get("limit", 10), "limit")
                if limit < 1 or limit > 100:
                    raise ValueError(f"limit must be within [1, 100]; got {limit}")
                direct_res = self.svc.search(acc, query, limit=limit, now=eff_now)
                hybrid_res = self.study.glossary.hybrid_search(
                    self.svc, acc, query, limit=limit, now=eff_now
                )
                return {
                    "ok": True,
                    "result": {
                        "direct": {
                            "hits": [
                                {
                                    "memory_id": h.memory_id,
                                    "level": h.level,
                                    "score": round(h.score, 4),
                                    "version": h.version,
                                    "summary": h.summary,
                                    "permanent": h.permanent,
                                    "summary_redacted_l1": h.level == "L1" and h.summary is None,
                                }
                                for h in direct_res.hits
                            ]
                        },
                        "hybrid": hybrid_res.to_dict(),
                    },
                }

            if path == "/api/study/decay":
                scoped = _req_bool(payload.get("scoped", True), "scoped")
                # Never widen an empty course filter into owner-wide decay.
                if scoped and (not acc.project or (course is not None and not isinstance(course, str))):
                    raise ValueError("Scoped decay requires a non-empty course")
                only_proj = acc.project if scoped else None
                result = _decay_request(
                    self.svc, acc, payload, now=eff_now, current_clock=self.current_now, project=only_proj,
                )
                return {
                    "ok": True,
                    "result": {
                        **result,
                        "scoped_project": only_proj,
                        "actions": [list(a) for a in result["actions"]],
                    },
                }

            if path == "/api/study/forget":
                res = self.study.forget_note(
                    acc,
                    _req_str(payload.get("memory_id"), "memory_id"),
                    erase_text=_req_bool(payload.get("erase_text", False), "erase_text"),
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/relay/export":
                bundle = self.study.glossary.export_course_bundle(
                    self.svc,
                    acc,
                    now=eff_now,
                    field_keys=_as_str_list(payload.get("field_keys")),
                )
                return {"ok": True, "result": bundle}

            if path == "/api/study/relay/import":
                bundle_obj = payload.get("bundle")
                if not isinstance(bundle_obj, dict):
                    raise ValueError("bundle must be a JSON object")
                res = self.study.glossary.import_course_bundle(
                    self.svc,
                    acc,
                    bundle_obj,
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/relay/delta-export":
                if "since_ts" in payload and payload["since_ts"] not in (None, ""):
                    since_ts = _req_float(payload["since_ts"], "since_ts")
                elif _req_bool(payload.get("use_cursor", False), "use_cursor"):
                    since_ts = self.relay.get_last_export_cursor(acc)
                else:
                    since_ts = 0.0
                packet = self.relay.export_delta_packet(
                    acc,
                    source_device=str(payload.get("source_device") or "local-web"),
                    since_ts=since_ts,
                    packet_id=_opt_str(payload.get("packet_id")),
                    now=eff_now,
                )
                return {"ok": True, "result": packet}

            if path == "/api/study/relay/delta-import":
                packet_obj = payload.get("packet")
                if not isinstance(packet_obj, dict):
                    raise ValueError("packet must be a JSON object")
                res = self.relay.apply_delta_packet(acc, packet_obj, now=eff_now)
                return {"ok": True, "result": res}

            if path == "/api/study/relay/markdown":
                res = self.relay.export_course_markdown(
                    acc,
                    permanent_only=_req_bool(payload.get("permanent_only", False), "permanent_only"),
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/export/anki-tsv":
                res = self.relay.export_anki_tsv(
                    acc,
                    permanent_only=_req_bool(payload.get("permanent_only", True), "permanent_only"),
                    now=eff_now,
                )
                return {"ok": True, "read_only": True, "result": res}

            if path == "/api/study/ingest/draft":
                res = self.ingest.extract_note_draft(
                    acc,
                    raw_text=_req_str(payload.get("raw_text"), "raw_text"),
                    source_type=str(payload.get("source_type") or "ocr_board"),
                    source_ref=str(payload.get("source_ref") or ""),
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/quiz/hint":
                res = self.ingest.generate_socratic_hint(
                    acc,
                    _req_str(payload.get("memory_id"), "memory_id"),
                    hint_level=_req_int(payload.get("hint_level", 1), "hint_level"),
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/pilot/enroll":
                res = self.pilot.enroll_participant(
                    acc,
                    _req_str(payload.get("participant_code"), "participant_code"),
                    arm=_opt_str(payload.get("arm")),
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/pilot/event":
                raw_meta = payload.get("metadata")
                if raw_meta is not None and not isinstance(raw_meta, dict):
                    raise ValueError("metadata must be a JSON object")
                res = self.pilot.record_event(
                    acc,
                    _req_str(payload.get("participant_hash"), "participant_hash"),
                    _req_str(payload.get("event_type"), "event_type"),
                    duration_sec=_opt_float(payload.get("duration_sec")),
                    metadata=raw_meta,
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/pilot/quiz":
                res = self.pilot.record_closed_book_quiz(
                    acc,
                    _req_str(payload.get("participant_hash"), "participant_hash"),
                    _req_str(payload.get("memory_id"), "memory_id"),
                    _req_str(payload.get("response_text", ""), "response_text", allow_empty=True),
                    study_ts=_req_float(payload["study_ts"], "study_ts"),
                    quiz_ts=_opt_float(payload.get("quiz_ts")),
                    now=eff_now,
                )
                return {"ok": True, "result": res}

            if path == "/api/study/pilot/report":
                rpt = self.pilot.generate_pilot_report(acc)
                return {
                    "ok": True,
                    "result": {
                        "report": rpt,
                        "markdown": format_pilot_markdown(rpt),
                    },
                }

            raise KeyError(f"Unknown endpoint: {path}")


def make_study_handler(app: StudyWebApp) -> type[BaseHTTPRequestHandler]:
    class StudyLedgerRequestHandler(BaseHTTPRequestHandler):
        timeout = app.request_timeout_sec

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _server_port(self) -> int:
            addr = self.server.server_address
            if isinstance(addr, tuple) and len(addr) >= 2:
                return int(addr[1])
            return 80

        def _check_host_header(self) -> str | None:
            hosts = self.headers.get_all("Host")
            if not hosts or len(hosts) != 1:
                return "Missing or duplicate Host header"
            parsed = _parse_host_header(hosts[0])
            if parsed is None:
                return "Malformed Host header"
            hostname, port = parsed
            if hostname not in app.allowed_hosts:
                return f"Disallowed Host header: {hostname}"
            effective_port = 80 if port is None else port
            if effective_port != self._server_port():
                return f"Disallowed Host port: {effective_port}"
            return None

        def _check_origin_and_fetch_site(self) -> str | None:
            fetch_sites = self.headers.get_all("Sec-Fetch-Site")
            if fetch_sites:
                if len(fetch_sites) != 1:
                    return "Duplicate Sec-Fetch-Site headers"
                norm_site = fetch_sites[0].strip().lower()
                if norm_site not in ("same-origin", "none"):
                    return f"Disallowed Sec-Fetch-Site: {norm_site}"
            origins = self.headers.get_all("Origin")
            if origins:
                if len(origins) != 1:
                    return "Duplicate Origin headers"
                raw_origin = origins[0].strip()
                if raw_origin.lower() == "null":
                    return "Disallowed null Origin"
                try:
                    parsed = urlparse(raw_origin)
                    origin_port = 80 if parsed.port is None else parsed.port
                except ValueError:
                    return "Malformed or disallowed Origin header"
                if (
                    parsed.scheme != "http"
                    or parsed.hostname is None
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.path not in ("", "/")
                    or parsed.query
                    or parsed.fragment
                ):
                    return "Malformed or disallowed Origin header"
                origin_host = parsed.hostname.lower()
                if origin_host not in app.allowed_hosts or origin_port != self._server_port():
                    return f"Disallowed Origin: {raw_origin}"
            return None

        def _drain_small_unread_body(self) -> None:
            """Drain small unread POST bodies (<=4 KiB) before early rejection to prevent Winsock RST."""
            if self.headers.get("Transfer-Encoding") is not None:
                return
            cl_headers = self.headers.get_all("Content-Length")
            if not cl_headers or len(cl_headers) != 1:
                return
            raw_cl = cl_headers[0].strip()
            if not _DIGITS_RE.fullmatch(raw_cl):
                return
            length = int(raw_cl)
            if 0 < length <= 4096:
                try:
                    self.rfile.read(length)
                except OSError:
                    pass

        def _send_json(self, status: int, data: dict[str, Any], *, close_conn: bool = False) -> None:
            raw = json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if close_conn:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(raw)
            if close_conn:
                try:
                    self.wfile.flush()
                except OSError:
                    pass

        def _send_html(self, status: int, html_text: str) -> None:
            raw = html_text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "connect-src 'self'; img-src 'self' data:; manifest-src 'self'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            self.end_headers()
            self.wfile.write(raw)

        def _read_post_body(self) -> tuple[dict[str, Any] | None, tuple[int, str, str] | None]:
            if self.headers.get("Transfer-Encoding") is not None:
                return None, (HTTPStatus.BAD_REQUEST, "ContentLengthError", "Transfer-Encoding is not supported")
            cl_headers = self.headers.get_all("Content-Length")
            if not cl_headers:
                length = 0
            elif len(cl_headers) > 1:
                return None, (HTTPStatus.BAD_REQUEST, "ContentLengthError", "Duplicate Content-Length headers")
            else:
                raw_cl = cl_headers[0].strip()
                if not _DIGITS_RE.fullmatch(raw_cl):
                    return None, (HTTPStatus.BAD_REQUEST, "ContentLengthError", f"Invalid Content-Length: {raw_cl!r}")
                length = int(raw_cl)
            if length > app.max_body_bytes:
                return None, (
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    "PayloadTooLargeError",
                    f"Request body exceeds max_body_bytes ({app.max_body_bytes})",
                )
            try:
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
            except TimeoutError:
                return None, (
                    HTTPStatus.REQUEST_TIMEOUT,
                    "TimeoutError",
                    f"Timed out reading request body after {app.request_timeout_sec:g}s",
                )
            try:
                payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                if not isinstance(payload, dict):
                    raise ValueError("JSON body must be an object")
                return payload, None
            except Exception as exc:
                return None, (HTTPStatus.BAD_REQUEST, "JSONError", f"Invalid JSON: {exc}")

        def _has_operator_token(self) -> bool:
            tokens = self.headers.get_all("X-LM-Operator-Token") or []
            return len(tokens) == 1 and _verify_operator_token(tokens[0], app.operator_token)

        def _authorize_ui(self, *, bootstrap: bool = False) -> bool:
            origin_err = self._check_origin_and_fetch_site()
            if origin_err is not None:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                return False
            tokens = self.headers.get_all("X-LM-Operator-Token") or []
            if len(tokens) > 1:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "Duplicate X-LM-Operator-Token headers", "type": "CSRFError"},
                )
                return False
            if not (len(tokens) == 1 and _verify_operator_token(tokens[0], app.operator_token)):
                status = HTTPStatus.UNAUTHORIZED if bootstrap else HTTPStatus.FORBIDDEN
                error_type = "Unauthorized" if bootstrap else "CSRFError"
                self._send_json(
                    status,
                    {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": error_type},
                )
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            host_err = self._check_host_header()
            if host_err is not None:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": host_err, "type": "HostError"})
                return

            try:
                parsed = urlparse(self.path)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Malformed request URL: {exc}", "type": "ValueError"})
                return
            if parsed.path in ("/", "/index.html"):
                if app.require_ui_token and not self._authorize_ui(bootstrap=True):
                    return
                self._send_html(HTTPStatus.OK, app.render_index_html())
                return
            if parsed.path == "/manifest.webmanifest":
                icon_svg = (
                    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' "
                    "viewBox='0 0 192 192'%3E%3Crect width='192' height='192' rx='36' "
                    "fill='%231B365D'/%3E%3Ctext x='96' y='124' font-size='88' "
                    "text-anchor='middle' fill='%23FFFFFF' font-family='sans-serif'%3ESL%3C/text%3E%3C/svg%3E"
                )
                manifest = {
                    "name": "学迹 StudyLedger",
                    "short_name": "StudyLedger",
                    "start_url": "/",
                    "display": "standalone",
                    "theme_color": "#1B365D",
                    "background_color": "#F4F6FA",
                    "icons": [
                        {
                            "src": icon_svg,
                            "sizes": "192x192",
                            "type": "image/svg+xml",
                        }
                    ],
                }
                raw = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/manifest+json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "app": "studyledger", "version": __version__})
                return
            if parsed.path == "/api/study/state":
                if not self._authorize_ui(bootstrap=False):
                    return
                qs = parse_qs(parsed.query)
                course = qs.get("course", [None])[0]
                lecture = qs.get("lecture", [None])[0]
                now_q = qs.get("now", [None])[0]
                try:
                    now_val = float(now_q) if now_q not in (None, "") else None
                    if now_val is not None and not math.isfinite(now_val):
                        raise ValueError("query parameter 'now' must be a finite number")
                    self._send_json(HTTPStatus.OK, app.get_state(course=course, lecture=lecture, now=now_val))
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path == "/api/study/analytics":
                if not self._authorize_ui(bootstrap=False):
                    return
                qs = parse_qs(parsed.query)
                course = qs.get("course", [None])[0]
                lecture = qs.get("lecture", [None])[0]
                now_q = qs.get("now", [None])[0]
                days_q = qs.get("days", [None])[0]
                try:
                    now_val = float(now_q) if now_q not in (None, "") else None
                    if now_val is not None and not math.isfinite(now_val):
                        raise ValueError("query parameter 'now' must be a finite number")
                    if days_q in (None, ""):
                        days_val = 84
                    else:
                        raw_days = days_q.strip()
                        if not _DIGITS_RE.fullmatch(raw_days):
                            raise ValueError("query parameter 'days' must be an integer within [7, 365]")
                        days_val = int(raw_days)
                        if days_val < 7 or days_val > 365:
                            raise ValueError(f"query parameter 'days' must be within [7, 365]; got {days_val}")
                    self._send_json(
                        HTTPStatus.OK,
                        app.get_analytics(course=course, lecture=lecture, now=now_val, days=days_val),
                    )
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Not found: {parsed.path}"})

        def do_POST(self) -> None:  # noqa: N802
            host_err = self._check_host_header()
            if host_err is not None:
                self._drain_small_unread_body()
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": host_err, "type": "HostError"}, close_conn=True)
                return

            origin_err = self._check_origin_and_fetch_site()
            if origin_err is not None:
                self._drain_small_unread_body()
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"}, close_conn=True)
                return

            if not self._has_operator_token():
                self._drain_small_unread_body()
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    close_conn=True,
                )
                return

            payload, body_err = self._read_post_body()
            if body_err is not None or payload is None:
                status, err_type, err_msg = body_err or (HTTPStatus.BAD_REQUEST, "JSONError", "Invalid body")
                if err_type == "PayloadTooLargeError":
                    self._drain_small_unread_body()
                self._send_json(status, {"ok": False, "error": err_msg, "type": err_type}, close_conn=True)
                return

            try:
                parsed = urlparse(self.path)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Malformed request URL: {exc}", "type": "ValueError"}, close_conn=True)
                return
            try:
                res = app.dispatch_post(parsed.path, payload)
                status = HTTPStatus.OK if res.get("ok", True) else HTTPStatus.NOT_FOUND
                self._send_json(status, res)
            except PermissionError as exc:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
            except KeyError as exc:
                status = HTTPStatus.NOT_FOUND if "Unknown endpoint" in str(exc) else HTTPStatus.BAD_REQUEST
                self._send_json(status, {"ok": False, "error": str(exc), "type": "KeyError"})
            except (ValueError, TypeError, sqlite3.Error, AssertionError) as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": str(exc), "type": type(exc).__name__},
                )

    return StudyLedgerRequestHandler


def create_study_server(
    db_path: Path | str,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    **kwargs: Any,
) -> tuple[StudyWebApp, ThreadingHTTPServer]:
    """Build a StudyWebApp and bound loopback HTTP server."""
    app = StudyWebApp(db_path, **kwargs)
    server = make_http_server(host, port, make_study_handler(app))
    return app, server


def build_study_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layered-memory-study",
        description=(
            "StudyLedger (Plan B) mobile-first local frontend framework backed by "
            "layered-memory + StudyGlossary + StudyLedgerService."
        ),
    )
    parser.add_argument("--db", type=Path, default=None, help="SQLite DB path (omit with --ephemeral for scratch DB)")
    parser.add_argument("--ephemeral", action="store_true", help="Create a temporary scratch SQLite DB")
    parser.add_argument("--owner", default="student", help="Trusted owner identity (default: student)")
    parser.add_argument("--course", default="CS-OS-2026Fall", help="Default course/project scope")
    parser.add_argument("--lecture", default="Lec08-VirtualMemory", help="Default lecture/session scope")
    parser.add_argument("--perm", action="append", default=[], help="Allowed permission (repeatable; default: full operator set)")
    parser.add_argument("--now", type=float, default=float(100 * DAY), help="Initial simulated business clock in seconds")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8766, help="Bind port (default: 8766; 0 for random free port)")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Allow binding non-loopback address (Host-header validation stays active; use --allowed-host).",
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="Additional Host header hostname or IP (without port) to allow alongside loopback (repeatable)",
    )
    parser.add_argument("--seed-demo", action="store_true", help="Seed explicitly demo-badged CS-OS-2026Fall notes")
    parser.add_argument("--open-browser", action="store_true", help="Open StudyLedger URL in the default browser")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_study_parser()
    args = parser.parse_args(argv)
    norm_host = _normalize_host_label(args.host)
    if norm_host not in LOOPBACK_HOSTS and not args.allow_remote:
        parser.error(
            f"Refusing to bind non-loopback host '{args.host}' without --allow-remote (see SECURITY.md)."
        )

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if args.ephemeral or args.db is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="lm-study-demo-")
        db_path = Path(temp_ctx.name) / "studyledger.db"
    else:
        db_path = args.db

    perms = frozenset(args.perm) if args.perm else frozenset(DEFAULT_PERMS)
    try:
        allowed_hosts = resolve_allowed_hosts(args.host, args.allowed_host)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        app = StudyWebApp(
            db_path,
            owner=args.owner,
            default_course=args.course,
            default_lecture=args.lecture,
            allowed_permissions=perms,
            initial_now=args.now,
            allowed_hosts=allowed_hosts,
            deployment_mode=("loopback_local" if norm_host in LOOPBACK_HOSTS else "lan_bridge_preliminary"),
        )
        if args.seed_demo:
            app.seed_demo()

        server = make_http_server(norm_host, args.port, make_study_handler(app))
        actual_host, actual_port = str(server.server_address[0]), int(server.server_address[1])
        url = format_listen_url(actual_host, actual_port)
        print(f"StudyLedger Frontend Server v{__version__}")
        print(f"  URL     : {url}")
        print(f"  Database: {app.db_path} (sidecar: {app.study.sidecar_path})")
        print(f"  Course  : owner={app.owner} course={app.default_course} lecture={app.default_lecture}")
        print("Press Ctrl+C to stop.", flush=True)
        if args.open_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down...")
        finally:
            server.server_close()
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
