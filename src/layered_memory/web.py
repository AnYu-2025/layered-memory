"""Local operator Web Acceptance Console for layered-memory (opt-in).

Security boundary (per SECURITY.md):
- Binds strictly to 127.0.0.1 by default (requires --allow-remote to override).
  Host-header validation stays active even with --allow-remote: only loopback
  hosts, an explicit non-wildcard --host, and explicit --allowed-host entries
  are permitted (matching the exact listening port) to prevent DNS rebinding.
- ``Access`` is ALWAYS constructed server-side from the operator's startup flags;
  client requests may only narrow permissions to a subset of the operator's
  allowed permissions for interactive boundary testing, never escalate or spoof owner.
- Both ``GET /api/state`` (strictly read-only; ``?now=`` previews without mutating
  ``current_now``) and all ``POST`` endpoints require the startup-generated
  ``X-LM-Operator-Token`` (non-ASCII-safe constant-time comparison) plus
  same-origin ``Origin`` and single ``Sec-Fetch-Site`` validation.
- ``POST`` requests enforce strict numeric ``Content-Length``, reject
  ``Transfer-Encoding``, cap body size at ``max_body_bytes`` (default 2 MiB, 413),
  and enforce a per-connection socket read timeout (default 10s, 408).
- Holds a single ``MemoryService`` instance in-process so 5-second monotonic
  detail tickets can be issued and redeemed interactively.
- The offline workbench UI calls authenticated Doctor, packer, timeline,
  policy, graph, consolidate, handoff, explain/why-not, staging, federation,
  watches, and Markdown export APIs. Dynamic content is rendered without
  ``innerHTML``. ``GET /api/workbench/capabilities`` is authenticated,
  read-only, and never opens the database.
- The served workbench HTML includes
  ``<meta name="viewport" content="width=device-width, initial-scale=1">``
  and phone-width tab scrolling so Android WebView / companion clients can
  render the console at 360–412dp. Loopback Host checks also accept the
  emulator alias ``10.0.2.2``.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import io
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import sqlite3
import tempfile
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from layered_memory import DAY, Access, Detail, Draft, Hit, MemoryService, Ticket, __version__
from layered_memory.audit import AuditLog, record_surface_event
from layered_memory.batch import _audit_connect, export_memories, import_jsonl, import_report
from layered_memory.cli import DEFAULT_PERMS, _audit_memory, _audit_point
from layered_memory.consolidate import ConsolidationAdvisor
from layered_memory.doctor import run_doctor
from layered_memory.graph import MemoryGraph
from layered_memory.handoff import (
    create_handoff_packet,
    import_handoff_packet,
    verify_handoff_packet,
)
from layered_memory.ingest import DEFAULT_MAX_BYTES, export_markdown, ingest_text
from layered_memory.packer import pack_context
from layered_memory.policy import evaluate_policy, scan_payload
from layered_memory.explain import explain_recall, why_not
from layered_memory.federation import (
    FederatedSource,
    federated_pack,
    federated_recall,
    list_federated_sources,
    parse_source_specs,
)
from layered_memory.staging import (
    StagingError,
    batch_review_proposals,
    get_proposal,
    list_proposals,
    propose_change,
    review_proposal,
)
from layered_memory.watch import (
    add_watch,
    evaluate_watches,
    list_watches,
    remove_watch,
)
from layered_memory.timeline import build_digest, build_timeline
from layered_memory.web_ui import workbench_capabilities
from layered_memory.snapshots import (
    SnapshotError,
    create_snapshot,
    default_snapshots_dir,
    list_snapshot_bundles,
    resolve_bundle_in_dir,
    verify_snapshot,
)


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
# Android emulator alias for the host loopback; not a bind address.
ANDROID_EMULATOR_HOSTS = frozenset({"10.0.2.2"})
_WEB_MUTATING_ACTIONS = {
    "/api/record": "record",
    "/api/confirm": "confirm",
    "/api/append-details": "append",
    "/api/classify-details": "classify",
    "/api/correct-detail": "correct_detail",
    "/api/correct-summary": "correct_summary",
    "/api/attest": "attest",
    "/api/adopt": "adopt",
    "/api/forget": "forget",
    "/api/erase-point": "erase_point",
    "/api/decay": "decay",
    "/api/batch/import": "import",
    "/api/graph/link": "link",
    "/api/graph/unlink": "unlink",
}
DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_REQUEST_TIMEOUT_SEC = 10.0
_DIGITS_RE = re.compile(r"^[0-9]+$")


def _normalize_host_label(host: str) -> str:
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def format_listen_url(actual_host: str, actual_port: int) -> str:
    """Format an HTTP URL safely for IPv4, wildcard, and IPv6 addresses."""
    norm = _normalize_host_label(actual_host)
    if norm in ("0.0.0.0", ""):
        display = "127.0.0.1"
    elif norm == "::":
        display = "[::1]"
    else:
        try:
            ip_obj = ipaddress.ip_address(norm)
        except ValueError:
            display = norm
        else:
            display = f"[{norm}]" if isinstance(ip_obj, ipaddress.IPv6Address) else norm
    return f"http://{display}:{int(actual_port)}/"


def create_server(
    db_path: Path | str,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    federated_sources: list[str] | tuple[FederatedSource, ...] | None = None,
    **kwargs: Any,
) -> tuple[MemoryWebApp, ThreadingHTTPServer]:
    """Build a MemoryWebApp and bound HTTP server, including optional federation sources."""
    app = MemoryWebApp(db_path, federated_sources=federated_sources, **kwargs)
    server = make_http_server(host, port, make_handler(app))
    return app, server


def make_http_server(
    host: str,
    port: int,
    handler_cls: type[BaseHTTPRequestHandler],
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer supporting both IPv4 and IPv6 bind hosts."""
    norm = _normalize_host_label(host)
    try:
        ip_obj = ipaddress.ip_address(norm)
    except ValueError:
        ip_obj = None
    if isinstance(ip_obj, ipaddress.IPv6Address):
        class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
            address_family = socket.AF_INET6

        return _IPv6ThreadingHTTPServer((norm, port), handler_cls)
    return ThreadingHTTPServer((norm, port), handler_cls)


def resolve_allowed_hosts(
    bind_host: str,
    extra_hosts: list[str] | tuple[str, ...] = (),
) -> frozenset[str]:
    """Build the Host-header allowlist without ever disabling validation for wildcard binds."""
    hosts = set(LOOPBACK_HOSTS)
    hosts.update(ANDROID_EMULATOR_HOSTS)
    norm_bind = _normalize_host_label(bind_host)
    if norm_bind and norm_bind not in ("0.0.0.0", "::"):
        hosts.add(norm_bind)
    for raw in extra_hosts:
        parsed = _parse_host_header(raw)
        if parsed is None or parsed[1] is not None:
            raise ValueError(f"Invalid --allowed-host value (hostname or IP without port required): {raw!r}")
        hosts.add(parsed[0])
    return frozenset(hosts)


def _parse_host_header(raw_host: str) -> tuple[str, int | None] | None:
    """Strictly parse an HTTP Host header into (normalized_hostname, port)."""
    value = raw_host.strip()
    if not value or any(ch in value for ch in (" ", "\t", "\r", "\n", "@", "/", "\\", "?", "#")):
        return None
    if value.startswith("["):
        end = value.find("]")
        if end <= 1:
            return None
        host = value[1:end].lower()
        rest = value[end + 1 :]
        if not rest:
            return host, None
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
        if not _DIGITS_RE.fullmatch(port_str):
            return None
        port = int(port_str)
        return (host, port) if 1 <= port <= 65535 else None
    if ":" in value:
        if value.count(":") > 1:
            return None
        host, port_str = value.split(":", 1)
        if not host or not _DIGITS_RE.fullmatch(port_str):
            return None
        port = int(port_str)
        return (host.lower(), port) if 1 <= port <= 65535 else None
    return value.lower(), None


def _verify_operator_token(presented: str | None, expected: str) -> bool:
    """Constant-time token comparison that safely rejects non-ASCII input."""
    if not presented or not presented.isascii():
        return False
    return secrets.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def _hit_to_dict(hit: Hit) -> dict[str, Any]:
    return {
        "memory_id": hit.memory_id,
        "level": hit.level,
        "score": round(hit.score, 4),
        "version": hit.version,
        "summary": hit.summary,
        "permanent": hit.permanent,
        "summary_redacted_l1": hit.level == "L1" and hit.summary is None,
    }


def _parse_details(items: Any) -> tuple[Detail, ...]:
    if not items:
        return ()
    if isinstance(items, dict):
        return tuple(Detail(str(k), str(k), str(v)) for k, v in items.items())
    if not isinstance(items, list):
        raise ValueError("details must be a list of objects or key/value object")
    out: list[Detail] = []
    for raw in items:
        if not isinstance(raw, dict):
            raise ValueError("each detail item must be an object")
        key = str(raw["key"])
        value = str(raw["value"])
        label = str(raw.get("label") or key)
        depth = _require_int(raw.get("depth", 1), "depth")
        perm = str(raw["permission"]) if raw.get("permission") not in (None, "") else None
        exp_raw = raw.get("expires_at") if "expires_at" in raw else raw.get("expires")
        expires_at = _opt_float(exp_raw)
        out.append(Detail(key=key, label=label, value=value, depth=depth, permission=perm, expires_at=expires_at))
    return tuple(out)


def _opt_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        raise ValueError("numeric parameter must not be a boolean")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError("numeric parameter must be finite")
    return num


def _require_float(val: Any, name: str) -> float:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be a finite number, not a boolean")
    if not isinstance(val, (int, float, str)):
        raise TypeError(f"{name} must be a finite number")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be a finite number")
    return num


def _require_int(val: Any, name: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be an integer, not a boolean")
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        raw = val.strip()
        if not raw:
            raise ValueError(f"{name} must be an integer")
        return int(raw)
    raise TypeError(f"{name} must be an integer")


def _opt_str(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    return s if s else None


def _decay_request(
    service: MemoryService,
    access: Access,
    payload: dict[str, Any],
    *,
    now: float,
    current_clock: float,
    project: str | None,
    session: str | None = None,
) -> dict[str, Any]:
    """Preview or apply a plan with identical guards in both local consoles."""
    dry_run = payload.get("dry_run", False)
    if not isinstance(dry_run, bool):
        raise ValueError("dry_run must be a boolean")
    expected = payload.get("expected_plan_id")
    if "expected_plan_id" in payload:
        if not isinstance(expected, str) or not expected.strip():
            raise ValueError("expected_plan_id must be a non-empty string")
        if dry_run:
            raise ValueError("expected_plan_id is only valid when applying a plan")
    if "expected_clock" in payload and _opt_float(payload["expected_clock"]) != current_clock:
        raise ValueError("The server clock has changed. Refresh and preview again.")

    if dry_run:
        result = service.preview_decay(access, now=now, project=project, session=session)
    else:
        actions = service.run_decay(
            access, now=now, project=project, session=session, expected_plan_id=expected,
        )
        result = {"now": now, "project": project, "session": session,
                  "actions": actions, "action_count": len(actions)}
    return {**result, "dry_run": dry_run}


class MemoryWebApp:
    """Thread-safe local application controller wrapping a single MemoryService."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        owner: str = "operator",
        default_session: str = "s-main",
        default_project: str | None = "p-default",
        allowed_permissions: frozenset[str] | None = None,
        operator_token: str | None = None,
        initial_now: float = float(100 * DAY),
        allow_reset: bool = False,
        allowed_hosts: frozenset[str] | None = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        request_timeout_sec: float = DEFAULT_REQUEST_TIMEOUT_SEC,
        snapshots_dir: Path | str | None = None,
        read_only: bool = False,
        federated_sources: tuple[FederatedSource, ...] | list[FederatedSource] | list[str] | None = None,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        self.owner = owner.strip()
        self.default_session = default_session.strip()
        self.default_project = default_project.strip() if default_project else None
        self.allowed_permissions = (
            allowed_permissions if allowed_permissions is not None else frozenset(DEFAULT_PERMS)
        )
        Access(self.owner, self.default_session, self.default_project, self.allowed_permissions)
        self.operator_token = operator_token or secrets.token_urlsafe(24)
        self.current_now = _require_float(initial_now, "initial_now")
        self.allow_reset = allow_reset
        self.allowed_hosts = (
            frozenset(_normalize_host_label(h) for h in allowed_hosts)
            if allowed_hosts is not None
            else (LOOPBACK_HOSTS | ANDROID_EMULATOR_HOSTS)
        )
        max_bytes = _require_int(max_body_bytes, "max_body_bytes")
        if max_bytes < 1:
            raise ValueError("max_body_bytes must be >= 1")
        self.max_body_bytes = max_bytes
        timeout_sec = _require_float(request_timeout_sec, "request_timeout_sec")
        if timeout_sec <= 0:
            raise ValueError("request_timeout_sec must be > 0")
        self.request_timeout_sec = timeout_sec
        self._lock = threading.RLock()
        self.read_only = bool(read_only)
        self.service = MemoryService(self.db_path, read_only=self.read_only)
        parsed_sources: list[FederatedSource] = []
        if federated_sources:
            for item in federated_sources:
                if isinstance(item, FederatedSource):
                    parsed_sources.append(item)
                elif isinstance(item, str):
                    parsed_sources.extend(parse_source_specs([item]))
                else:
                    raise ValueError("federated_sources must be alias=path specs or FederatedSource values")
        self.federated_sources = tuple(parsed_sources)
        self.graph = MemoryGraph(self.service)
        self.audit = AuditLog(self.service)
        self.consolidate = ConsolidationAdvisor(self.service)
        configured = Path(snapshots_dir) if snapshots_dir is not None else default_snapshots_dir(self.db_path)
        if configured.exists() and configured.is_symlink():
            raise ValueError("snapshots_dir must not be a symlink")
        self.snapshots_dir = configured.resolve()
        db_parent = self.db_path.parent.resolve()
        try:
            self.snapshots_dir.relative_to(db_parent)
        except ValueError as exc:
            raise ValueError("snapshots_dir must stay under the database parent directory") from exc
        if self.snapshots_dir == db_parent:
            raise ValueError("snapshots_dir must be a subdirectory of the database parent")

    def doctor_report(self, *, deep: bool = False) -> dict[str, Any]:
        """Return a privacy-safe read-only health report for the bound database."""
        with self._lock:
            report = run_doctor(
                self.db_path,
                deep=deep,
                now=self.current_now,
                owner=self.owner,
                session=self.default_session,
                project=self.default_project,
                service=self.service,
            )
            return report.to_dict()

    def bootstrap_payload(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "db_path": str(self.db_path),
            "owner": self.owner,
            "default_session": self.default_session,
            "default_project": self.default_project,
            "allowed_permissions": sorted(self.allowed_permissions),
            "operator_token": self.operator_token,
            "initial_now": self.current_now,
            "day_seconds": DAY,
            "allow_reset": self.allow_reset,
            "read_only": self.read_only,
            "federated_sources": len(self.federated_sources),
        }

    def render_index_html(self) -> str:
        ui_path = Path(__file__).with_name("web_ui.html")
        template = ui_path.read_text(encoding="utf-8")
        safe_json = json.dumps(self.bootstrap_payload(), ensure_ascii=False).replace("</", "<\\/")
        return template.replace("__LM_BOOTSTRAP_JSON__", safe_json)

    def render_mobile_html(self) -> str:
        ui_path = Path(__file__).with_name("web_mobile.html")
        template = ui_path.read_text(encoding="utf-8")
        safe_json = json.dumps(self.bootstrap_payload(), ensure_ascii=False).replace("</", "<\\/")
        return template.replace("__LM_BOOTSTRAP_JSON__", safe_json)

    def resolve_access(self, payload: dict[str, Any]) -> tuple[Access, list[str]]:
        """Construct Access server-side; never allows owner spoofing or permission escalation."""
        session_raw = payload.get("session")
        session = str(session_raw).strip() if session_raw not in (None, "") else self.default_session

        if "project" in payload:
            proj_raw = payload.get("project")
            project = str(proj_raw).strip() if proj_raw not in (None, "") else None
        else:
            project = self.default_project

        req_perms = payload.get("active_permissions")
        dropped: list[str] = []
        if req_perms is None:
            effective = self.allowed_permissions
        else:
            if not isinstance(req_perms, list):
                raise ValueError("active_permissions must be a list of strings")
            cleaned = {str(p).strip() for p in req_perms if str(p).strip()}
            dropped = sorted(cleaned - self.allowed_permissions)
            effective = frozenset(cleaned & self.allowed_permissions)

        return Access(self.owner, session, project, effective), dropped

    def _resolve_now(self, payload: dict[str, Any]) -> float:
        raw = payload.get("now")
        if raw is not None and raw != "":
            if isinstance(raw, bool):
                raise ValueError("now must be a finite number (not boolean)")
            val = float(raw)
            if not math.isfinite(val):
                raise ValueError("now must be a finite number")
            self.current_now = val
            return val
        return self.current_now

    def get_state(
        self,
        *,
        session: str | None = None,
        project: str | None = "__default__",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Return a read-only dashboard snapshot. Passing ``now`` previews visibility without mutating ``current_now``."""
        with self._lock:
            eff_now = float(now) if now is not None else self.current_now
            eff_session = session.strip() if session else self.default_session
            eff_project = (
                self.default_project
                if project == "__default__"
                else (project.strip() if project else None)
            )
            probe_access = Access(self.owner, eff_session, eff_project, self.allowed_permissions)

            memories_out: list[dict[str, Any]] = []
            points_out: list[dict[str, Any]] = []
            stats = {
                "active_memories": 0,
                "permanent_memories": 0,
                "forgotten_memories": 0,
                "total_points": 0,
                "tombstones": 0,
                "in_process_tickets": len(getattr(self.service, "_tickets", {})),
            }

            db = _audit_connect(self.db_path)
            try:
                mem_rows = db.execute(
                    """SELECT * FROM memories WHERE owner = ? ORDER BY started DESC, id""",
                    (self.owner,),
                ).fetchall()
                for row in mem_rows:
                    mid = row["id"]
                    forgotten = bool(row["forgotten"])
                    permanent = bool(row["permanent"])
                    if forgotten:
                        stats["forgotten_memories"] += 1
                    else:
                        stats["active_memories"] += 1
                        if permanent:
                            stats["permanent_memories"] += 1

                    live_hit = None if forgotten else self.service.get_memory(probe_access, mid, now=eff_now)
                    f_rows = db.execute(
                        """SELECT key, label, depth, permission, expires, permanent, deleted
                           FROM fields WHERE memory_id = ? ORDER BY key""",
                        (mid,),
                    ).fetchall()
                    att_count = db.execute(
                        "SELECT COUNT(*) AS c FROM attestations WHERE memory_id = ? AND revision = ?",
                        (mid, row["summary_revision"]),
                    ).fetchone()["c"]
                    stages = [
                        int(r["stage"])
                        for r in db.execute(
                            "SELECT stage FROM retention_jobs WHERE memory_id = ? ORDER BY stage",
                            (mid,),
                        ).fetchall()
                    ]
                    memories_out.append({
                        "id": mid,
                        "scope": row["scope"],
                        "scope_ref": row["scope_ref"],
                        "session_project": row["session_project"],
                        "kind": row["kind"],
                        "fact_key": row["fact_key"],
                        "canonical_key": row["canonical_key"],
                        "raw_summary": row["summary"],
                        "public_summary": live_hit.summary if live_hit else None,
                        "visible_via_get_memory": live_hit is not None,
                        "permission": row["permission"],
                        "started": row["started"],
                        "age_days": round((eff_now - float(row["started"])) / DAY, 2) if row["started"] is not None else 0.0,
                        "observed": row["observed"],
                        "expires": row["expires"],
                        "valid_from": row["valid_from"],
                        "valid_to": row["valid_to"],
                        "permanent": permanent,
                        "forgotten": forgotten,
                        "confirmed_seq": row["confirmed_seq"],
                        "version": row["version"],
                        "revision": row["revision"],
                        "summary_revision": row["summary_revision"],
                        "active_attestations": int(att_count),
                        "decay_stages_done": stages,
                        "fields_meta": [
                            {
                                "key": f["key"],
                                "label": f["label"],
                                "depth": f["depth"],
                                "permission": f["permission"],
                                "expires": f["expires"],
                                "permanent": bool(f["permanent"]),
                                "deleted": f["deleted"],
                            }
                            for f in f_rows
                        ],
                    })

                tomb_hashes = {
                    r["source_hash"]
                    for r in db.execute("SELECT source_hash FROM tombstones").fetchall()
                }
                stats["tombstones"] = len(tomb_hashes)

                pt_rows = db.execute(
                    """SELECT * FROM points WHERE owner = ? ORDER BY id DESC LIMIT 60""",
                    (self.owner,),
                ).fetchall()
                stats["total_points"] = int(
                    db.execute("SELECT COUNT(*) AS c FROM points WHERE owner = ?", (self.owner,)).fetchone()["c"]
                )
                for pt in pt_rows:
                    q_txt = pt["question"] or ""
                    a_txt = pt["answer"] or ""
                    points_out.append({
                        "id": pt["id"],
                        "session": pt["session"],
                        "project": pt["project"],
                        "question": q_txt,
                        "answer": a_txt,
                        "has_text": bool(q_txt or a_txt),
                        "created": pt["created"],
                        "hidden": bool(pt["hidden"]),
                        "tombstoned": pt["source_hash"] in tomb_hashes,
                    })
            finally:
                db.close()

            return {
                "ok": True,
                "now": eff_now,
                "day_index": round(eff_now / DAY, 2),
                "context": {
                    "owner": self.owner,
                    "session": eff_session,
                    "project": eff_project,
                },
                "stats": stats,
                "memories": memories_out,
                "points": points_out,
            }

    def dispatch_post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if path == "/api/clock":
                now_val = self._resolve_now(payload)
                return {"ok": True, "now": now_val, "day_index": round(now_val / DAY, 2)}

            if path == "/api/reset-demo":
                if self.read_only:
                    raise PermissionError("server is read-only")
                if not self.allow_reset:
                    raise PermissionError("Database reset is disabled unless started with --allow-reset or --ephemeral")
                for suffix in ("", "-wal", "-shm", "-journal"):
                    candidate = Path(str(self.db_path) + suffix)
                    if candidate.exists():
                        candidate.unlink()
                reset_now = _opt_float(payload.get("now"))
                self.current_now = float(100 * DAY) if reset_now is None else reset_now
                self.service = MemoryService(self.db_path, read_only=self.read_only)
                self.graph = MemoryGraph(self.service)
                self.audit = AuditLog(self.service)
                self.consolidate = ConsolidationAdvisor(self.service)
                return {"ok": True, "reset": True, "now": self.current_now}

            if path == "/api/scenarios/run":
                scenario_id = str(payload.get("scenario") or "all")
                target = str(payload.get("target") or "isolated")
                if self.read_only and target == "live":
                    raise PermissionError("server is read-only")
                return self.run_scenarios(scenario_id, target=target)

            access, dropped = self.resolve_access(payload)
            if path == "/api/pack":
                blocked = sorted(
                    key for key in payload
                    if key in {"owner", "permissions", "db", "access", "path"}
                )
                if blocked:
                    raise ValueError(
                        "pack cannot override server Access: " + ", ".join(blocked)
                    )
                query = payload.get("query", "")
                if query is None:
                    query = ""
                if not isinstance(query, str):
                    raise ValueError("query must be a string")
                budget_raw = payload.get("budget_tokens", 800)
                if isinstance(budget_raw, bool) or not isinstance(budget_raw, int):
                    raise ValueError("budget_tokens must be an integer")
                fmt = payload.get("format", "markdown")
                if not isinstance(fmt, str):
                    raise ValueError("format must be markdown, xml, or json")
                include_graph = payload.get("include_graph", False)
                if not isinstance(include_graph, bool):
                    raise ValueError("include_graph must be a boolean")
                hops_raw = payload.get("max_hops", 1)
                if isinstance(hops_raw, bool) or not isinstance(hops_raw, int):
                    raise ValueError("max_hops must be an integer")
                suppress = payload.get("suppress_superseded", True)
                if not isinstance(suppress, bool):
                    raise ValueError("suppress_superseded must be a boolean")
                limit_raw = payload.get("limit", 50)
                if isinstance(limit_raw, bool) or not isinstance(limit_raw, int):
                    raise ValueError("limit must be an integer")
                allow_truncate = payload.get("allow_truncate", False)
                if not isinstance(allow_truncate, bool):
                    raise ValueError("allow_truncate must be a boolean")
                now_override = _opt_float(payload.get("now"))
                pack_now = self.current_now if now_override is None else now_override
                packed = pack_context(
                    self.service,
                    access,
                    query,
                    budget_tokens=budget_raw,
                    format=fmt,
                    include_graph=include_graph,
                    max_hops=hops_raw,
                    suppress_superseded=suppress,
                    limit=limit_raw,
                    now=pack_now,
                    allow_truncate=allow_truncate,
                )
                packed_payload = packed.to_dict()
                json.dumps(packed_payload, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **packed_payload}

            if path == "/api/federation/pack":
                return self._dispatch_federation_pack(payload)

            if path == "/api/decay":
                if self.read_only and payload.get("dry_run", False) is False:
                    raise PermissionError("server is read-only")
                at = _opt_float(payload.get("now"))
                decay = _decay_request(
                    self.service, access, payload,
                    now=self.current_now if at is None else at,
                    current_clock=self.current_now,
                    # Preserve blank or malformed filters so the service rejects
                    # them instead of silently expanding the scope of a write.
                    project=payload.get("only_project"),
                    session=payload.get("only_session"),
                )
                # A future preview must not move the shared clock. Preserve the
                # console's original clock semantics only on successful writes.
                if not decay["dry_run"]:
                    self.current_now = decay["now"]
                return {
                    "ok": True,
                    **decay,
                    "actions": [
                        {"memory_id": m_id, "action": act, "target": tgt, "key": k}
                        for m_id, act, tgt, k in decay["actions"]
                    ],
                    "count": decay["action_count"],
                }

            now_val = self._resolve_now(payload)

            if path == "/api/record":
                if self.read_only:
                    raise PermissionError("server is read-only")
                with self.service.atomic() as tx:
                    point_id = tx.record_point(
                        access,
                        str(payload["question"]),
                        str(payload["answer"]),
                        source_key=str(payload["source_key"]),
                        now=now_val,
                    )
                    result: dict[str, Any] = {"ok": True, "point_id": point_id, "dropped_permissions": dropped}
                    summary = _opt_str(payload.get("summary"))
                    if summary is not None:
                        details = _parse_details(payload.get("details"))
                        exp_val = _opt_float(
                            payload.get("expires_at") if "expires_at" in payload else payload.get("expires")
                        )
                        draft = Draft(
                            summary=summary,
                            fact_key=_opt_str(payload.get("fact_key")) or str(payload["source_key"]),
                            scope=str(payload.get("scope") or "user"),
                            kind=str(payload.get("kind") or "fact"),
                            canonical_key=_opt_str(payload.get("canonical_key")),
                            permission=_opt_str(payload.get("permission")),
                            expires_at=exp_val,
                            valid_from=_opt_float(payload.get("valid_from")),
                            valid_to=_opt_float(payload.get("valid_to")),
                            observed_at=_opt_float(payload.get("observed_at")),
                            details=details,
                        )
                        adm_score = _opt_float(payload.get("admission_score"))
                        adm = tx.consolidate(
                            access,
                            point_id,
                            draft,
                            admission_score=1.0 if adm_score is None else adm_score,
                            now=now_val,
                        )
                        result["admission"] = {
                            "status": adm.status,
                            "accepted": adm.memory_id is not None,
                            "memory_id": adm.memory_id,
                            "version": adm.version,
                            "pending_details": list(adm.pending_details),
                        }
                return result

            if path == "/api/search":
                res = self.service.search(
                    access,
                    str(payload.get("query") or ""),
                    limit=_require_int(payload.get("limit", 10), "limit"),
                    now=now_val,
                )
                return {
                    "ok": True,
                    "hits": [_hit_to_dict(h) for h in res.hits],
                    "point_ids": list(res.point_ids),
                    "constraints": [_hit_to_dict(c) for c in res.constraints],
                }

            if path == "/api/get-memory":
                hit = self.service.get_memory(access, str(payload["memory_id"]), now=now_val)
                return {"ok": True, "hit": _hit_to_dict(hit) if hit else None}

            if path == "/api/catalog":
                mid = str(payload["memory_id"])
                ver = _require_int(payload["version"], "version")
                max_depth = _require_int(payload.get("max_depth", 10), "max_depth")
                q_str = str(payload.get("query") or "")
                cat_res = self.service.field_catalog(
                    access, q_str, mid, ver, max_depth=max_depth, now=now_val
                )
                perm_res = self.service.permanent_field_catalog(
                    access, mid, max_depth=max_depth, now=now_val
                )
                token_out: str | None = None
                ticket_keys: list[str] = []
                if cat_res is not None:
                    _cat_search, token_out = cat_res
                    t_obj: Ticket | None = getattr(self.service, "_tickets", {}).get(token_out)
                    if t_obj is not None:
                        ticket_keys = sorted(t_obj.keys)
                perm_fields = (
                    [{"key": k, "label": lbl, "depth": d} for k, lbl, d in perm_res[1]]
                    if perm_res is not None
                    else []
                )
                return {
                    "ok": True,
                    "token": token_out,
                    "ticket_keys": ticket_keys,
                    "permanent_version": perm_res[0] if perm_res is not None else None,
                    "permanent_fields": perm_fields,
                    "ttl_seconds": 5.0,
                    "issued_epoch_ms": int(time.time() * 1000),
                    "in_process_tickets": len(getattr(self.service, "_tickets", {})),
                }

            if path == "/api/open-details":
                token = str(payload["token"])
                keys = [str(k) for k in (payload.get("keys") or [])]
                values = self.service.open_details(access, token, keys, now=now_val)
                return {
                    "ok": True,
                    "redeemed": values is not None,
                    "values": values,
                    "in_process_tickets": len(getattr(self.service, "_tickets", {})),
                }

            if path == "/api/read-permanent":
                mid = str(payload["memory_id"])
                ver = _require_int(payload["version"], "version")
                keys = [str(k) for k in (payload.get("keys") or [])]
                p_depth = _require_int(payload.get("max_depth", 10), "max_depth")
                values = self.service.read_permanent_details(
                    access, mid, ver, keys, max_depth=p_depth, now=now_val
                )
                return {"ok": True, "values": values}

            if path == "/api/confirm":
                if self.read_only:
                    raise PermissionError("server is read-only")
                mid = str(payload["memory_id"])
                ver = _require_int(payload["version"], "version")
                keys_raw = payload.get("keys")
                field_keys = tuple(str(k) for k in keys_raw) if keys_raw else ()
                include_summary = bool(payload.get("include_summary", True))
                new_ver = self.service.confirm_memory(
                    access,
                    mid,
                    ver,
                    include_summary=include_summary,
                    field_keys=field_keys,
                    now=now_val,
                )
                return {"ok": True, "confirmed": new_ver is not None, "version": new_ver}

            if path == "/api/append-details":
                if self.read_only:
                    raise PermissionError("server is read-only")
                mid = str(payload["memory_id"])
                ver = _require_int(payload["version"], "version")
                details = _parse_details(payload.get("details"))
                new_ver = self.service.append_details(access, mid, ver, details, now=now_val)
                return {"ok": True, "updated": new_ver is not None, "version": new_ver}

            if path == "/api/classify-details":
                mid = str(payload["memory_id"])
                ver = _require_int(payload["version"], "version")
                details = _parse_details(payload.get("details"))
                cls_res = self.service.classify_details(access, mid, ver, details, now=now_val)
                return {"ok": True, "classification": cls_res}

            if path == "/api/correct-detail":
                if self.read_only:
                    raise PermissionError("server is read-only")
                mid = str(payload["memory_id"])
                ver = _require_int(payload["version"], "version")
                new_ver = self.service.correct_detail(
                    access,
                    mid,
                    ver,
                    str(payload["key"]),
                    str(payload["value"]),
                    now=now_val,
                )
                return {"ok": True, "updated": new_ver is not None, "version": new_ver}

            if path == "/api/correct-summary":
                if self.read_only:
                    raise PermissionError("server is read-only")
                mid = str(payload["memory_id"])
                ver = _require_int(payload["version"], "version")
                obs = _opt_float(payload.get("observed_at"))
                new_ver = self.service.correct_summary(
                    access,
                    mid,
                    ver,
                    str(payload["summary"]),
                    observed_at=obs,
                    now=now_val,
                )
                return {
                    "ok": True,
                    "updated": new_ver is not None,
                    "version": new_ver,
                    "observed_preserved": obs is None and new_ver is not None,
                }

            if path == "/api/attest":
                if self.read_only:
                    raise PermissionError("server is read-only")
                mid = str(payload["memory_id"])
                ver = _require_int(payload["version"], "version")
                ev_key = str(payload.get("evidence_key") or payload.get("evidence") or "evidence")
                obs_at = _opt_float(payload.get("observed_at"))
                ok = self.service.attest(
                    access,
                    mid,
                    ver,
                    evidence_key=ev_key,
                    observed_at=now_val if obs_at is None else obs_at,
                    now=now_val,
                )
                return {"ok": True, "attested": ok}

            if path == "/api/adopt":
                if self.read_only:
                    raise PermissionError("server is read-only")
                mid = str(payload["memory_id"])
                ver = _require_int(payload["version"], "version")
                ok = self.service.record_adoption(
                    access, mid, ver, _require_int(payload["point_id"], "point_id"), now=now_val
                )
                return {"ok": True, "adopted": ok}

            if path == "/api/forget":
                if self.read_only:
                    raise PermissionError("server is read-only")
                mid = str(payload["memory_id"])
                erase = bool(payload.get("erase_text", False))
                ok = self.service.forget_memory(access, mid, now=now_val, erase_text=erase)
                return {"ok": True, "forgotten": ok, "erase_text": erase}

            if path == "/api/erase-point":
                if self.read_only:
                    raise PermissionError("server is read-only")
                ok = self.service.erase_point_text(access, _require_int(payload["point_id"], "point_id"), now=now_val)
                return {"ok": True, "erased": ok}

            if path == "/api/audit":
                mid_opt = _opt_str(payload.get("memory_id"))
                pid_raw = payload.get("point_id")
                pid_opt = _require_int(pid_raw, "point_id") if pid_raw not in (None, "") else None
                if mid_opt is None and pid_opt is None:
                    raise ValueError("audit requires memory_id or point_id")
                db = _audit_connect(self.db_path)
                try:
                    out: dict[str, Any] = {"ok": True, "raw_owner_audit": True, "owner": access.owner}
                    if mid_opt is not None:
                        out["memory"] = _audit_memory(db, access, mid_opt)
                    if pid_opt is not None:
                        out["point"] = _audit_point(db, access, pid_opt)
                    return out
                finally:
                    db.close()

            if path == "/api/batch/export":
                export_keys = tuple(str(k) for k in (payload.get("field_keys") or []))
                mid_single = _opt_str(payload.get("memory_id"))
                rows = export_memories(
                    self.service,
                    access,
                    memory_ids=[mid_single] if mid_single else None,
                    query=_opt_str(payload.get("query")),
                    all_owner=bool(payload.get("all_owner", True)),
                    field_keys=export_keys,
                    include_details=bool(payload.get("include_details", True)),
                    now=now_val,
                )
                jsonl_text = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows)
                return {"ok": True, "count": len(rows), "rows": rows, "jsonl": jsonl_text}

            if path == "/api/batch/import":
                jsonl_src = payload.get("jsonl")
                if not isinstance(jsonl_src, str):
                    raise ValueError("jsonl must be a string")
                for key in ("continue_on_error", "atomic", "dry_run"):
                    if key in payload and not isinstance(payload[key], bool):
                        raise ValueError(f"{key} must be a boolean")
                atomic = payload.get("atomic", False)
                dry_run = payload.get("dry_run", False)
                if self.read_only and dry_run is False:
                    raise PermissionError("server is read-only")
                results = import_jsonl(
                    self.service, access, io.StringIO(jsonl_src), now=now_val,
                    stop_on_error=not payload.get("continue_on_error", False),
                    atomic=atomic, dry_run=dry_run,
                )
                return {"ok": True, **import_report(results, atomic=atomic, dry_run=dry_run)}

            if path == "/api/graph/link":
                if self.read_only:
                    raise PermissionError("server is read-only")
                result = self.graph.link(
                    access,
                    str(payload["src_id"]),
                    str(payload["dst_id"]),
                    str(payload["relation"]),
                    weight=payload.get("weight", 1.0),
                    note="" if payload.get("note") is None else str(payload.get("note")),
                    now=now_val,
                )
                return {"ok": True, "dropped_permissions": dropped, **result}

            if path == "/api/graph/unlink":
                if self.read_only:
                    raise PermissionError("server is read-only")
                relation = payload.get("relation")
                result = self.graph.unlink(
                    access,
                    str(payload["src_id"]),
                    str(payload["dst_id"]),
                    relation=None if relation in (None, "") else str(relation),
                )
                return {"ok": True, "dropped_permissions": dropped, **result}

            if path == "/api/snapshots/create":
                return self.create_snapshot_bundle(payload)
            if path == "/api/snapshots/verify":
                return self.verify_snapshot_bundle(payload)

            if path == "/api/policy/check":
                blocked = sorted(
                    key for key in payload
                    if key in {
                        "owner", "permissions", "db", "access", "path",
                        "file", "input", "filename", "filepath", "policy_file",
                    }
                )
                if blocked:
                    raise ValueError(
                        "policy check cannot override server Access or accept file paths: "
                        + ", ".join(blocked)
                    )
                raw_policy = payload.get("policy")
                if raw_policy is not None and not isinstance(raw_policy, dict):
                    raise ValueError("policy must be a JSON object")
                now_override = _opt_float(payload.get("now"))
                at = self.current_now if now_override is None else now_override
                report = evaluate_policy(
                    self.service,
                    access,
                    policy=raw_policy,
                    now=at,
                )
                payload_out = report.to_dict()
                json.dumps(payload_out, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **payload_out}

            if path == "/api/policy/scan":
                blocked = sorted(
                    key for key in payload
                    if key in {
                        "owner", "permissions", "db", "access", "path",
                        "file", "input", "filename", "filepath",
                    }
                )
                if blocked:
                    raise ValueError(
                        "policy scan cannot override server Access or accept file paths: "
                        + ", ".join(blocked)
                    )
                text = payload.get("text")
                if not isinstance(text, str):
                    raise ValueError("text must be a string")
                custom_rules = payload.get("custom_rules")
                scanned = scan_payload(text, custom_rules)
                json.dumps(scanned, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **scanned}

            if path == "/api/handoff/export":
                blocked = sorted(
                    key for key in payload
                    if key in {
                        "owner", "permissions", "db", "access", "path",
                        "file", "input", "filename", "filepath", "output",
                    }
                )
                if blocked:
                    raise ValueError(
                        "handoff export cannot override server Access or accept file paths: "
                        + ", ".join(blocked)
                    )
                query = payload.get("query", "")
                if query is None:
                    query = ""
                if not isinstance(query, str):
                    raise ValueError("query must be a string")
                scopes = payload.get("scopes", payload.get("scope"))
                budget_raw = payload.get("budget_tokens", 4000)
                if isinstance(budget_raw, bool) or not isinstance(budget_raw, int):
                    raise ValueError("budget_tokens must be an integer")
                title = payload.get("title")
                if title is not None and not isinstance(title, str):
                    raise ValueError("title must be a string")
                if "redact_secrets" in payload and not isinstance(payload["redact_secrets"], bool):
                    raise ValueError("redact_secrets must be a boolean")
                now_override = _opt_float(payload.get("now"))
                at = self.current_now if now_override is None else now_override
                packet = create_handoff_packet(
                    self.service,
                    access,
                    query=query,
                    scopes=scopes,
                    budget_tokens=int(budget_raw),
                    title=title,
                    redact_secrets=bool(payload.get("redact_secrets", True)),
                    now=at,
                )
                json.dumps(packet, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **packet}

            if path == "/api/handoff/verify":
                blocked = sorted(
                    key for key in payload
                    if key in {
                        "owner", "permissions", "db", "access", "path",
                        "file", "input", "filename", "filepath",
                    }
                )
                if blocked:
                    raise ValueError(
                        "handoff verify accepts an inline packet only: "
                        + ", ".join(blocked)
                    )
                packet_obj = payload.get("packet")
                if not isinstance(packet_obj, dict):
                    raise ValueError("packet must be an inline JSON object")
                verified = verify_handoff_packet(packet_obj)
                body = verified.to_dict()
                json.dumps(body, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **body}

            if path == "/api/handoff/import":
                blocked = sorted(
                    key for key in payload
                    if key in {
                        "owner", "permissions", "db", "access", "path",
                        "file", "input", "filename", "filepath",
                    }
                )
                if blocked:
                    raise ValueError(
                        "handoff import accepts an inline packet only: "
                        + ", ".join(blocked)
                    )
                packet_obj = payload.get("packet")
                if not isinstance(packet_obj, dict):
                    raise ValueError("packet must be an inline JSON object")
                if "dry_run" in payload and not isinstance(payload["dry_run"], bool):
                    raise ValueError("dry_run must be a boolean")
                dry_run = payload.get("dry_run", True)
                if "redact_on_import" in payload and not isinstance(
                    payload["redact_on_import"], bool
                ):
                    raise ValueError("redact_on_import must be a boolean")
                if "recreate_links" in payload and not isinstance(
                    payload["recreate_links"], bool
                ):
                    raise ValueError("recreate_links must be a boolean")
                scope = payload.get("scope")
                if scope is not None and not isinstance(scope, str):
                    raise ValueError("scope must be a string")
                if dry_run is False:
                    if self.read_only:
                        raise PermissionError("server is read-only")
                    if "memory:write" not in access.permissions:
                        raise PermissionError("memory:write is required")
                    if "conversation:write" not in access.permissions:
                        raise PermissionError("conversation:write is required")
                now_override = _opt_float(payload.get("now"))
                at = self.current_now if now_override is None else now_override
                imported = import_handoff_packet(
                    self.service,
                    access,
                    packet_obj,
                    scope=scope,
                    dry_run=bool(dry_run),
                    redact_on_import=bool(payload.get("redact_on_import", True)),
                    recreate_links=bool(payload.get("recreate_links", True)),
                    now=at,
                    surface="web",
                    actor=access.session,
                )
                payload_out = imported.to_dict()
                json.dumps(payload_out, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **payload_out}

            if path == "/api/ingest":
                blocked = sorted(
                    key for key in payload
                    if key in {
                        "owner", "permissions", "db", "access", "path",
                        "file", "input", "filename", "filepath",
                    }
                )
                if blocked:
                    raise ValueError(
                        "ingest cannot override server Access or accept file paths: "
                        + ", ".join(blocked)
                    )
                content = payload.get("content")
                if not isinstance(content, str):
                    raise ValueError("content must be a string")
                fmt = payload.get("format", "markdown")
                if not isinstance(fmt, str):
                    raise ValueError("format must be markdown or jsonl")
                if "dry_run" in payload and not isinstance(payload["dry_run"], bool):
                    raise ValueError("dry_run must be a boolean")
                dry_run = payload.get("dry_run", True)
                if self.read_only and dry_run is False:
                    raise PermissionError("server is read-only")
                scope = payload.get("scope")
                if scope is not None and not isinstance(scope, str):
                    raise ValueError("scope must be a string")
                max_bytes_raw = payload.get("max_bytes", DEFAULT_MAX_BYTES)
                if isinstance(max_bytes_raw, bool) or not isinstance(max_bytes_raw, int):
                    raise ValueError("max_bytes must be an integer")
                now_override = _opt_float(payload.get("now"))
                at = self.current_now if now_override is None else now_override
                ingested = ingest_text(
                    self.service,
                    access,
                    content,
                    format=fmt,
                    scope=scope,
                    dry_run=bool(dry_run),
                    max_bytes=int(max_bytes_raw),
                    now=at,
                    surface="web",
                    actor=access.session,
                )
                payload_out = ingested.to_dict()
                json.dumps(payload_out, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **payload_out}

            if path == "/api/staging/propose":
                if self.read_only:
                    raise PermissionError("server is read-only")
                blocked = sorted(
                    key for key in payload
                    if key in {
                        "owner", "permissions", "db", "access", "path",
                        "file", "input", "filename", "filepath",
                    }
                )
                if blocked:
                    raise ValueError(
                        "staging propose cannot override server Access or accept file paths: "
                        + ", ".join(blocked)
                    )
                action = payload.get("action")
                if not isinstance(action, str):
                    raise ValueError("action must be a string")
                raw_payload = payload.get("payload")
                if raw_payload is None:
                    raw_payload = {
                        key: payload[key]
                        for key in (
                            "kind", "summary", "scope", "confidence", "ttl",
                            "expires_at", "confirmed", "fact_key", "memory_id",
                            "new_summary", "source_id", "target_id", "relation",
                            "note", "weight",
                        )
                        if key in payload
                    }
                if not isinstance(raw_payload, dict):
                    raise ValueError("payload must be a JSON object")
                now_override = _opt_float(payload.get("now"))
                at = self.current_now if now_override is None else now_override
                proposed = propose_change(
                    self.service,
                    access,
                    action,
                    raw_payload,
                    proposer="" if payload.get("proposer") is None else str(payload.get("proposer")),
                    source_ref="" if payload.get("source_ref") is None else str(payload.get("source_ref")),
                    rationale="" if payload.get("rationale") is None else str(payload.get("rationale")),
                    now=at,
                    surface="web",
                    actor=access.session,
                )
                json.dumps(proposed, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **proposed}

            if path == "/api/staging/review":
                blocked = sorted(
                    key for key in payload
                    if key in {
                        "owner", "permissions", "db", "access", "path",
                        "file", "input", "filename", "filepath",
                    }
                )
                if blocked:
                    raise ValueError(
                        "staging review cannot override server Access or accept file paths: "
                        + ", ".join(blocked)
                    )
                if "dry_run" in payload and not isinstance(payload["dry_run"], bool):
                    raise ValueError("dry_run must be a boolean")
                if "allow_secrets" in payload and not isinstance(payload["allow_secrets"], bool):
                    raise ValueError("allow_secrets must be a boolean")
                dry_run = payload.get("dry_run", True)
                if self.read_only and dry_run is False:
                    raise PermissionError("server is read-only")
                decision = payload.get("decision")
                if not isinstance(decision, str):
                    raise ValueError("decision must be approve or reject")
                now_override = _opt_float(payload.get("now"))
                at = self.current_now if now_override is None else now_override
                note = "" if payload.get("reviewer_note") is None else str(payload.get("reviewer_note"))
                ids: list[str] = []
                if payload.get("proposal_id") not in (None, ""):
                    ids.append(str(payload.get("proposal_id")))
                raw_ids = payload.get("proposal_ids")
                if raw_ids is not None:
                    if not isinstance(raw_ids, list):
                        raise ValueError("proposal_ids must be a list of strings")
                    ids.extend(str(item) for item in raw_ids)
                ids = list(dict.fromkeys(ids))
                if not ids:
                    raise ValueError("review requires proposal_id or proposal_ids")
                try:
                    if len(ids) == 1 and raw_ids is None:
                        reviewed = review_proposal(
                            self.service,
                            access,
                            ids[0],
                            decision,
                            dry_run=bool(dry_run),
                            allow_secrets=bool(payload.get("allow_secrets", False)),
                            reviewer_note=note,
                            now=at,
                            surface="web",
                            actor=access.session,
                        )
                    else:
                        reviewed = batch_review_proposals(
                            self.service,
                            access,
                            ids,
                            decision,
                            dry_run=bool(dry_run),
                            allow_secrets=bool(payload.get("allow_secrets", False)),
                            reviewer_note=note,
                            now=at,
                            surface="web",
                            actor=access.session,
                        )
                except StagingError as exc:
                    raise ValueError(str(exc)) from exc
                json.dumps(reviewed, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **reviewed}

            if path == "/api/consolidate/apply":
                blocked = sorted(
                    key for key in payload
                    if key in {"owner", "permissions", "db", "access", "path"}
                )
                if blocked:
                    raise ValueError(
                        "consolidate apply cannot override server Access: " + ", ".join(blocked)
                    )
                for key in ("dry_run", "link_supersedes", "forget_duplicates"):
                    if key in payload and not isinstance(payload[key], bool):
                        raise ValueError(f"{key} must be a boolean")
                dry_run = payload.get("dry_run", True)
                if self.read_only and dry_run is False:
                    raise PermissionError("server is read-only")
                link_supersedes = payload.get("link_supersedes", True)
                forget_duplicates = payload.get("forget_duplicates", False)
                threshold = payload.get("threshold", payload.get("similarity_threshold", 0.75))
                threshold_val = _require_float(threshold, "threshold")
                limit_raw = payload.get("limit", 50)
                if isinstance(limit_raw, bool) or not isinstance(limit_raw, int):
                    raise ValueError("limit must be an integer")
                now_override = _opt_float(payload.get("now"))
                at = self.current_now if now_override is None else now_override
                result = self.consolidate.apply_consolidation(
                    access,
                    dry_run=bool(dry_run),
                    link_supersedes=bool(link_supersedes),
                    forget_duplicates=bool(forget_duplicates),
                    similarity_threshold=threshold_val,
                    now=at,
                    limit=int(limit_raw),
                    surface="web",
                    actor=access.session,
                )
                return {"ok": True, "dropped_permissions": dropped, **result}

            if path == "/api/watches":
                if self.read_only:
                    raise PermissionError("server is read-only")
                self._watch_block_overrides(payload, label="watches add")
                access, dropped = self.resolve_access(payload)
                name = payload.get("name")
                rule_type = payload.get("rule_type")
                if not isinstance(name, str):
                    raise ValueError("name must be a string")
                if not isinstance(rule_type, str):
                    raise ValueError("rule_type must be a string")
                raw_params = payload.get("params")
                if raw_params is None:
                    raw_params = {
                        key: payload[key]
                        for key in (
                            "query", "min_hits", "kind", "min_confidence",
                            "within_seconds", "min_count", "max_ratio",
                        )
                        if key in payload
                    }
                if not isinstance(raw_params, dict):
                    raise ValueError("params must be a JSON object")
                if "enabled" in payload and not isinstance(payload["enabled"], bool):
                    raise ValueError("enabled must be a boolean")
                now_override = _opt_float(payload.get("now"))
                at = self.current_now if now_override is None else now_override
                stored = add_watch(
                    self.service,
                    access,
                    name,
                    rule_type,
                    raw_params,
                    severity="warning" if payload.get("severity") in (None, "") else str(payload.get("severity")),
                    enabled=True if "enabled" not in payload else bool(payload.get("enabled")),
                    now=at,
                    surface="web",
                    actor=access.session,
                )
                json.dumps(stored, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **stored}

            if path == "/api/watches/remove":
                return self.dispatch_watches_remove(payload)

            if path == "/api/watches/evaluate":
                self._watch_block_overrides(payload, label="watches evaluate")
                access, dropped = self.resolve_access(payload)
                now_override = _opt_float(payload.get("now"))
                at = self.current_now if now_override is None else now_override
                if "only_triggered" in payload and not isinstance(payload["only_triggered"], bool):
                    raise ValueError("only_triggered must be a boolean")
                rules = payload.get("rules")
                if rules is not None and not isinstance(rules, list):
                    raise ValueError("rules must be a list")
                watch_report = evaluate_watches(
                    self.service,
                    access,
                    now=at,
                    rules=rules,
                    only_triggered=bool(payload.get("only_triggered", False)),
                )
                json.dumps(watch_report, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **watch_report}

            raise KeyError(f"Unknown endpoint: {path}")

    def list_snapshots(self) -> dict[str, Any]:
        with self._lock:
            items = list_snapshot_bundles(self.snapshots_dir)
            return {"ok": True, "count": len(items), "snapshots": items}

    def create_snapshot_bundle(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self.read_only:
                raise PermissionError("server is read-only")
            blocked = sorted(
                key for key in payload if key in {"owner", "permissions", "db", "access", "path", "out"}
            )
            if blocked:
                raise ValueError(
                    "snapshot create cannot override server paths or Access: " + ", ".join(blocked)
                )
            label = payload.get("label", "")
            if label is None:
                label = ""
            if not isinstance(label, str):
                raise ValueError("label must be a string")
            now_val = self._resolve_now(payload)
            self.snapshots_dir.mkdir(parents=True, exist_ok=True)
            if self.snapshots_dir.is_symlink():
                raise SnapshotError("snapshots directory must not be a symlink")
            stamp_name = f"snapshot-{int(now_val)}.tar.gz"
            candidate = resolve_bundle_in_dir(self.snapshots_dir, stamp_name)
            suffix = 1
            while os.path.lexists(candidate):
                stamp_name = f"snapshot-{int(now_val)}-{suffix}.tar.gz"
                candidate = resolve_bundle_in_dir(self.snapshots_dir, stamp_name)
                suffix += 1
            manifest = create_snapshot(
                self.db_path,
                candidate,
                label=label,
                include_doctor=True,
                now=now_val,
            )
            verified = verify_snapshot(candidate)
            access, _dropped = self.resolve_access(payload)
            record_surface_event(
                self.db_path,
                access,
                "snapshot_create",
                actor=access.session,
                surface="web",
                target_id=candidate.name,
                outcome="ok",
                now=now_val,
            )
            return {
                "ok": True,
                "name": candidate.name,
                "manifest": manifest.to_dict(),
                "verified": verified.ok,
            }

    def verify_snapshot_bundle(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            blocked = sorted(
                key for key in payload if key in {"owner", "permissions", "db", "access", "path"}
            )
            if blocked:
                raise ValueError(
                    "snapshot verify cannot override server paths or Access: " + ", ".join(blocked)
                )
            name = payload.get("bundle") or payload.get("name")
            target = resolve_bundle_in_dir(self.snapshots_dir, name)
            if not target.is_file() or target.is_symlink():
                raise SnapshotError("snapshot bundle not found")
            result = verify_snapshot(target)
            return {"ok": result.ok, "name": target.name, "verification": result.to_dict()}

    def dispatch_audit_get(self, path: str, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated owner-scoped audit queries. Never accepts a client owner."""
        with self._lock:
            blocked = sorted(key for key in query if key in {"owner", "permissions", "db", "access"})
            if blocked:
                raise ValueError(
                    "audit queries cannot override server Access: " + ", ".join(blocked)
                )
            sess = query.get("session", [None])[0]
            proj = query.get("project", ["__default__"])[0]
            payload: dict[str, Any] = {}
            if sess:
                payload["session"] = sess
            if proj != "__default__":
                payload["project"] = None if proj in (None, "") else proj
            access, dropped = self.resolve_access(payload)

            def _query_float(name: str) -> float | None:
                values = query.get(name) or []
                raw = values[0] if values else ""
                if raw in (None, ""):
                    return None
                value = float(raw)
                if not math.isfinite(value):
                    raise ValueError(f"query parameter {name!r} must be a finite number")
                return value

            def _query_text(name: str) -> str | None:
                values = query.get(name) or []
                raw = values[0] if values else ""
                return None if raw in (None, "") else raw

            since = _query_float("since")
            until = _query_float("until")
            if path == "/api/audit/events":
                limit_raw = (query.get("limit") or ["100"])[0]
                action = _query_text("action")
                surface = _query_text("surface")
                outcome = _query_text("outcome")
                events = self.audit.query(
                    access,
                    action=action,
                    surface=surface,
                    outcome=outcome,
                    since=since,
                    until=until,
                    limit=int(limit_raw),
                )
                return {
                    "ok": True,
                    "dropped_permissions": dropped,
                    "owner": access.owner,
                    "count": len(events),
                    "events": [event.to_dict() for event in events],
                }
            if path == "/api/audit/verify":
                report = self.audit.verify_chain()
                return {"ok": report.ok, "verification": report.to_dict()}
            if path == "/api/audit/export":
                bundle = self.audit.export_bundle(
                    access,
                    since=since,
                    until=until,
                    include_verification=True,
                    now=self.current_now,
                )
                jsonl = self.audit.export_jsonl(
                    access,
                    since=since,
                    until=until,
                    include_verification=True,
                    now=self.current_now,
                )
                return {"ok": True, "dropped_permissions": dropped, "bundle": bundle, "jsonl": jsonl}
            raise KeyError(f"Unknown endpoint: {path}")

    def record_web_audit(
        self,
        path: str,
        payload: dict[str, Any],
        result: dict[str, Any] | None,
        *,
        outcome: str,
    ) -> None:
        if self.read_only:
            return
        action = _WEB_MUTATING_ACTIONS.get(path)
        if action is None:
            return
        try:
            access, _dropped = self.resolve_access(payload)
        except (ValueError, TypeError):
            return
        target = ""
        for key in ("memory_id", "src_id", "point_id"):
            if payload.get(key) not in (None, ""):
                target = str(payload.get(key))
                break
        if not target and isinstance(result, dict):
            admission = result.get("admission")
            if isinstance(admission, dict) and admission.get("memory_id"):
                target = str(admission["memory_id"])
            elif result.get("memory_id"):
                target = str(result["memory_id"])
            elif result.get("point_id") is not None:
                target = str(result["point_id"])
        detail: dict[str, Any] = {}
        if path == "/api/forget":
            detail["erase_text"] = bool(payload.get("erase_text", False))
            if isinstance(result, dict) and "forgotten" in result:
                detail["forgotten"] = bool(result["forgotten"])
        if path == "/api/decay":
            detail["dry_run"] = bool(payload.get("dry_run", False))
            if isinstance(result, dict) and "action_count" in result:
                detail["action_count"] = int(result["action_count"])
        if path == "/api/batch/import":
            detail["dry_run"] = bool(payload.get("dry_run", False))
        if path in {"/api/graph/link", "/api/graph/unlink"}:
            relation = payload.get("relation")
            if isinstance(relation, str) and relation:
                detail["relation"] = relation
            if isinstance(result, dict) and "removed" in result:
                detail["removed"] = int(result["removed"])
            if isinstance(result, dict) and "created" in result:
                detail["created"] = bool(result["created"])
        if path == "/api/record" and isinstance(result, dict):
            admission = result.get("admission")
            if isinstance(admission, dict) and isinstance(admission.get("status"), str):
                detail["status"] = str(admission["status"])[:64]
        if outcome != "ok":
            detail["reason_code"] = outcome
            detail["denied"] = outcome == "denied"
        record_surface_event(
            self.db_path,
            access,
            action,
            actor=access.session,
            surface="web",
            target_id=target,
            outcome=outcome,
            detail=detail,
            now=self.current_now,
        )

    def dispatch_search_get(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only L1/L2 search for native clients. Query clocks never mutate current_now."""
        with self._lock:
            extra = sorted(
                key for key in query if key not in {"query", "q", "limit", "session", "project", "now"}
            )
            if extra:
                raise ValueError(
                    "search does not accept client-supplied owner, permissions, or unknown parameters"
                )
            sess = query.get("session", [None])[0]
            proj = query.get("project", ["__default__"])[0]
            now_q = query.get("now", [None])[0]
            now_val = float(now_q) if now_q not in (None, "") else None
            if now_val is not None and not math.isfinite(now_val):
                raise ValueError("query parameter 'now' must be a finite number")
            payload: dict[str, Any] = {}
            if sess:
                payload["session"] = sess
            if proj != "__default__":
                payload["project"] = None if proj in (None, "") else proj
            access, dropped = self.resolve_access(payload)
            query_text = (query.get("query") or query.get("q") or [""])[0]
            limit = _require_int((query.get("limit") or ["10"])[0], "limit")
            at = self.current_now if now_val is None else now_val
            res = self.service.search(access, str(query_text or ""), limit=limit, now=at)
            return {
                "ok": True,
                "dropped_permissions": dropped,
                "hits": [_hit_to_dict(h) for h in res.hits],
                "point_ids": list(res.point_ids),
                "constraints": [_hit_to_dict(c) for c in res.constraints],
            }

    def dispatch_graph_get(self, path: str, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only graph queries. Query clocks never mutate current_now."""
        with self._lock:
            sess = query.get("session", [None])[0]
            proj = query.get("project", ["__default__"])[0]
            now_q = query.get("now", [None])[0]
            now_val = float(now_q) if now_q not in (None, "") else None
            if now_val is not None and not math.isfinite(now_val):
                raise ValueError("query parameter 'now' must be a finite number")
            payload: dict[str, Any] = {}
            if sess:
                payload["session"] = sess
            if proj != "__default__":
                payload["project"] = None if proj in (None, "") else proj
            access, dropped = self.resolve_access(payload)
            at = self.current_now if now_val is None else now_val
            if path == "/api/graph/neighbors":
                memory_id = (query.get("memory_id") or [""])[0]
                direction = (query.get("direction") or ["both"])[0]
                relation_raw = (query.get("relation") or [""])[0]
                limit_raw = (query.get("limit") or ["20"])[0]
                result = self.graph.neighbors(
                    access,
                    memory_id,
                    direction=direction,
                    relation=None if relation_raw == "" else relation_raw,
                    limit=int(limit_raw),
                    now=at,
                )
                return {"ok": True, "dropped_permissions": dropped, **result}
            if path == "/api/graph/recall":
                query_text = (query.get("query") or query.get("q") or [""])[0]
                limit_raw = (query.get("limit") or ["10"])[0]
                hops_raw = (query.get("hops") or ["1"])[0]
                per_seed_raw = (query.get("max_neighbors_per_seed") or ["5"])[0]
                decay_raw = (query.get("decay_factor") or ["0.6"])[0]
                relation_raw = (query.get("relation") or [""])[0]
                decay = float(decay_raw)
                if not math.isfinite(decay):
                    raise ValueError("decay_factor must be a finite number")
                result = self.graph.graph_recall(
                    access,
                    query_text,
                    limit=int(limit_raw),
                    hops=int(hops_raw),
                    max_neighbors_per_seed=int(per_seed_raw),
                    decay_factor=decay,
                    relation=None if relation_raw == "" else relation_raw,
                    now=at,
                )
                return {"ok": True, "dropped_permissions": dropped, **result}
            raise KeyError(f"Unknown endpoint: {path}")

    def dispatch_consolidate_get(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only consolidation plan. Query clocks never mutate current_now."""
        with self._lock:
            sess = query.get("session", [None])[0]
            proj = query.get("project", ["__default__"])[0]
            now_q = query.get("now", [None])[0]
            now_val = float(now_q) if now_q not in (None, "") else None
            if now_val is not None and not math.isfinite(now_val):
                raise ValueError("query parameter 'now' must be a finite number")
            payload: dict[str, Any] = {}
            if sess:
                payload["session"] = sess
            if proj != "__default__":
                payload["project"] = None if proj in (None, "") else proj
            extra = sorted(
                key for key in query
                if key not in {"session", "project", "now", "threshold", "limit"}
            )
            if extra:
                raise ValueError(
                    "consolidate plan does not accept client-supplied owner or permissions"
                )
            access, dropped = self.resolve_access(payload)
            at = self.current_now if now_val is None else now_val
            threshold_raw = (query.get("threshold") or ["0.75"])[0]
            limit_raw = (query.get("limit") or ["50"])[0]
            threshold = float(threshold_raw)
            if not math.isfinite(threshold):
                raise ValueError("threshold must be a finite number")
            plan = self.consolidate.plan_consolidation(
                access,
                similarity_threshold=threshold,
                now=at,
                limit=int(limit_raw),
            )
            return {"ok": True, "dropped_permissions": dropped, **plan.to_dict()}

    def dispatch_export_markdown(
        self, query: dict[str, list[str]]
    ) -> tuple[Any, bool]:
        """Authenticated read-only L1 Markdown export. Query clocks never mutate current_now."""
        with self._lock:
            extra = sorted(
                key for key in query
                if key not in {"session", "project", "now", "limit", "json"}
            )
            if extra:
                raise ValueError(
                    "export markdown does not accept client-supplied owner, permissions, or paths"
                )
            sess = query.get("session", [None])[0]
            proj = query.get("project", ["__default__"])[0]
            now_q = query.get("now", [None])[0]
            now_val = float(now_q) if now_q not in (None, "") else None
            if now_val is not None and not math.isfinite(now_val):
                raise ValueError("query parameter 'now' must be a finite number")
            payload: dict[str, Any] = {}
            if sess:
                payload["session"] = sess
            if proj != "__default__":
                payload["project"] = None if proj in (None, "") else proj
            access, dropped = self.resolve_access(payload)
            at = self.current_now if now_val is None else now_val
            limit_raw = (query.get("limit") or ["200"])[0]
            if not str(limit_raw).isdigit():
                raise ValueError("limit must be an integer")
            exported = export_markdown(
                self.service,
                access,
                limit=int(limit_raw),
                now=at,
            )
            want_json = (query.get("json") or ["0"])[0] in {"1", "true"}
            if want_json:
                body = exported.to_dict()
                json.dumps(body, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, **body}, True
            return exported, False

    def _timeline_query_access(
        self,
        query: dict[str, list[str]],
        *,
        allowed: set[str],
        label: str,
    ) -> tuple[Access, list[str], float, float | None, float | None]:
        extra = sorted(key for key in query if key not in allowed)
        if extra:
            raise ValueError(
                f"{label} does not accept client-supplied owner, permissions, or unknown parameters"
            )
        sess = query.get("session", [None])[0]
        proj = query.get("project", ["__default__"])[0]
        now_q = query.get("now", [None])[0]
        now_val = float(now_q) if now_q not in (None, "") else None
        if now_val is not None and not math.isfinite(now_val):
            raise ValueError("query parameter 'now' must be a finite number")
        since_q = query.get("since", [None])[0]
        until_q = query.get("until", [None])[0]
        since_val = float(since_q) if since_q not in (None, "") else None
        until_val = float(until_q) if until_q not in (None, "") else None
        if since_val is not None and not math.isfinite(since_val):
            raise ValueError("query parameter 'since' must be a finite number")
        if until_val is not None and not math.isfinite(until_val):
            raise ValueError("query parameter 'until' must be a finite number")
        payload: dict[str, Any] = {}
        if sess:
            payload["session"] = sess
        if proj != "__default__":
            payload["project"] = None if proj in (None, "") else proj
        access, dropped = self.resolve_access(payload)
        at = self.current_now if now_val is None else now_val
        return access, dropped, at, since_val, until_val

    def _explain_query_first(self, query: dict[str, list[str]], *names: str) -> str | None:
        for name in names:
            values = query.get(name)
            if values:
                return values[0]
        return None

    def _explain_query_bool(self, query: dict[str, list[str]], name: str, default: bool) -> bool:
        raw = query.get(name, [None])[0]
        if raw in (None, ""):
            return default
        if raw in {"1", "true", "True"}:
            return True
        if raw in {"0", "false", "False"}:
            return False
        raise ValueError(f"query parameter '{name}' must be a boolean")

    def _explain_query_int(
        self,
        query: dict[str, list[str]],
        name: str,
        default: int,
        *,
        lower: int,
        upper: int,
    ) -> int:
        raw = query.get(name, [None])[0]
        if raw in (None, ""):
            return default
        if not str(raw).isdigit() and not (str(raw).startswith("-") and str(raw)[1:].isdigit()):
            raise ValueError(f"{name} must be an integer")
        value = int(raw)
        if value < lower or value > upper:
            raise ValueError(f"{name} must be an integer in [{lower}, {upper}]")
        return value

    def dispatch_explain_recall(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only recall explanation. Query clocks never mutate current_now."""
        with self._lock:
            allowed = {
                "session",
                "project",
                "now",
                "query",
                "q",
                "limit",
                "kind",
                "kinds",
                "min_confidence",
                "include_unconfirmed",
                "include_graph",
                "hops",
                "exclude_superseded",
                "max_excluded",
            }
            extra = sorted(key for key in query if key not in allowed)
            if extra:
                raise ValueError(
                    "recall explain does not accept client-supplied owner, permissions, or unknown parameters"
                )
            query_text = self._explain_query_first(query, "query", "q")
            if query_text in (None, ""):
                raise ValueError("query is required")
            sess = query.get("session", [None])[0]
            proj = query.get("project", ["__default__"])[0]
            now_q = query.get("now", [None])[0]
            now_val = float(now_q) if now_q not in (None, "") else None
            if now_val is not None and not math.isfinite(now_val):
                raise ValueError("query parameter 'now' must be a finite number")
            payload: dict[str, Any] = {}
            if sess:
                payload["session"] = sess
            if proj != "__default__":
                payload["project"] = None if proj in (None, "") else proj
            access, dropped = self.resolve_access(payload)
            at = self.current_now if now_val is None else now_val
            kinds = list(query.get("kind") or []) + list(query.get("kinds") or [])
            min_raw = self._explain_query_first(query, "min_confidence")
            min_confidence = 0.0 if min_raw in (None, "") else float(min_raw)
            if not math.isfinite(min_confidence):
                raise ValueError("min_confidence must be a finite number")
            max_excluded_raw = self._explain_query_first(query, "max_excluded")
            max_excluded = None
            if max_excluded_raw not in (None, ""):
                max_excluded = self._explain_query_int(
                    query, "max_excluded", 10, lower=0, upper=50
                )
            result = explain_recall(
                self.service,
                access,
                str(query_text),
                limit=self._explain_query_int(query, "limit", 10, lower=1, upper=50),
                kinds=kinds or None,
                min_confidence=min_confidence,
                include_unconfirmed=self._explain_query_bool(query, "include_unconfirmed", True),
                now=at,
                include_graph=self._explain_query_bool(query, "include_graph", False),
                hops=self._explain_query_int(query, "hops", 1, lower=0, upper=2),
                exclude_superseded=self._explain_query_bool(query, "exclude_superseded", False),
                max_excluded=max_excluded,
            )
            json.dumps(result, ensure_ascii=False, allow_nan=False)
            return {"ok": True, "dropped_permissions": dropped, **result}

    def dispatch_why_not(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only why-not explanation. Query clocks never mutate current_now."""
        with self._lock:
            allowed = {
                "session",
                "project",
                "now",
                "query",
                "q",
                "memory_id",
                "limit",
                "kind",
                "kinds",
                "min_confidence",
                "include_unconfirmed",
                "include_graph",
                "hops",
                "exclude_superseded",
            }
            extra = sorted(key for key in query if key not in allowed)
            if extra:
                raise ValueError(
                    "why-not does not accept client-supplied owner, permissions, or unknown parameters"
                )
            query_text = self._explain_query_first(query, "query", "q")
            memory_id = self._explain_query_first(query, "memory_id")
            if query_text in (None, ""):
                raise ValueError("query is required")
            if memory_id in (None, ""):
                raise ValueError("memory_id is required")
            sess = query.get("session", [None])[0]
            proj = query.get("project", ["__default__"])[0]
            now_q = query.get("now", [None])[0]
            now_val = float(now_q) if now_q not in (None, "") else None
            if now_val is not None and not math.isfinite(now_val):
                raise ValueError("query parameter 'now' must be a finite number")
            payload: dict[str, Any] = {}
            if sess:
                payload["session"] = sess
            if proj != "__default__":
                payload["project"] = None if proj in (None, "") else proj
            access, dropped = self.resolve_access(payload)
            at = self.current_now if now_val is None else now_val
            kinds = list(query.get("kind") or []) + list(query.get("kinds") or [])
            min_raw = self._explain_query_first(query, "min_confidence")
            min_confidence = 0.0 if min_raw in (None, "") else float(min_raw)
            if not math.isfinite(min_confidence):
                raise ValueError("min_confidence must be a finite number")
            result = why_not(
                self.service,
                access,
                str(memory_id),
                str(query_text),
                limit=self._explain_query_int(query, "limit", 10, lower=1, upper=50),
                kinds=kinds or None,
                min_confidence=min_confidence,
                include_unconfirmed=self._explain_query_bool(query, "include_unconfirmed", True),
                now=at,
                include_graph=self._explain_query_bool(query, "include_graph", False),
                hops=self._explain_query_int(query, "hops", 1, lower=0, upper=2),
                exclude_superseded=self._explain_query_bool(query, "exclude_superseded", False),
            )
            json.dumps(result, ensure_ascii=False, allow_nan=False)
            return {"ok": True, "dropped_permissions": dropped, **result}

    def _federation_blocked_keys(self, payload: Mapping[str, Any] | dict[str, list[str]]) -> list[str]:
        blocked_names = {
            "owner",
            "permissions",
            "db",
            "access",
            "path",
            "file",
            "filename",
            "filepath",
            "db_path",
            "source_path",
        }
        return sorted(key for key in payload if key in blocked_names)

    def _parse_source_filter(self, raw: Any) -> list[str] | None:
        if raw in (None, "", []):
            return None
        if isinstance(raw, str):
            aliases = [part.strip() for part in raw.split(",") if part.strip()]
        elif isinstance(raw, list):
            aliases = []
            for item in raw:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError("sources must be a list of configured aliases")
                aliases.append(item.strip())
        else:
            raise ValueError("sources must be a comma-separated alias list")
        if not aliases:
            raise ValueError("sources must name at least one configured alias")
        allowed = {source.alias for source in self.federated_sources}
        allowed.add("primary")
        unknown = [alias for alias in aliases if alias not in allowed]
        if unknown:
            raise ValueError("unknown federated source alias: " + ", ".join(unknown))
        return aliases

    def dispatch_federation_sources(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """List configured federation aliases. Never returns host filesystem paths."""
        with self._lock:
            extra = sorted(key for key in query if key not in {"include_primary"})
            blocked = self._federation_blocked_keys(query)
            if extra or blocked:
                raise ValueError(
                    "federation sources does not accept client-supplied owner, permissions, paths, or unknown parameters"
                )
            include_primary = True
            raw = (query.get("include_primary") or ["1"])[0]
            if str(raw).lower() in {"0", "false", "no"}:
                include_primary = False
            elif str(raw).lower() not in {"", "1", "true", "yes"}:
                raise ValueError("include_primary must be a boolean")
            result = list_federated_sources(
                self.federated_sources,
                primary_path=self.db_path,
                include_primary=include_primary,
                sanitize_paths=True,
            )
            json.dumps(result, ensure_ascii=False, allow_nan=False)
            return {"ok": True, **result}

    def dispatch_federation_recall(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only federated recall. Query clocks never mutate current_now."""
        with self._lock:
            allowed = {
                "session",
                "project",
                "now",
                "query",
                "q",
                "limit",
                "fusion",
                "dedup",
                "strict",
                "include_primary",
                "sources",
            }
            extra = sorted(key for key in query if key not in allowed)
            blocked = self._federation_blocked_keys(query)
            if extra or blocked:
                raise ValueError(
                    "federation recall does not accept client-supplied owner, permissions, paths, or unknown parameters"
                )
            query_text = self._explain_query_first(query, "query", "q")
            if query_text in (None, ""):
                raise ValueError("query is required")
            sess = query.get("session", [None])[0]
            proj = query.get("project", ["__default__"])[0]
            now_q = query.get("now", [None])[0]
            now_val = float(now_q) if now_q not in (None, "") else None
            if now_val is not None and not math.isfinite(now_val):
                raise ValueError("query parameter 'now' must be a finite number")
            payload: dict[str, Any] = {}
            if sess:
                payload["session"] = sess
            if proj != "__default__":
                payload["project"] = None if proj in (None, "") else proj
            access, dropped = self.resolve_access(payload)
            at = self.current_now if now_val is None else now_val
            sources_raw = self._explain_query_first(query, "sources")
            result = federated_recall(
                self.db_path,
                access,
                str(query_text),
                self.federated_sources,
                include_primary=self._explain_query_bool(query, "include_primary", True),
                limit=self._explain_query_int(query, "limit", 10, lower=1, upper=50),
                fusion=str(self._explain_query_first(query, "fusion") or "rrf"),
                dedup=self._explain_query_bool(query, "dedup", True),
                strict=self._explain_query_bool(query, "strict", False),
                now=at,
                sanitize_paths=True,
                source_filter=self._parse_source_filter(sources_raw),
            )
            json.dumps(result, ensure_ascii=False, allow_nan=False)
            return {"ok": True, "dropped_permissions": dropped, **result}

    def _dispatch_federation_pack(self, payload: dict[str, Any]) -> dict[str, Any]:
        blocked = self._federation_blocked_keys(payload)
        if blocked:
            raise ValueError(
                "federation pack cannot override server Access or accept file paths: "
                + ", ".join(blocked)
            )
        allowed = {
            "session",
            "project",
            "now",
            "query",
            "budget_tokens",
            "format",
            "fusion",
            "dedup",
            "strict",
            "include_primary",
            "sources",
            "limit",
            "active_permissions",
        }
        extra = sorted(key for key in payload if key not in allowed)
        if extra:
            raise ValueError(
                "federation pack does not accept unknown parameters: " + ", ".join(extra)
            )
        query = payload.get("query", "")
        if query is None:
            query = ""
        if not isinstance(query, str) or query == "":
            raise ValueError("query is required")
        budget_raw = payload.get("budget_tokens", 800)
        if isinstance(budget_raw, bool) or not isinstance(budget_raw, int):
            raise ValueError("budget_tokens must be an integer")
        fmt = payload.get("format", "markdown")
        if not isinstance(fmt, str):
            raise ValueError("format must be markdown, xml, or json")
        fusion = payload.get("fusion", "rrf")
        if not isinstance(fusion, str):
            raise ValueError("fusion must be rrf or weighted")
        dedup = payload.get("dedup", True)
        if not isinstance(dedup, bool):
            raise ValueError("dedup must be a boolean")
        strict = payload.get("strict", False)
        if not isinstance(strict, bool):
            raise ValueError("strict must be a boolean")
        include_primary = payload.get("include_primary", True)
        if not isinstance(include_primary, bool):
            raise ValueError("include_primary must be a boolean")
        limit_raw = payload.get("limit", 10)
        if isinstance(limit_raw, bool) or not isinstance(limit_raw, int):
            raise ValueError("limit must be an integer")
        now_override = _opt_float(payload.get("now"))
        if now_override is not None and not math.isfinite(now_override):
            raise ValueError("now must be a finite number")
        access, dropped = self.resolve_access(payload)
        pack_now = self.current_now if now_override is None else now_override
        packed = federated_pack(
            self.db_path,
            access,
            query,
            self.federated_sources,
            include_primary=include_primary,
            limit=limit_raw,
            fusion=fusion,
            dedup=dedup,
            strict=strict,
            now=pack_now,
            budget_tokens=budget_raw,
            format=fmt,
            sanitize_paths=True,
            source_filter=self._parse_source_filter(payload.get("sources")),
        )
        json.dumps(packed, ensure_ascii=False, allow_nan=False)
        return {"ok": True, "dropped_permissions": dropped, **packed}

    def dispatch_staging_proposals(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only proposal listing. Query clocks never mutate current_now."""
        with self._lock:
            access, dropped, at, _since, _until = self._timeline_query_access(
                query,
                allowed={
                    "session",
                    "project",
                    "now",
                    "proposal_id",
                    "status",
                    "limit",
                    "preview",
                },
                label="staging proposals",
            )
            proposal_id = (query.get("proposal_id") or [""])[0]
            status = (query.get("status") or [""])[0]
            preview_raw = (query.get("preview") or ["0"])[0]
            include_preview = str(preview_raw).lower() in {"1", "true", "yes"}
            limit_raw = (query.get("limit") or ["100"])[0]
            if not str(limit_raw).isdigit():
                raise ValueError("limit must be an integer")
            if proposal_id:
                item = get_proposal(
                    self.service,
                    access,
                    str(proposal_id),
                    include_preview=include_preview,
                    now=at,
                )
                if item is None:
                    raise LookupError("proposal is not visible")
                json.dumps(item, ensure_ascii=False, allow_nan=False)
                return {"ok": True, "dropped_permissions": dropped, "proposal": item}
            items = list_proposals(
                self.service,
                access,
                status=None if status in (None, "") else str(status),
                limit=int(limit_raw),
                include_preview=include_preview,
                now=at,
            )
            payload = {"count": len(items), "proposals": items}
            json.dumps(payload, ensure_ascii=False, allow_nan=False)
            return {"ok": True, "dropped_permissions": dropped, **payload}

    def _watch_block_overrides(self, payload: Mapping[str, Any], *, label: str) -> None:
        blocked = sorted(
            key for key in payload
            if key in {
                "owner", "permissions", "db", "access", "path",
                "file", "input", "filename", "filepath",
            }
        )
        if blocked:
            raise ValueError(
                f"{label} cannot override server Access or accept file paths: "
                + ", ".join(blocked)
            )

    def dispatch_watches_list(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only watch listing. Query clocks never mutate current_now."""
        with self._lock:
            access, dropped, at, _since, _until = self._timeline_query_access(
                query,
                allowed={"session", "project", "now", "enabled_only"},
                label="watches",
            )
            enabled_only = self._explain_query_bool(query, "enabled_only", False)
            items = list_watches(self.service, access, enabled_only=enabled_only, now=at)
            payload = {"count": len(items), "watches": items}
            json.dumps(payload, ensure_ascii=False, allow_nan=False)
            return {"ok": True, "dropped_permissions": dropped, **payload}

    def dispatch_watches_evaluate(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only watch evaluation for polling."""
        with self._lock:
            access, dropped, at, _since, _until = self._timeline_query_access(
                query,
                allowed={"session", "project", "now", "only_triggered"},
                label="watches evaluate",
            )
            only_triggered = self._explain_query_bool(query, "only_triggered", False)
            report = evaluate_watches(
                self.service,
                access,
                now=at,
                only_triggered=only_triggered,
            )
            json.dumps(report, ensure_ascii=False, allow_nan=False)
            return {"ok": True, "dropped_permissions": dropped, **report}

    def dispatch_watches_remove(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.read_only:
            raise PermissionError("server is read-only")
        self._watch_block_overrides(payload, label="watches remove")
        access, dropped = self.resolve_access(payload)
        now_override = _opt_float(payload.get("now"))
        at = self.current_now if now_override is None else now_override
        watch_id = payload.get("watch_id")
        name = payload.get("name")
        result = remove_watch(
            self.service,
            access,
            watch_id=None if watch_id in (None, "") else str(watch_id),
            name=None if name in (None, "") else str(name),
            now=at,
            surface="web",
            actor=access.session,
        )
        json.dumps(result, ensure_ascii=False, allow_nan=False)
        return {"ok": True, "dropped_permissions": dropped, **result}

    def dispatch_timeline(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Authenticated read-only episodic timeline. Query clocks never mutate current_now."""
        with self._lock:
            access, dropped, at, since_val, until_val = self._timeline_query_access(
                query,
                allowed={"session", "project", "now", "since", "until", "bucket", "limit"},
                label="timeline",
            )
            bucket = (query.get("bucket") or ["day"])[0]
            limit_raw = (query.get("limit") or ["200"])[0]
            if not str(limit_raw).isdigit():
                raise ValueError("limit must be an integer")
            result = build_timeline(
                self.service,
                access,
                since=since_val,
                until=until_val,
                bucket=bucket,
                limit=int(limit_raw),
                now=at,
            )
            payload = result.to_dict()
            json.dumps(payload, ensure_ascii=False, allow_nan=False)
            return {"ok": True, "dropped_permissions": dropped, **payload}

    def dispatch_digest(
        self, query: dict[str, list[str]]
    ) -> tuple[Any, bool]:
        """Authenticated read-only digest. Query clocks never mutate current_now."""
        with self._lock:
            access, dropped, at, since_val, until_val = self._timeline_query_access(
                query,
                allowed={
                    "session",
                    "project",
                    "now",
                    "since",
                    "until",
                    "expiring_within_seconds",
                    "expiring_days",
                    "top_terms",
                    "limit",
                    "format",
                },
                label="digest",
            )
            fmt = (query.get("format") or ["json"])[0]
            if fmt not in {"json", "markdown"}:
                raise ValueError("format must be json or markdown")
            horizon_raw = (query.get("expiring_within_seconds") or [""])[0]
            days_raw = (query.get("expiring_days") or [""])[0]
            if horizon_raw not in (None, "") and days_raw not in (None, ""):
                raise ValueError("pass expiring_within_seconds or expiring_days, not both")
            if days_raw not in (None, ""):
                if not str(days_raw).isdigit():
                    raise ValueError("expiring_days must be an integer")
                horizon = float(int(days_raw) * 86400)
            elif horizon_raw not in (None, ""):
                horizon = float(horizon_raw)
                if not math.isfinite(horizon):
                    raise ValueError("expiring_within_seconds must be a finite number")
            else:
                horizon = float(7 * 86400)
            top_raw = (query.get("top_terms") or ["10"])[0]
            limit_raw = (query.get("limit") or ["500"])[0]
            if not str(top_raw).isdigit():
                raise ValueError("top_terms must be an integer")
            if not str(limit_raw).isdigit():
                raise ValueError("limit must be an integer")
            result = build_digest(
                self.service,
                access,
                since=since_val,
                until=until_val,
                expiring_within_seconds=horizon,
                top_terms=int(top_raw),
                limit=int(limit_raw),
                now=at,
            )
            if fmt == "markdown":
                return result.render_markdown(), False
            payload = result.to_dict()
            json.dumps(payload, ensure_ascii=False, allow_nan=False)
            return {"ok": True, "dropped_permissions": dropped, **payload}, True

    def run_scenarios(self, scenario_id: str = "all", *, target: str = "isolated") -> dict[str, Any]:
        """Run ReAct acceptance verification scenarios against isolated or live DB."""
        valid = {"l1_search", "tickets", "evidence_arbitration", "staged_decay", "permissions_erase", "batch_roundtrip"}
        selected = (
            ["l1_search", "tickets", "evidence_arbitration", "staged_decay", "permissions_erase", "batch_roundtrip"]
            if scenario_id == "all"
            else [scenario_id]
        )
        for s in selected:
            if s not in valid:
                raise ValueError(f"Unknown scenario: {s}")

        reports: list[dict[str, Any]] = []
        for s in selected:
            if target == "live":
                svc = self.service
                db_file = self.db_path
                base_access = Access(self.owner, self.default_session, self.default_project, self.allowed_permissions)
                prefix = f"{s}-{secrets.token_hex(2)}"
                rep = _execute_single_scenario(s, svc, db_file, base_access, self.current_now, prefix=prefix)
                if "final_now" in rep:
                    self.current_now = float(rep["final_now"])
                reports.append(rep)
            else:
                with tempfile.TemporaryDirectory(prefix=f"lm-scen-{s}-") as tmp:
                    iso_db = Path(tmp) / "scenario.db"
                    iso_svc = MemoryService(iso_db)
                    iso_acc = Access("u", "s", "p", frozenset(DEFAULT_PERMS))
                    reports.append(_execute_single_scenario(s, iso_svc, iso_db, iso_acc, float(100 * DAY), prefix=s))

        all_passed = all(r["passed"] for r in reports)
        return {"ok": True, "target": target, "all_passed": all_passed, "scenarios": reports}


def _execute_single_scenario(
    name: str,
    svc: MemoryService,
    db_path: Path,
    access: Access,
    t0: float,
    *,
    prefix: str,
) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []

    def step(thought: str, action: str, observation: str, passed: bool) -> None:
        steps.append({
            "thought": thought,
            "action": action,
            "observation": observation,
            "passed": passed,
        })
        if not passed:
            raise AssertionError(f"Scenario {name} failed at '{action}': {observation}")

    final_now = t0

    if name == "l1_search":
        title = "剧本 1：摄入 → 巩固 → L3/L2/L1 分级检索与 L1 摘要剥离"
        p_fresh = svc.record_point(access, "午餐吃什么", "隆江猪脚饭配卤蛋", source_key=f"{prefix}-fresh", now=t0)
        adm_fresh = svc.consolidate(
            access, p_fresh, Draft("猪脚饭 卤蛋 招牌套餐", f"{prefix}-f1"), admission_score=1.0, now=t0
        )
        step(
            "录入高相关新鲜记忆，验证巩固创建成功并分配 memory_id",
            "record_point + consolidate",
            f"status={adm_fresh.status}, memory_id={adm_fresh.memory_id}",
            adm_fresh.memory_id is not None,
        )
        p_weak = svc.record_point(access, "聚餐备选", "猪脚饭 烧鹅 叉烧 肠粉", source_key=f"{prefix}-weak", now=t0)
        adm_weak = svc.consolidate(
            access, p_weak, Draft("猪脚饭 烧鹅 叉烧 肠粉", f"{prefix}-f2"), admission_score=1.0, now=t0
        )
        # CJK unigrams+bigrams: 5/14 overlap ≈ 0.3571 (>=0.30); at +76d aged retention => score < 0.50 => L1!
        t_aged = t0 + 76 * DAY
        res = svc.search(access, "猪脚饭 奶茶 咖啡 柠檬", now=t_aged)
        by_id = {h.memory_id: h for h in res.hits}
        h_l1 = by_id.get(adm_weak.memory_id or "")
        step(
            "推进时钟至 +76d 并以弱重叠词检索触发 score < 0.50 的 L1 命中，验证 Hit.summary 被强制剥离为 None（I18）",
            "search('猪脚饭 奶茶 咖啡 柠檬', now=started+76d)",
            f"level={h_l1.level if h_l1 else None}, score={round(h_l1.score, 4) if h_l1 else None}, summary={h_l1.summary if h_l1 else 'MISS'}",
            h_l1 is not None and h_l1.level == "L1" and h_l1.summary is None,
        )
        final_now = t_aged

    elif name == "tickets":
        title = "剧本 2：5 秒进程内详情票据签发、同位置兑现、跨会话拦截与版本失效"
        pt = svc.record_point(access, "门店详情", "新港西路 135 号", source_key=f"{prefix}-pt", now=t0)
        adm = svc.consolidate(
            access,
            pt,
            Draft(
                "中大猪脚饭门店信息",
                f"{prefix}-fact",
                details=(
                    Detail("address", "地址", "新港西路 135 号", depth=1),
                    Detail("secret_recipe", "秘方", "八角桂皮卤水", depth=6),
                ),
            ),
            admission_score=1.0,
            now=t0,
        )
        assert adm.memory_id is not None and adm.version is not None
        cat_res = svc.field_catalog(access, "猪脚饭", adm.memory_id, adm.version, max_depth=3, now=t0)
        assert cat_res is not None
        _cat_search, token = cat_res
        t_obj: Ticket = getattr(svc, "_tickets")[token]
        step(
            "以 max_depth=3 申请进程内详情票据，仅覆盖 depth<=3 的非永久字段",
            "field_catalog(max_depth=3)",
            f"ticket_keys={sorted(t_obj.keys)}",
            sorted(t_obj.keys) == ["address"],
        )
        no_perm_same_loc = Access(access.owner, access.session, access.project, frozenset())
        opened = svc.open_details(no_perm_same_loc, token, ["address"], now=t0)
        denied_deep = svc.open_details(access, token, ["secret_recipe"], now=t0)
        other_loc = Access(access.owner, f"{access.session}-other", access.project, frozenset())
        denied_loc = svc.open_details(other_loc, token, ["address"], now=t0)
        step(
            "验证持票无需 read_pinned 即可读票面字段，但越界深度与跨 session 位置均被拦截（I20）",
            "open_details(same_loc / secret_recipe / wrong_session)",
            f"address={opened}, deep={denied_deep}, wrong_session={denied_loc}",
            opened == {"address": "新港西路 135 号"} and denied_deep is None and denied_loc is None,
        )
        new_v = svc.confirm_memory(
            access, adm.memory_id, adm.version, include_summary=False, field_keys=("address",), now=t0
        )
        void_after_bump = svc.open_details(access, token, ["address"], now=t0)
        perm_val = svc.read_permanent_details(access, adm.memory_id, new_v or 2, ["address"], now=t0)
        step(
            "确认字段导致 version+1 后旧票立即失效（I22），永久字段改走 read_permanent_details 通道",
            "confirm_memory(address) -> open_details(old_ticket) & read_permanent_details",
            f"old_ticket={void_after_bump}, permanent_read={perm_val}",
            void_after_bump is None and perm_val == {"address": "新港西路 135 号"},
        )

    elif name == "evidence_arbitration":
        title = "剧本 3：冲突组裁决 — 已确认旧事实 vs 更新证据翻盘 vs 改摘要剥离证据"
        ckey = f"{prefix}-hq-city"
        p1 = svc.record_point(access, "总部在哪", "总部在广州", source_key=f"{prefix}-p1", now=t0)
        m1 = svc.consolidate(
            access, p1, Draft("总部城市 广州", f"{prefix}-fk1", canonical_key=ckey, observed_at=t0 - 10 * DAY),
            admission_score=1.0, now=t0,
        )
        assert m1.memory_id is not None and m1.version is not None
        v1_conf = svc.confirm_memory(access, m1.memory_id, m1.version, include_summary=True, now=t0)
        p2 = svc.record_point(access, "总部搬迁", "总部搬到深圳", source_key=f"{prefix}-p2", now=t0 + 10)
        m2 = svc.consolidate(
            access, p2, Draft("总部城市 深圳", f"{prefix}-fk2", canonical_key=ckey, observed_at=t0 - 20 * DAY),
            admission_score=1.0, now=t0 + 10,
        )
        assert m2.memory_id is not None and m2.version is not None
        w_before = svc.search(access, "总部城市", now=t0 + 20).hits
        step(
            "晚摄入但 observed 更早且未确认的新记忆，不能仅凭摄入顺序覆盖已确认事实（I9）",
            "search('总部城市') before attestation",
            f"winner={w_before[0].summary if w_before else None}",
            len(w_before) == 1 and w_before[0].memory_id == m1.memory_id and v1_conf == 2,
        )
        att_ok = svc.attest(
            access, m2.memory_id, m2.version, evidence_key="gov-filing-2026", observed_at=t0 + 5, now=t0 + 20
        )
        w_after_att = svc.search(access, "总部城市", now=t0 + 20).hits
        step(
            "为未确认记忆挂上 verified_at 晚于确认赢家 state_time 的新证据后，新事实成功翻盘",
            "attest(m2, observed_at=t0+5) -> search('总部城市')",
            f"attested={att_ok}, winner={w_after_att[0].summary if w_after_att else None}",
            att_ok and len(w_after_att) == 1 and w_after_att[0].memory_id == m2.memory_id,
        )
        v2_corr = svc.correct_summary(access, m2.memory_id, m2.version, "总部城市 深圳南山", now=t0 + 30)
        w_after_edit = svc.search(access, "总部城市", now=t0 + 30).hits
        step(
            "调用 correct_summary 使 summary_revision+1，旧证据自动脱离，已确认的广州记忆重新胜出（I7/I8）",
            "correct_summary(m2) -> search('总部城市')",
            f"new_version={v2_corr}, winner={w_after_edit[0].summary if w_after_edit else None}",
            v2_corr is not None and len(w_after_edit) == 1 and w_after_edit[0].memory_id == m1.memory_id,
        )

    elif name == "staged_decay":
        title = "剧本 4：30 / 45 / 60 / 75 / 90 天分阶段衰减与永久字段防遗忘"
        pt = svc.record_point(access, "项目档案", "五项配置", source_key=f"{prefix}-decay", now=t0)
        adm = svc.consolidate(
            access,
            pt,
            Draft(
                f"衰减测试档案 {prefix}",
                f"{prefix}-dfk",
                details=(
                    Detail("f1", "F1", "v1", depth=1),
                    Detail("f2", "F2", "v2", depth=2),
                    Detail("f3", "F3", "v3", depth=3),
                    Detail("f4", "F4", "v4", depth=4),
                    Detail("pinned_key", "Pinned", "keep-forever", depth=5),
                ),
            ),
            admission_score=1.0,
            now=t0,
        )
        assert adm.memory_id is not None and adm.version is not None
        v_pin = svc.confirm_memory(
            access, adm.memory_id, adm.version, include_summary=False, field_keys=("pinned_key",), now=t0
        )
        assert v_pin is not None
        stage_counts: dict[int, int] = {}
        for day_mark in (30, 45, 60, 75, 90):
            acts = svc.run_decay(access, now=t0 + day_mark * DAY)
            stage_counts[day_mark] = len([a for a in acts if a[0] == adm.memory_id])
        step(
            "依次推进 +30d/+45d/+60d/+75d/+90d 执行衰减，按深度逐步清理 4 个非永久字段并在 +90d 清空未确认摘要",
            "run_decay at +30d, +45d, +60d, +75d, +90d",
            f"per_stage_actions={stage_counts}",
            stage_counts[30] >= 1 and stage_counts[75] >= 1 and stage_counts[90] >= 1,
        )
        live_90 = svc.get_memory(access, adm.memory_id, now=t0 + 91 * DAY)
        pcat = svc.permanent_field_catalog(access, adm.memory_id, max_depth=10, now=t0 + 91 * DAY)
        pval = (
            svc.read_permanent_details(
                access, adm.memory_id, pcat[0], ["pinned_key"], max_depth=10, now=t0 + 91 * DAY
            )
            if pcat is not None
            else None
        )
        step(
            "90 天后未确认摘要不可检索，但已确认永久字段仍可读且阻止记忆被 _forget（I17）",
            "get_memory(+91d) & read_permanent_details('pinned_key', +91d)",
            f"summary_live={live_90}, permanent_field={pval}",
            live_90 is None and pval == {"pinned_key": "keep-forever"},
        )
        final_now = t0 + 91 * DAY

    elif name == "permissions_erase":
        title = "剧本 5：0.4.1 摘要权限锁、observed 保留与 0.4.2 forget --erase-text 物理擦除"
        pt1 = svc.record_point(access, "机密口令", "明文保留对比", source_key=f"{prefix}-sec1", now=t0)
        m1 = svc.consolidate(
            access,
            pt1,
            Draft("受锁摘要A", f"{prefix}-sf1", permission="memory:confirm", observed_at=t0 - 3600),
            admission_score=1.0,
            now=t0,
        )
        assert m1.memory_id is not None and m1.version is not None
        weak_acc = Access(
            access.owner, access.session, access.project, frozenset({"memory:write", "memory:evidence", "memory:attest"})
        )
        denied_edit = svc.correct_summary(weak_acc, m1.memory_id, m1.version, "越权篡改", now=t0)
        denied_att = svc.attest(weak_acc, m1.memory_id, m1.version, evidence_key="bad", observed_at=t0, now=t0)
        step(
            "缺少摘要 permission 的调用方无法执行 correct_summary 或 attest（0.4.1 I13）",
            "correct_summary & attest without 'memory:confirm'",
            f"correct_summary={denied_edit}, attest={denied_att}",
            denied_edit is None and denied_att is False,
        )
        v_upd = svc.correct_summary(access, m1.memory_id, m1.version, "受锁摘要A（措辞微调）", now=t0)
        db = _audit_connect(db_path)
        try:
            obs_after = db.execute("SELECT observed FROM memories WHERE id = ?", (m1.memory_id,)).fetchone()["observed"]
        finally:
            db.close()
        step(
            "持有权限改写摘要且省略 observed_at 时，原有业务观测时间被完整保留（0.4.1 I14）",
            "correct_summary(observed_at=None) -> check SQLite observed",
            f"new_version={v_upd}, preserved_observed={obs_after}",
            v_upd == 2 and obs_after == int(t0 - 3600),
        )
        pt2 = svc.record_point(access, "敏感证件号", "440100XXXX", source_key=f"{prefix}-sec2", now=t0)
        m2 = svc.consolidate(access, pt2, Draft("敏感摘要B", f"{prefix}-sf2"), admission_score=1.0, now=t0)
        assert m2.memory_id is not None
        svc.forget_memory(access, m1.memory_id, now=t0, erase_text=False)
        svc.forget_memory(access, m2.memory_id, now=t0, erase_text=True)
        db = _audit_connect(db_path)
        try:
            r1 = db.execute("SELECT question, answer, hidden FROM points WHERE id = ?", (pt1,)).fetchone()
            r2 = db.execute("SELECT question, answer, hidden FROM points WHERE id = ?", (pt2,)).fetchone()
        finally:
            db.close()
        step(
            "对比默认 forget（隐藏+墓碑但保留原文）与 0.4.2 forget(erase_text=True)（同步清空磁盘原文）",
            "forget(erase_text=False) vs forget(erase_text=True)",
            f"default_has_text={bool(r1['answer'])}, erase_text_empty={r2['question'] == '' and r2['answer'] == ''}",
            bool(r1["hidden"]) and bool(r1["answer"]) and bool(r2["hidden"]) and r2["question"] == "" and r2["answer"] == "",
        )

    else:
        title = "剧本 6：JSONL 批处理占位符导入与无 Query 全量导出（get_memory 路径）"
        ops_lines = "\n".join([
            json.dumps({
                "op": "record",
                "question": "团队周会时间",
                "answer": "每周三 15:00",
                "source_key": f"{prefix}-meet",
                "summary": "研发周会固定在每周三下午",
                "fields": {"room": "A302", "host": "TechLead"},
                "alias": "meet",
                "now": t0,
            }, ensure_ascii=False),
            json.dumps({
                "op": "confirm",
                "memory_id": "$meet_memory_id",
                "version": "$meet_version",
                "fields": ["room"],
                "fields_only": True,
                "now": t0,
            }, ensure_ascii=False),
        ])
        imp_rows = import_jsonl(svc, access, io.StringIO(ops_lines), now=t0)
        imp_errs = [r for r in imp_rows if "error" in r]
        step(
            "通过 JSONL 导入执行 record + $meet_memory_id 占位符 confirm 链式事务",
            "import_jsonl(record + confirm via $meet_memory_id)",
            f"applied={len(imp_rows) - len(imp_errs)}, errors={len(imp_errs)}",
            len(imp_errs) == 0 and len(imp_rows) == 2,
        )
        rows = export_memories(svc, access, all_owner=True, field_keys=("host",), now=t0)
        target_mid = imp_rows[0]["admission"]["memory_id"]
        matched = [r for r in rows if r.get("memory_id") == target_mid]
        step(
            "不传搜索词执行 --all-owner 导出，验证 0.4.2 get_memory(level='ID') 同时导出永久与非永久详情",
            "export_memories(all_owner=True, query=None)",
            f"level={matched[0].get('level') if matched else None}, perm={matched[0].get('permanent_fields') if matched else None}, soft={matched[0].get('fields') if matched else None}",
            len(matched) == 1
            and matched[0]["level"] == "ID"
            and matched[0]["permanent_fields"] == {"room": "A302"}
            and matched[0]["fields"] == {"host": "TechLead"},
        )

    return {
        "scenario": name,
        "title": title,
        "passed": True,
        "steps": steps,
        "final_now": final_now,
    }


def make_handler(app: MemoryWebApp) -> type[BaseHTTPRequestHandler]:
    class LayeredMemoryRequestHandler(BaseHTTPRequestHandler):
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
            expected_port = self._server_port()
            effective_port = 80 if port is None else port
            if effective_port != expected_port:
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
                parsed = urlparse(raw_origin)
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
                origin_port = 80 if parsed.port is None else parsed.port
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
                "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            self.end_headers()
            self.wfile.write(raw)

        def _send_markdown(self, status: int, markdown_text: str) -> None:
            raw = markdown_text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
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

        def do_GET(self) -> None:  # noqa: N802
            host_err = self._check_host_header()
            if host_err is not None:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": host_err, "type": "HostError"})
                return

            parsed = urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                self._send_html(HTTPStatus.OK, app.render_index_html())
                return
            if parsed.path in ("/mobile", "/mobile.html"):
                self._send_html(HTTPStatus.OK, app.render_mobile_html())
                return
            if parsed.path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "version": __version__})
                return
            if parsed.path == "/api/workbench/capabilities":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "Unauthorized"},
                    )
                    return
                qs = parse_qs(parsed.query)
                extra = sorted(qs)
                if extra:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "ok": False,
                            "error": "workbench capabilities does not accept client-supplied path, owner, or now",
                            "type": "ValueError",
                        },
                    )
                    return
                self._send_json(
                    HTTPStatus.OK,
                    workbench_capabilities(
                        read_only=app.read_only,
                        federated_sources=len(app.federated_sources),
                    ),
                )
                return
            if parsed.path == "/api/health/doctor":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                deep_raw = qs.get("deep", ["0"])[0]
                if deep_raw not in {"", "0", "1", "true", "false"}:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": "query parameter 'deep' must be 0 or 1", "type": "ValueError"},
                    )
                    return
                extra = sorted(key for key in qs if key != "deep")
                if extra:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "ok": False,
                            "error": "doctor does not accept client-supplied path, owner, or now",
                            "type": "ValueError",
                        },
                    )
                    return
                try:
                    report = app.doctor_report(deep=deep_raw in {"1", "true"})
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"ok": False, "error": type(exc).__name__, "type": "DoctorError"},
                    )
                    return
                status = HTTPStatus.OK if report.get("status") != "error" else HTTPStatus.SERVICE_UNAVAILABLE
                self._send_json(status, {"ok": report.get("status") != "error", "report": report})
                return
            if parsed.path == "/api/state":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                sess = qs.get("session", [None])[0]
                proj = qs.get("project", ["__default__"])[0]
                now_q = qs.get("now", [None])[0]
                try:
                    now_val = float(now_q) if now_q not in (None, "") else None
                    if now_val is not None and not math.isfinite(now_val):
                        raise ValueError("query parameter 'now' must be a finite number")
                    self._send_json(HTTPStatus.OK, app.get_state(session=sess, project=proj, now=now_val))
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path in {"/api/audit/events", "/api/audit/verify", "/api/audit/export"}:
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    self._send_json(HTTPStatus.OK, app.dispatch_audit_get(parsed.path, qs))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path == "/api/snapshots":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                extra = sorted(qs)
                if extra:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "ok": False,
                            "error": "snapshot listing does not accept client-supplied path, owner, or now",
                            "type": "ValueError",
                        },
                    )
                    return
                try:
                    self._send_json(HTTPStatus.OK, app.list_snapshots())
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path in {"/api/recall/explain", "/api/recall/why-not"}:
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    if parsed.path == "/api/recall/explain":
                        self._send_json(HTTPStatus.OK, app.dispatch_explain_recall(qs))
                    else:
                        self._send_json(HTTPStatus.OK, app.dispatch_why_not(qs))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path == "/api/staging/proposals":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    self._send_json(HTTPStatus.OK, app.dispatch_staging_proposals(qs))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path in {"/api/watches", "/api/watches/evaluate"}:
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    if parsed.path == "/api/watches":
                        self._send_json(HTTPStatus.OK, app.dispatch_watches_list(qs))
                    else:
                        self._send_json(HTTPStatus.OK, app.dispatch_watches_evaluate(qs))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path in {"/api/federation/sources", "/api/federation/recall"}:
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    if parsed.path == "/api/federation/sources":
                        self._send_json(HTTPStatus.OK, app.dispatch_federation_sources(qs))
                    else:
                        self._send_json(HTTPStatus.OK, app.dispatch_federation_recall(qs))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path == "/api/timeline":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    self._send_json(HTTPStatus.OK, app.dispatch_timeline(qs))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path == "/api/digest":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    exported, as_json = app.dispatch_digest(qs)
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                    return
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                    return
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                    return
                if as_json:
                    self._send_json(HTTPStatus.OK, exported)
                else:
                    self._send_markdown(HTTPStatus.OK, exported)
                return
            if parsed.path == "/api/export/markdown":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    exported, as_json = app.dispatch_export_markdown(qs)
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                    return
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                    return
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                    return
                if as_json:
                    self._send_json(HTTPStatus.OK, exported)
                else:
                    self._send_markdown(HTTPStatus.OK, exported.markdown)
                return
            if parsed.path == "/api/consolidate/plan":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    self._send_json(HTTPStatus.OK, app.dispatch_consolidate_get(qs))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path in {"/api/graph/neighbors", "/api/graph/recall"}:
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    self._send_json(HTTPStatus.OK, app.dispatch_graph_get(parsed.path, qs))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": str(exc), "type": type(exc).__name__},
                    )
                return
            if parsed.path == "/api/search":
                origin_err = self._check_origin_and_fetch_site()
                if origin_err is not None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                    return
                if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                    )
                    return
                qs = parse_qs(parsed.query)
                try:
                    self._send_json(HTTPStatus.OK, app.dispatch_search_get(qs))
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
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

            if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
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

            parsed = urlparse(self.path)
            try:
                res = app.dispatch_post(parsed.path, payload)
                app.record_web_audit(parsed.path, payload, res, outcome="ok")
                self._send_json(HTTPStatus.OK, res)
            except PermissionError as exc:
                app.record_web_audit(parsed.path, payload, None, outcome="denied")
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
            except LookupError as exc:
                app.record_web_audit(parsed.path, payload, None, outcome="error")
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "type": "LookupError"})
            except KeyError as exc:
                status = HTTPStatus.NOT_FOUND if "Unknown endpoint" in str(exc) else HTTPStatus.BAD_REQUEST
                self._send_json(status, {"ok": False, "error": str(exc), "type": "KeyError"})
            except (ValueError, TypeError, sqlite3.Error, AssertionError) as exc:
                app.record_web_audit(parsed.path, payload, None, outcome="error")
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": str(exc), "type": type(exc).__name__},
                )

        def do_DELETE(self) -> None:  # noqa: N802
            host_err = self._check_host_header()
            if host_err is not None:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": host_err, "type": "HostError"})
                return
            origin_err = self._check_origin_and_fetch_site()
            if origin_err is not None:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": origin_err, "type": "OriginError"})
                return
            if not _verify_operator_token(self.headers.get("X-LM-Operator-Token"), app.operator_token):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "Missing or invalid X-LM-Operator-Token", "type": "CSRFError"},
                )
                return
            parsed = urlparse(self.path)
            if parsed.path != "/api/watches":
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Not found: {parsed.path}"})
                return
            qs = parse_qs(parsed.query)
            extra = sorted(key for key in qs if key not in {"watch_id", "name", "session", "project", "now"})
            if extra:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": "watches remove does not accept client-supplied owner, permissions, or unknown parameters",
                        "type": "ValueError",
                    },
                )
                return
            payload: dict[str, Any] = {}
            if qs.get("watch_id"):
                payload["watch_id"] = qs["watch_id"][0]
            if qs.get("name"):
                payload["name"] = qs["name"][0]
            if qs.get("session"):
                payload["session"] = qs["session"][0]
            if qs.get("project"):
                payload["project"] = qs["project"][0]
            if qs.get("now"):
                try:
                    parsed_now = float(qs["now"][0])
                except ValueError:
                    parsed_now = math.nan
                if not math.isfinite(parsed_now):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": "now must be a finite number", "type": "ValueError"},
                    )
                    return
                payload["now"] = parsed_now
            try:
                self._send_json(HTTPStatus.OK, app.dispatch_watches_remove(payload))
            except PermissionError as exc:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc), "type": "PermissionError"})
            except Exception as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": str(exc), "type": type(exc).__name__},
                )

    return LayeredMemoryRequestHandler


def build_web_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layered-memory-web",
        description=(
            "Opt-in local operator React Web Acceptance Console for layered-memory. "
            "Constructs Access strictly server-side and binds to 127.0.0.1 by default."
        ),
    )
    parser.add_argument("--db", type=Path, default=None, help="SQLite DB path (omit with --ephemeral for a temp scratch DB)")
    parser.add_argument("--ephemeral", action="store_true", help="Create a temporary scratch SQLite DB and enable demo resets")
    parser.add_argument("--allow-reset", action="store_true", help="Allow resetting the configured --db file from the UI")
    parser.add_argument("--owner", default="operator", help="Trusted owner identity (default: operator)")
    parser.add_argument("--session", default="s-main", help="Default session id (default: s-main)")
    parser.add_argument("--project", default="p-default", help="Default project name (pass '' for None)")
    parser.add_argument("--perm", action="append", default=[], help="Allowed operator permission (repeatable; default: full operator set)")
    parser.add_argument("--now", type=float, default=float(100 * DAY), help="Initial simulated business clock in seconds")
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="Open the database read-only and reject mutating staging and watch requests",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765; pass 0 for random free port)")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help=(
            "Explicitly allow binding to a non-loopback address. Host-header validation "
            "remains active (use --allowed-host when binding wildcard 0.0.0.0 / ::)."
        ),
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="Additional Host header hostname or IP (without port) to allow alongside loopback (repeatable)",
    )
    parser.add_argument("--open-browser", action="store_true", help="Open the console URL in the default browser on startup")
    parser.add_argument("--seed-demo", action="store_true", help="Pre-populate live DB with welcome demo memories on startup")
    parser.add_argument(
        "--snapshots-dir",
        type=Path,
        default=None,
        help="Directory for verified snapshot bundles (default: <db_parent>/snapshots; must stay under the DB parent)",
    )
    parser.add_argument(
        "--federated-source",
        action="append",
        default=[],
        help="Read-only secondary source as alias=path or alias=path:weight (repeatable)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_web_parser()
    args = parser.parse_args(argv)

    norm_host = _normalize_host_label(args.host)
    if norm_host not in LOOPBACK_HOSTS and not args.allow_remote:
        parser.error(
            f"Refusing to bind non-loopback host '{args.host}' without --allow-remote (see SECURITY.md)."
        )

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if args.ephemeral or args.db is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="lm-web-demo-")
        db_path = Path(temp_ctx.name) / "acceptance_demo.db"
        allow_reset = True
    else:
        db_path = args.db
        allow_reset = bool(args.allow_reset)

    perms = frozenset(args.perm) if args.perm else frozenset(DEFAULT_PERMS)
    proj = args.project if args.project != "" else None
    try:
        allowed_hosts = resolve_allowed_hosts(args.host, args.allowed_host)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        app = MemoryWebApp(
            db_path,
            owner=args.owner,
            default_session=args.session,
            default_project=proj,
            allowed_permissions=perms,
            initial_now=args.now,
            allow_reset=allow_reset,
            allowed_hosts=allowed_hosts,
            snapshots_dir=args.snapshots_dir,
            read_only=bool(args.read_only),
            federated_sources=list(args.federated_source),
        )
        if args.seed_demo:
            app.run_scenarios("l1_search", target="live")
            app.run_scenarios("tickets", target="live")

        server = make_http_server(norm_host, args.port, make_handler(app))
        actual_host, actual_port = str(server.server_address[0]), int(server.server_address[1])
        url = format_listen_url(actual_host, actual_port)
        print(f"Layered Memory Web Acceptance Console v{__version__}")
        print(f"  URL     : {url}")
        print(f"  Database: {app.db_path}")
        print(f"  Operator: owner={app.owner} session={app.default_session} project={app.default_project}")
        print(f"  Token   : {app.operator_token}")
        print("  Paste the Token into the Android companion (X-LM-Operator-Token).", flush=True)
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
