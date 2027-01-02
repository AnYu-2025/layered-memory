# SPDX-License-Identifier: MIT
"""On-device Chaquopy runtime for the real layered_memory Schema v4 engine.

The Android host starts this module in-process. ``init_and_start_server``
opens ``MemoryService`` against the app-private SQLite file and serves the
existing ``layered_memory.web`` workbench on loopback. Direct bridge methods
call the same service with a trusted operator ``Access``.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from layered_memory import APP_ID, SCHEMA_VERSION, Access, Draft, MemoryService, __version__
from layered_memory.backup import STUDY, create_backup, verify_backup
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.doctor import report_json, run_doctor as doctor_run
from layered_memory.grounding import ground_claim
from layered_memory.snapshots import create_snapshot, verify_snapshot
from layered_memory.sync_bundle import (
    apply_sync_import as apply_sync_import_payload,
    dump_sync_bundle,
    export_sync_bundle as export_sync_bundle_payload,
    preview_sync_import as preview_sync_import_payload,
)
from layered_memory.study_web import create_study_server
from layered_memory.web import create_server


OWNER = "operator"
SESSION = "s-main"
PROJECT = "p-default"
STUDY_COURSE = "CS-OS-2026Fall"
STUDY_LECTURE = "Lec08-VirtualMemory"

_LOCK = threading.RLock()
_STATE: dict[str, Any] = {
    "service": None,
    "app": None,
    "server": None,
    "thread": None,
    "study_app": None,
    "study_server": None,
    "study_thread": None,
    "study_port": None,
    "study_token": None,
    "db_path": None,
    "host": "127.0.0.1",
    "port": None,
    "token": None,
    "last_point_id": None,
    "last_memory_id": None,
    "last_version": None,
}


def to_json(value: Any) -> str:
    """Serialize a bridge payload for the Java host."""
    return json.dumps(value, ensure_ascii=False, default=str)


def _access() -> Access:
    return Access(OWNER, SESSION, PROJECT, frozenset(DEFAULT_PERMS))


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if hasattr(value, "_asdict"):
        return _jsonable(value._asdict())
    if hasattr(value, "__dict__"):
        return _jsonable(vars(value))
    return str(value)


def inspect_schema(db_path: str | Path) -> dict[str, Any]:
    """Return Schema v4 identity pragmas for an on-disk database."""
    path = Path(db_path)
    db = sqlite3.connect(str(path))
    try:
        application_id = int(db.execute("PRAGMA application_id").fetchone()[0])
        user_version = int(db.execute("PRAGMA user_version").fetchone()[0])
    finally:
        db.close()
    return {
        "db_path": str(path),
        "application_id": application_id,
        "application_id_hex": f"0x{application_id:08X}",
        "schema_version": user_version,
        "expected_application_id": APP_ID,  # 0x4D454D33
        "expected_schema_version": SCHEMA_VERSION,
        "ok": application_id == APP_ID and user_version == SCHEMA_VERSION,
    }


def _require_service() -> MemoryService:
    service = _STATE["service"]
    if service is None:
        raise RuntimeError("mobile runtime is not initialized")
    return service


def runtime_status() -> dict[str, Any]:
    """Live banner payload for the native Android UI."""
    with _LOCK:
        db_path = _STATE["db_path"]
        port = _STATE["port"]
        study_port = _STATE["study_port"]
        host = _STATE["host"] or "127.0.0.1"
        token = _STATE["token"]
        study_ready = _STATE["study_server"] is not None
        study_token = _STATE["study_token"]
        last_point_id = _STATE["last_point_id"]
        last_memory_id = _STATE["last_memory_id"]
        last_version = _STATE["last_version"]
    schema = inspect_schema(db_path) if db_path and Path(db_path).is_file() else {}
    return {
        "ok": bool(schema.get("ok")),
        "engine": "Standalone On-Device Python Engine (Schema v4)",
        "package_version": __version__,
        "python_version": sys.version.split()[0],
        "db_path": db_path,
        "schema_version": schema.get("schema_version"),
        "application_id": schema.get("application_id"),
        "application_id_hex": schema.get("application_id_hex"),
        "host": host,
        "port": port,
        "token": token,
        "url": None if port is None else f"http://{host}:{int(port)}",
        "mobile_url": None if port is None else f"http://{host}:{int(port)}/mobile",
        "study_ready": study_ready,
        "study_port": study_port,
        "study_token": study_token,
        "study_url": None if study_port is None else f"http://{host}:{int(study_port)}/",
        "last_point_id": last_point_id,
        "last_memory_id": last_memory_id,
        "last_version": last_version,
    }


def stop_server() -> dict[str, Any]:
    """Stop the in-process workbench and StudyLedger HTTP servers if running."""
    with _LOCK:
        for srv_key, thr_key, app_key, port_key, tok_key in (
            ("server", "thread", "app", "port", "token"),
            ("study_server", "study_thread", "study_app", "study_port", "study_token"),
        ):
            server = _STATE[srv_key]
            thread = _STATE[thr_key]
            try:
                if server is not None:
                    # Only call shutdown() while serve_forever() is running;
                    # calling shutdown() on an exited thread deadlocks forever.
                    if thread is not None and thread.is_alive():
                        try:
                            server.shutdown()
                        except Exception:
                            pass
                    try:
                        server.server_close()
                    except Exception:
                        pass
                if thread is not None and thread.is_alive():
                    thread.join(timeout=2.0)
            finally:
                _STATE[srv_key] = None
                _STATE[thr_key] = None
                _STATE[app_key] = None
                _STATE[port_key] = None
                _STATE[tok_key] = None
        return {"ok": True, "stopped": True}


def start_study_server(
    host: str = "127.0.0.1",
    port: int = 0,
    course: str = STUDY_COURSE,
    lecture: str = STUDY_LECTURE,
) -> dict[str, Any]:
    """Start the token-gated StudyLedger web server against the shared on-device DB."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("standalone StudyLedger server binds loopback only")
    with _LOCK:
        db_path = _STATE["db_path"]
        if not db_path:
            raise RuntimeError("mobile runtime is not initialized")
        if _STATE["study_server"] is not None:
            return runtime_status()
        study_app, study_server = create_study_server(
            Path(db_path),
            host=host,
            port=int(port),
            require_ui_token=True,
            owner=OWNER,
            default_course=course,
            default_lecture=lecture,
            initial_now=time.time(),
            deployment_mode="android_standalone_offline",
        )
        actual_host, actual_port = str(study_server.server_address[0]), int(study_server.server_address[1])
        study_thread = threading.Thread(
            target=study_server.serve_forever,
            name="layered-memory-study-web",
            daemon=True,
        )
        try:
            study_thread.start()
            deadline = time.time() + 5.0
            while time.time() < deadline:
                if study_thread.is_alive():
                    break
                time.sleep(0.05)
            if not study_thread.is_alive():
                raise RuntimeError("StudyLedger HTTP server thread failed to start")
        except Exception:
            try:
                study_server.server_close()
            except Exception:
                pass
            raise
        _STATE.update(
            {
                "study_app": study_app,
                "study_server": study_server,
                "study_thread": study_thread,
                "study_port": actual_port,
                "study_token": study_app.operator_token,
                "host": "127.0.0.1" if actual_host in {"0.0.0.0", "::"} else actual_host,
            }
        )
        status = runtime_status()
        if _STATE["server"] is None:
            print(
                "LM_STANDALONE ready "
                f"schema_version={status['schema_version']} "
                f"application_id={status['application_id_hex']} "
                f"python={status['python_version']} "
                f"url={status['study_url']} "
                f"study_port={status['study_port']} "
                f"db={status['db_path']}",
                flush=True,
            )
        return status


def ensure_workbench_server(
    host: str = "127.0.0.1",
    port: int = 0,
) -> dict[str, Any]:
    """Lazily start the 10-tab general workbench HTTP server when requested."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("standalone server binds loopback only")
    with _LOCK:
        db_path = _STATE["db_path"]
        if not db_path:
            raise RuntimeError("mobile runtime is not initialized")
        if _STATE["server"] is not None:
            return runtime_status()
        app, server = create_server(
            Path(db_path),
            host=host,
            port=int(port),
            require_ui_token=True,
            owner=OWNER,
            default_session=SESSION,
            default_project=PROJECT,
        )
        actual_host, actual_port = str(server.server_address[0]), int(server.server_address[1])
        thread = threading.Thread(
            target=server.serve_forever,
            name="layered-memory-web",
            daemon=True,
        )
        try:
            thread.start()
            deadline = time.time() + 5.0
            while time.time() < deadline:
                if thread.is_alive():
                    break
                time.sleep(0.05)
            if not thread.is_alive():
                raise RuntimeError("Workbench HTTP server thread failed to start")
        except Exception:
            try:
                server.server_close()
            except Exception:
                pass
            raise
        _STATE.update(
            {
                "app": app,
                "server": server,
                "thread": thread,
                "host": "127.0.0.1" if actual_host in {"0.0.0.0", "::"} else actual_host,
                "port": actual_port,
                "token": app.operator_token,
            }
        )
        return runtime_status()


def init_and_start_server(
    db_path: str,
    host: str = "127.0.0.1",
    port: int = 0,
    enable_study: bool = False,
    start_workbench: bool = True,
) -> dict[str, Any]:
    """Open Schema v4 storage and start loopback HTTP server(s).

    Set ``start_workbench=False`` (e.g. Android standalone cold start) to skip
    spawning the 10-tab general workbench until ``ensure_workbench_server`` is called.
    """
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("standalone server binds loopback only")
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        resolved = str(path.resolve())
        if _STATE["db_path"] == resolved and _STATE["service"] is not None:
            if start_workbench and _STATE["server"] is None:
                ensure_workbench_server(host=host, port=int(port))
            if enable_study and _STATE["study_server"] is None:
                return start_study_server(host=host, port=0)
            return runtime_status()
        if _STATE["server"] is not None or _STATE["study_server"] is not None:
            stop_server()
        service = MemoryService(path)
        schema = inspect_schema(path)
        if not schema["ok"]:
            raise RuntimeError(
                "database identity mismatch: "
                f"application_id={schema['application_id_hex']} "
                f"schema_version={schema['schema_version']}"
            )
        _STATE.update(
            {
                "service": service,
                "db_path": resolved,
                "host": host,
                "last_point_id": None,
                "last_memory_id": None,
                "last_version": None,
            }
        )
        if start_workbench:
            ensure_workbench_server(host=host, port=int(port))
        if enable_study:
            return start_study_server(host=host, port=0)
        status = runtime_status()
        if start_workbench:
            print(
                "LM_STANDALONE ready "
                f"schema_version={status['schema_version']} "
                f"application_id={status['application_id_hex']} "
                f"python={status['python_version']} "
                f"url={status['url']} "
                f"db={status['db_path']}",
                flush=True,
            )
        return status


def record_point(
    question: str,
    answer: str,
    source_key: str | None = None,
) -> dict[str, Any]:
    """Record a conversation point through the on-device MemoryService."""
    service = _require_service()
    key = (source_key or "").strip() or f"android-standalone-{uuid.uuid4().hex}"
    point_id = service.record_point(_access(), question, answer, source_key=key)
    with _LOCK:
        _STATE["last_point_id"] = int(point_id)
    return {
        "ok": True,
        "point_id": int(point_id),
        "source_key": key,
        "question": question,
        "answer": answer,
    }


def consolidate_memory(
    point_id: int | None = None,
    summary: str | None = None,
    fact_key: str | None = None,
    admission_score: float = 0.95,
    kind: str = "fact",
    scope: str = "user",
) -> dict[str, Any]:
    """Consolidate a recorded point into a long-term memory."""
    service = _require_service()
    with _LOCK:
        fallback_pid = _STATE["last_point_id"] or 0
    pid = int(point_id if point_id is not None else fallback_pid)
    if pid < 1:
        raise ValueError("point_id is required")
    text = (summary or "").strip()
    if not text:
        stored = service.read_point(_access(), pid)
        if stored is None:
            raise ValueError("point is not visible")
        text = stored[1]
    key = (fact_key or "").strip() or f"fact-{pid}"
    admission = service.consolidate(
        _access(),
        pid,
        Draft(summary=text, fact_key=key, scope=scope, kind=kind),
        admission_score=float(admission_score),
    )
    payload = {
        "ok": admission.status in {"created", "linked"},
        "status": admission.status,
        "memory_id": admission.memory_id,
        "version": admission.version,
        "pending_details": list(admission.pending_details),
        "point_id": pid,
        "summary": text,
        "fact_key": key,
    }
    if admission.memory_id:
        with _LOCK:
            _STATE["last_memory_id"] = admission.memory_id
            _STATE["last_version"] = admission.version
    return payload


def confirm_memory(
    memory_id: str | None = None,
    version: int | None = None,
) -> dict[str, Any]:
    """Confirm / pin a consolidated memory summary."""
    service = _require_service()
    with _LOCK:
        fallback_mid = _STATE["last_memory_id"] or ""
        fallback_ver = _STATE["last_version"] or 0
    mid = (memory_id or fallback_mid).strip()
    ver = int(version if version is not None else fallback_ver)
    if not mid or ver < 1:
        raise ValueError("memory_id and version are required")
    confirmed = service.confirm_memory(_access(), mid, ver, include_summary=True)
    if confirmed is None:
        return {"ok": False, "memory_id": mid, "version": ver, "confirmed_version": None}
    with _LOCK:
        _STATE["last_memory_id"] = mid
        _STATE["last_version"] = int(confirmed)
    return {
        "ok": True,
        "memory_id": mid,
        "version": ver,
        "confirmed_version": int(confirmed),
        "permanent": True,
    }


def search_memories(query: str, limit: int = 10) -> dict[str, Any]:
    """Search memories and return L1/L2/L3 hits with scores."""
    service = _require_service()
    result = service.search(_access(), query, limit=int(limit))
    hits = [
        {
            "memory_id": hit.memory_id,
            "version": hit.version,
            "level": hit.level,
            "score": hit.score,
            "summary": hit.summary,
            "permanent": hit.permanent,
        }
        for hit in result.hits
    ]
    return {
        "ok": True,
        "query": query,
        "point_ids": list(result.point_ids),
        "hits": hits,
        "hit_count": len(hits),
    }


def preview_decay() -> dict[str, Any]:
    """Preview staged 30/45/60/75/90-day decay without mutating the database."""
    service = _require_service()
    report = service.preview_decay(_access())
    payload = _jsonable(report)
    payload["ok"] = True
    return payload


def run_doctor_check(*, deep: bool = False) -> dict[str, Any]:
    """Run the read-only doctor against the on-device database."""
    db_path = _STATE["db_path"]
    if not db_path:
        raise RuntimeError("mobile runtime is not initialized")
    report = doctor_run(
        db_path,
        deep=bool(deep),
        owner=OWNER,
        session=SESSION,
        project=PROJECT,
        service=_STATE["service"],
    )
    payload = json.loads(report_json(report))
    payload["ok"] = payload.get("status") in {"ok", "warn"}
    return payload


def run_doctor(*, deep: bool = False) -> dict[str, Any]:
    """Alias used by the native Android bridge."""
    return run_doctor_check(deep=deep)


def prepare_backup(work_dir: str) -> dict[str, Any]:
    """Stage a verified, plaintext backup for native encryption.

    The host supplies a fresh app-private work directory and owns cleanup.
    No password, document URI or database contents cross this bridge.
    """
    with _LOCK:
        db_path = _require_service().path
        folder = Path(work_dir)
        if (
            not folder.is_absolute() or folder.is_symlink()
            or not folder.is_dir() or any(folder.iterdir())
        ):
            raise ValueError("Expected an empty backup work directory")
        with tempfile.TemporaryDirectory(dir=folder) as staging:
            archive = Path(staging) / "snapshot.zip"
            manifest = create_backup(db_path, archive, scratch_dir=folder)
            if verify_backup(archive, scratch_dir=folder) != manifest:
                raise RuntimeError("Backup verification failed")
            size = archive.stat().st_size
            # Never replace an existing file, even if it appeared during verification.
            os.link(archive, folder / archive.name)
        return {"ok": True, "has_study": STUDY in manifest["files"], "size_bytes": size}


def export_snapshot(dest_dir: str | None = None) -> dict[str, Any]:
    """Write a local, unencrypted primary-only snapshot for the workbench."""
    with _LOCK:
        db_path = Path(_require_service().path)
        folder = Path(dest_dir) if dest_dir else db_path.parent / "snapshots"
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        if folder.is_symlink():
            raise ValueError("Snapshot directory must not be a symlink")
        out_path = folder / f"layered-memory-{int(time.time())}-{uuid.uuid4().hex}.tar.gz"
        with tempfile.TemporaryDirectory(dir=folder) as staging:
            archive = Path(staging) / out_path.name
            manifest = create_snapshot(db_path, archive, label="android-standalone")
            verified = verify_snapshot(archive)
            if not verified.ok or verified.manifest != manifest:
                raise RuntimeError("Snapshot verification failed")
            os.link(archive, out_path)
        return {**manifest.to_dict(), "ok": True, "path": str(out_path)}


def run_on_device_benchmark(
    counts: list[int] | tuple[int, ...] = (100, 500, 2000),
    *,
    compare_wal: bool = True,
    device_meta: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run an isolated delete-vs-WAL scale benchmark without touching user data."""
    from layered_memory.study_eval import format_benchmark_markdown, run_scale_benchmark

    clean_counts: list[int] = []
    for item in counts:
        if isinstance(item, bool) or not isinstance(item, int) or item < 1 or item > 2000:
            raise ValueError(f"benchmark count {item!r} must be an integer in [1, 2000]")
        clean_counts.append(item)
    if not clean_counts or len(clean_counts) > 5:
        raise ValueError("counts must contain 1 to 5 integers")
    report = run_scale_benchmark(
        clean_counts,
        compare_wal=bool(compare_wal),
        device_meta=device_meta,
    )
    return {
        "ok": True,
        "report": report,
        "markdown": format_benchmark_markdown(report),
    }


def record_shared_text(text: str) -> dict[str, Any]:
    """Record ACTION_SEND text as a point and consolidate it immediately."""
    body = (text or "").strip()
    if not body:
        raise ValueError("shared text is empty")
    recorded = record_point("shared note", body, source_key=f"android-share-{uuid.uuid4().hex}")
    consolidated = consolidate_memory(
        recorded["point_id"],
        summary=body[:512],
        fact_key=f"share-{recorded['point_id']}",
    )
    return {"ok": True, "record": recorded, "consolidate": consolidated}


def export_sync_bundle(
    since: float | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    """Export an Access-scoped offline sync bundle from the on-device database.

    Read-only. Uses the same trusted operator Access as the other native
    bridge methods. Stdlib-only; never writes Schema v4 rows.
    """
    service = _require_service()
    payload = export_sync_bundle_payload(
        service,
        _access(),
        since=since,
        limit=int(limit),
    )
    payload["ok"] = True
    return payload


def export_sync_bundle_json(
    since: float | None = None,
    limit: int = 500,
) -> str:
    """Return the exact dump_sync_bundle text for Storage Access Framework export.

    The Java host must write this string unchanged. Reserializing through
    ``org.json.JSONObject`` rewrites integral floats such as ``1798565094.0``
    and breaks the items SHA-256. Never logs bundle contents.
    """
    service = _require_service()
    payload = export_sync_bundle_payload(
        service,
        _access(),
        since=since,
        limit=int(limit),
    )
    return dump_sync_bundle(payload)


def preview_sync_import(bundle: Any) -> dict[str, Any]:
    """Preview an incoming sync bundle against the on-device database.

    Read-only. ``bundle`` may be a dict or a JSON object string from the
    Java host. Never applies writes.
    """
    service = _require_service()
    parsed: Any = bundle
    if isinstance(bundle, str):
        parsed = json.loads(bundle)
    payload = preview_sync_import_payload(service, _access(), parsed)
    payload["ok"] = True
    return payload


def apply_sync_import(
    bundle: Any,
    conflict_policy: str = "skip",
) -> dict[str, Any]:
    """Apply a verified sync bundle onto the on-device database.

    ``bundle`` may be a dict or a JSON object string from the Java host.
    Confirmed or permanent local memories are never overwritten. Stdlib-only;
    never logs bundle contents or operator tokens.
    """
    service = _require_service()
    parsed: Any = bundle
    if isinstance(bundle, str):
        parsed = json.loads(bundle)
    payload = apply_sync_import_payload(
        service,
        _access(),
        parsed,
        conflict_policy=str(conflict_policy),
    )
    payload["ok"] = True
    return payload


def verify_claim(
    claim_text: str,
    limit: int = 5,
    include_unconfirmed: bool = True,
) -> dict[str, Any]:
    """Ground one claim against the on-device Schema v4 database.

    Read-only. Uses the same Access scope as the other native bridge methods.
    ``include_unconfirmed`` defaults to True so a freshly consolidated phone
    memory can still produce a real verdict before the operator pins it.
    """
    service = _require_service()
    payload = ground_claim(
        service,
        claim_text,
        _access(),
        limit=int(limit),
        include_unconfirmed=bool(include_unconfirmed),
    )
    payload["ok"] = True
    payload["claim"] = payload.get("claim", claim_text)
    return payload


# Keep HOME usable if a host process imported this module off-device.
os.environ.setdefault("HOME", os.environ.get("HOME") or str(Path.cwd()))
