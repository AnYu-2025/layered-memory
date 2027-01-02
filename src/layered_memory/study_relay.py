"""Cross-device incremental course relay, SHA-256 verification, and Markdown export.

Stores relay cursor and idempotency history inside StudyLedger's existing sidecar
SQLite database (<db_stem>.study.db). Imports share a transaction marker with
the primary. Delta export and Markdown export strictly honor the active course
scope and NEVER export permission-gated fields (including ``reflection``) or
``scope='user'`` personal memories inside a project bundle.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Protocol

from layered_memory.batch import _audit_connect, import_jsonl
from layered_memory.service import Access, stamp
from layered_memory.study_glossary import (
    _list_course_memory_ids,
    _public_field_keys_batch,
    _prepare_import,
    _register_imported_cards,
    _write_terms,
)
from layered_memory.study_guardrail import StudyLedgerService, _course_key
from layered_memory.study_transaction import paired_transaction


DELTA_PACKET_FORMAT = "studyledger.delta.v1"
_SAFE_PACKET_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")

_RELAY_SCHEMA = """
CREATE TABLE IF NOT EXISTS relay_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    course_id TEXT NOT NULL,
    packet_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    source_device TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    since_ts REAL NOT NULL,
    until_ts REAL NOT NULL,
    item_count INTEGER NOT NULL,
    applied_at REAL NOT NULL,
    UNIQUE(owner, course_id, packet_id, direction)
);
CREATE INDEX IF NOT EXISTS idx_relay_history_lookup
    ON relay_history(owner, course_id, id DESC);
"""


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _finite_ts(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be a finite number")
    return num


def _escape_md_cell(value: str) -> str:
    """Escape pipes and collapse newlines so glossary entries stay in one Markdown row."""
    return value.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("|", r"\|")


def _escape_tsv_cell(value: str) -> str:
    """Escape TSV delimiters/newlines and neutralize spreadsheet formula injection."""
    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        value = "'" + value
    return (
        value.replace("\t", "\\t")
        .replace("\r\n", "\\n")
        .replace("\r", "\\n")
        .replace("\n", "\\n")
    )


def _sanitize_anki_tag(value: str) -> str:
    return re.sub(r"[\s\t\r\n]+", "_", value.strip()) or "default"


def compute_packet_sha256(packet: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over a delta packet's integrity-covered fields."""
    covered = {
        "format": packet.get("format"),
        "packet_id": packet.get("packet_id"),
        "source_device": packet.get("source_device"),
        "course_id": packet.get("course_id"),
        "since_ts": packet.get("since_ts"),
        "until_ts": packet.get("until_ts"),
        "glossary_terms": packet.get("glossary_terms"),
        "import_ops": packet.get("import_ops"),
    }
    return hashlib.sha256(_canonical_json(covered).encode("utf-8")).hexdigest()


def _validate_packet_id(packet_id: Any) -> str:
    if not isinstance(packet_id, str) or not _SAFE_PACKET_ID_RE.fullmatch(packet_id) or ".." in packet_id:
        raise ValueError(f"Invalid packet_id {packet_id!r}; must match {_SAFE_PACKET_ID_RE.pattern}")
    return packet_id


class RelayTransport(Protocol):
    """Pluggable transport interface for phone/tablet/PC course relay."""

    def publish(self, packet: dict[str, Any]) -> str: ...
    def list_packets(self) -> list[str]: ...
    def load(self, packet_id: str) -> dict[str, Any]: ...


class FileRelayTransport:
    """Path-traversal-safe local directory transport adapter for delta packets."""

    def __init__(self, directory: Path | str) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self._root_resolved = self.directory.resolve()

    def _packet_path(self, packet_id: str) -> Path:
        pid = _validate_packet_id(packet_id)
        raw_path = self.directory / f"{pid}.json"
        if raw_path.is_symlink():
            raise ValueError(f"Symlink delta packets are not allowed: {pid!r}")
        target = raw_path.resolve()
        if target.parent != self._root_resolved:
            raise ValueError(f"Unsafe packet path resolved outside relay directory: {pid!r}")
        return target

    def publish(self, packet: dict[str, Any]) -> str:
        if not isinstance(packet, dict):
            raise ValueError("packet must be a JSON object")
        pid = _validate_packet_id(packet.get("packet_id"))
        target = self._packet_path(pid)
        encoded = json.dumps(packet, ensure_ascii=False, indent=2)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.directory,
                prefix=".tmp-relay-",
                suffix=".json",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                tmp_file.write(encoded)
                tmp_file.flush()
            os.replace(tmp_path, target)
            tmp_path = None
        except PermissionError:
            # Windows NTFS can briefly hold sharing locks during antivirus/indexer scans.
            if tmp_path is None:
                raise
            replace_src = tmp_path
            replaced = False
            for _ in range(3):
                time.sleep(0.02)
                try:
                    os.replace(replace_src, target)
                    tmp_path = None
                    replaced = True
                    break
                except PermissionError:
                    continue
            if not replaced:
                raise
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
        return pid

    def list_packets(self) -> list[str]:
        out: list[str] = []
        for entry in sorted(self.directory.glob("*.json")):
            if entry.is_symlink():
                continue
            stem = entry.stem
            if _SAFE_PACKET_ID_RE.fullmatch(stem) and ".." not in stem:
                resolved = entry.resolve()
                if resolved.parent == self._root_resolved:
                    out.append(stem)
        return out

    def load(self, packet_id: str) -> dict[str, Any]:
        target = self._packet_path(packet_id)
        if not target.is_file():
            raise FileNotFoundError(f"Delta packet not found: {packet_id!r}")
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("loaded packet must be a JSON object")
        return data


class StudyRelayService:
    """Incremental course relay and Markdown export coordinator."""

    def __init__(self, study: StudyLedgerService) -> None:
        self.study = study
        self.svc = study.svc
        self.sidecar_path = study.sidecar_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.sidecar_path), timeout=10.0)
        conn.execute("PRAGMA busy_timeout = 10000;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_RELAY_SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def _started_map_batch(self, owner: str, memory_ids: list[str]) -> dict[str, float]:
        ids = list(dict.fromkeys(str(m) for m in memory_ids if m))
        if not ids:
            return {}
        out: dict[str, float] = {}
        db = _audit_connect(self.svc.path)
        try:
            for start in range(0, len(ids), 500):
                chunk = ids[start : start + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = db.execute(
                    f"SELECT id, started FROM memories WHERE owner = ? AND id IN ({placeholders})",
                    (owner, *chunk),
                ).fetchall()
                for r in rows:
                    out[str(r["id"])] = float(r["started"])
            return out
        finally:
            db.close()

    def _read_unrestricted_fields(
        self,
        access: Access,
        memory_id: str,
        version: int,
        *,
        now: float,
        preloaded_keys: tuple[list[str], list[str]],
    ) -> tuple[dict[str, str], dict[str, str]]:
        """Read only non-permission-gated, non-reflection field values via public APIs."""
        perm_keys, soft_keys = preloaded_keys
        perm_vals: dict[str, str] = {}
        soft_vals: dict[str, str] = {}
        if "memory:read_pinned" not in access.permissions:
            return perm_vals, soft_vals
        if perm_keys:
            got_perm = self.svc.read_permanent_details(
                access, memory_id, version, perm_keys, max_depth=10, now=now
            )
            if got_perm:
                perm_vals = {str(k): str(v) for k, v in got_perm.items()}
        if soft_keys:
            token = self.svc.issue_detail_ticket(access, memory_id, version, max_depth=10, now=now)
            if token is not None:
                got_soft = self.svc.open_details(access, token, soft_keys, now=now)
                if got_soft:
                    soft_vals = {str(k): str(v) for k, v in got_soft.items()}
        return perm_vals, soft_vals

    def _card_meta_map(self, owner: str, course_id: str) -> dict[str, sqlite3.Row]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM study_cards WHERE owner = ? AND course_id = ?",
                (owner, course_id),
            ).fetchall()
            return {str(r["memory_id"]): r for r in rows}
        finally:
            conn.close()

    def _record_history(
        self,
        owner: str,
        course_id: str,
        packet_id: str,
        direction: str,
        source_device: str,
        sha256: str,
        since_ts: float,
        until_ts: float,
        item_count: int,
        applied_at: float,
    ) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """INSERT OR IGNORE INTO relay_history (
                       owner, course_id, packet_id, direction, source_device,
                       sha256, since_ts, until_ts, item_count, applied_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    owner,
                    course_id,
                    packet_id,
                    direction,
                    source_device,
                    sha256,
                    since_ts,
                    until_ts,
                    item_count,
                    applied_at,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def get_last_export_cursor(self, access: Access) -> float:
        """Return the latest exported delta ``until_ts`` cursor for this course (0.0 if none)."""
        cid = _course_key(access.project)
        conn = self._connect()
        try:
            row = conn.execute(
                """SELECT MAX(until_ts) AS last_until
                   FROM relay_history
                   WHERE owner = ? AND course_id = ? AND direction = 'export'""",
                (access.owner, cid),
            ).fetchone()
            if row is None or row["last_until"] is None:
                return 0.0
            return float(row["last_until"])
        finally:
            conn.close()

    def list_relay_history(self, access: Access, *, limit: int = 20) -> list[dict[str, Any]]:
        cid = _course_key(access.project)
        conn = self._connect()
        try:
            rows = conn.execute(
                """SELECT packet_id, direction, source_device, sha256, since_ts, until_ts, item_count, applied_at
                   FROM relay_history
                   WHERE owner = ? AND course_id = ?
                   ORDER BY id DESC LIMIT ?""",
                (access.owner, cid, max(1, min(200, int(limit)))),
            ).fetchall()
            return [
                {
                    "packet_id": str(r["packet_id"]),
                    "direction": str(r["direction"]),
                    "source_device": str(r["source_device"]),
                    "sha256": str(r["sha256"]),
                    "since_ts": float(r["since_ts"]),
                    "until_ts": float(r["until_ts"]),
                    "item_count": int(r["item_count"]),
                    "applied_at": float(r["applied_at"]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def export_delta_packet(
        self,
        access: Access,
        *,
        source_device: str = "local-device",
        since_ts: float = 0.0,
        packet_id: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Export an integrity-hashed incremental delta packet strictly for the active course."""
        eff_now = _finite_ts(now, "now") if now is not None else float(time.time())
        since = _finite_ts(since_ts, "since_ts")
        cid = _course_key(access.project)
        pid = _validate_packet_id(packet_id or f"delta-{int(eff_now)}-{secrets.token_hex(3)}")
        dev = source_device.strip() or "local-device"
        scope = "project" if access.project else "user"

        course_ids = _list_course_memory_ids(self.svc.path, access.owner, access.project)
        meta_map = self._card_meta_map(access.owner, cid)
        candidate_ids = [
            mid for mid in course_ids
            if not ((meta := meta_map.get(mid)) is not None and (meta["forgotten"] or meta["text_erased"]))
        ]
        field_keys_map = _public_field_keys_batch(self.svc.path, candidate_ids, now=eff_now)
        missing_meta_ids = [mid for mid in candidate_ids if mid not in meta_map]
        started_map = self._started_map_batch(access.owner, missing_meta_ids) if (since > 0.0 and missing_meta_ids) else {}
        import_ops: list[dict[str, Any]] = []
        skipped_protected = 0

        for mid in candidate_ids:
            meta = meta_map.get(mid)
            hit = self.svc.get_memory(access, mid, now=eff_now)
            if hit is None or not hit.summary:
                skipped_protected += 1
                continue
            # Check recency against sidecar updated_at or primary started timestamp
            updated_at = float(meta["updated_at"]) if meta is not None else 0.0
            if since > 0.0:
                if meta is not None:
                    if updated_at <= since:
                        continue
                else:
                    started_val = started_map.get(mid)
                    if started_val is None or started_val <= since:
                        continue

            perm_vals, soft_vals = self._read_unrestricted_fields(
                access,
                mid,
                hit.version,
                now=eff_now,
                preloaded_keys=field_keys_map[mid],
            )
            merged_fields = {**soft_vals, **perm_vals}
            op: dict[str, Any] = {
                "op": "record",
                "question": f"delta:{mid}",
                "answer": str(hit.summary),
                "source_key": f"delta-{mid}-v{hit.version}",
                "summary": str(hit.summary),
                "scope": scope,
            }
            if meta is not None and meta["canonical_key"]:
                op["canonical_key"] = str(meta["canonical_key"])
            if merged_fields:
                op["fields"] = merged_fields
            import_ops.append(op)

        terms = [
            e.to_dict()
            for e in self.study.glossary.list_terms(
                access.owner,
                access.project,
                include_global=(access.project is None),
            )
            if since <= 0.0 or e.updated_at > since
        ]

        packet: dict[str, Any] = {
            "format": DELTA_PACKET_FORMAT,
            "packet_id": pid,
            "source_device": dev,
            "course_id": access.project,
            "since_ts": since,
            "until_ts": eff_now,
            "glossary_terms": terms,
            "import_ops": import_ops,
            "skipped_not_visible": skipped_protected,
        }
        packet["sha256"] = compute_packet_sha256(packet)

        self._record_history(
            access.owner,
            cid,
            pid,
            "export",
            dev,
            packet["sha256"],
            since,
            eff_now,
            len(terms) + len(import_ops),
            eff_now,
        )
        return packet

    def apply_delta_packet(
        self,
        access: Access,
        packet: dict[str, Any],
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Verify SHA-256, enforce idempotency and record-only allowlist, and apply delta packet."""
        if not isinstance(packet, dict):
            raise ValueError("packet must be a JSON object")
        if packet.get("format") != DELTA_PACKET_FORMAT:
            raise ValueError(
                f"Unsupported delta packet format {packet.get('format')!r}; expected {DELTA_PACKET_FORMAT!r}"
            )
        pid = _validate_packet_id(packet.get("packet_id"))
        expected_sha = packet.get("sha256")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise ValueError("delta packet sha256 must be a 64-character hex string")
        actual_sha = compute_packet_sha256(packet)
        if not hmac.compare_digest(expected_sha.lower(), actual_sha.lower()):
            raise ValueError("delta packet SHA-256 integrity verification failed")

        packet_course = packet.get("course_id")
        if packet_course is not None and not isinstance(packet_course, str):
            raise ValueError("delta packet course_id must be a string or null")
        eff_now = stamp(now)
        cid = _course_key(access.project)
        if _course_key(packet_course) != cid:
            raise ValueError(
                f"delta packet course_id mismatch: packet={packet_course!r}, target={access.project!r}"
            )
        terms, ops, stream = _prepare_import(packet, access)
        src_dev = str(packet.get("source_device") or "remote-device")
        raw_since = packet.get("since_ts")
        raw_until = packet.get("until_ts")
        since_val = 0.0 if raw_since is None else _finite_ts(raw_since, "since_ts")
        until_val = eff_now if raw_until is None else _finite_ts(raw_until, "until_ts")
        with paired_transaction(self.svc, self.sidecar_path) as (tx, conn):
            # Serialize the duplicate check with the replay and history insert.
            previous = conn.execute(
                """SELECT sha256 FROM study.relay_history WHERE owner = ?
                   AND course_id = ? AND packet_id = ? AND direction = 'import'""",
                (access.owner, cid, pid),
            ).fetchone()
            if previous is not None:
                if previous["sha256"] != actual_sha:
                    raise ValueError("delta packet_id already used for different content")
                return {
                    "already_applied": True,
                    "packet_id": pid,
                    "imported_terms": 0,
                    "replayed_ops": 0,
                    "registered_cards": 0,
                    "skipped_tombstoned": 0,
                    "errors": [],
                    "history_recorded": False,
                }

            _write_terms(conn, access.owner, cid, terms, eff_now, attached=True)
            results = import_jsonl(tx, access, stream, now=eff_now, stop_on_error=False)
            registered_cards = _register_imported_cards(
                conn, access, ops, results, eff_now, relay_ref=f"relay:{src_dev}:{pid}",
            )
            skipped_tombstoned = 0
            errors = []
            for result in results:
                if "error" in result:
                    message = str(result["error"]).lower()
                    if "tombstone" in message or "forgotten" in message:
                        skipped_tombstoned += 1
                    else:
                        errors.append(result)
            applied_ops = len(results) - skipped_tombstoned - len(errors)
            # Row-level validation errors allow retry. SQLite errors escape the
            # transaction and roll back all writes, including the history row.
            if not errors:
                history = conn.execute(
                    """INSERT INTO study.relay_history (
                           owner, course_id, packet_id, direction, source_device,
                           sha256, since_ts, until_ts, item_count, applied_at
                       ) VALUES (?, ?, ?, 'import', ?, ?, ?, ?, ?, ?)""",
                    (access.owner, cid, pid, src_dev, actual_sha, since_val, until_val,
                     len(terms) + applied_ops, eff_now),
                )
                if history.rowcount != 1:
                    raise sqlite3.IntegrityError("delta import history was not saved")

        if terms:
            self.study.glossary._invalidate_cache()
        return {
            "already_applied": False,
            "packet_id": pid,
            "imported_terms": len(terms),
            "replayed_ops": applied_ops,
            "registered_cards": registered_cards,
            "skipped_tombstoned": skipped_tombstoned,
            "errors": errors,
            "history_recorded": not errors,
        }

    def export_course_markdown(
        self,
        access: Access,
        *,
        permanent_only: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Export course knowledge notes as clean Markdown (never exports sensitive reflections)."""
        eff_now = float(now if now is not None else time.time())
        cid = _course_key(access.project)
        course_ids = _list_course_memory_ids(self.svc.path, access.owner, access.project)
        meta_map = self._card_meta_map(access.owner, cid)
        terms = self.study.glossary.list_terms(
            access.owner,
            access.project,
            include_global=(access.project is None),
        )

        lines: list[str] = [
            f"# {cid} — 课程知识汇总",
            "",
            f"- 所属用户：`{access.owner}`",
            f"- 导出范围：{'仅已检验确认永久（permanent）' if permanent_only else '全部当前可见课程笔记'}",
            "- 安全说明：已自动排除受权限保护字段（含个人反思 `reflection`）及已遗忘/物理擦除内容。",
            "",
        ]

        candidate_ids = [
            mid for mid in course_ids
            if not ((meta := meta_map.get(mid)) is not None and (meta["forgotten"] or meta["text_erased"]))
        ]
        field_keys_map = _public_field_keys_batch(self.svc.path, candidate_ids, now=eff_now)
        note_count = 0
        note_sections: list[str] = []
        for mid in candidate_ids:
            meta = meta_map.get(mid)
            hit = self.svc.get_memory(access, mid, now=eff_now)
            if hit is None or not hit.summary:
                continue
            if permanent_only and not hit.permanent:
                continue
            note_count += 1
            ck = str(meta["canonical_key"]) if meta is not None else mid[:8]
            lecture = str(meta["lecture_id"]) if meta is not None else "-"
            demo_tag = " `[演示数据]`" if (meta is not None and meta["is_demo"]) else ""
            perm_tag = " `[已永久]`" if hit.permanent else " `[待巩固]`"
            note_sections.append(f"### {note_count}. {ck}（{lecture}）{perm_tag}{demo_tag}")
            note_sections.append("")
            note_sections.append(f"{hit.summary}")
            note_sections.append("")
            perm_vals, _soft_vals = self._read_unrestricted_fields(
                access,
                mid,
                hit.version,
                now=eff_now,
                preloaded_keys=(field_keys_map[mid][0], []),
            )
            if perm_vals:
                for fk, fv in perm_vals.items():
                    note_sections.append(f"- **{fk}**：{fv}")
                note_sections.append("")

        lines.append("## 课程术语表")
        lines.append("")
        if terms:
            lines.append("| 规范键 | 主术语 | 双语/同义别名 | 释义提示 |")
            lines.append("| --- | --- | --- | --- |")
            for t in terms:
                aliases_str = "、".join(t.aliases) if t.aliases else "-"
                hint_str = t.definition_hint or "-"
                lines.append(
                    f"| `{_escape_md_cell(t.canonical_key)}` | {_escape_md_cell(t.term)} | "
                    f"{_escape_md_cell(aliases_str)} | {_escape_md_cell(hint_str)} |"
                )
        else:
            lines.append("暂无课程术语。")
        lines.append("")

        lines.append("## 课程知识卡")
        lines.append("")
        if note_sections:
            lines.extend(note_sections)
        else:
            lines.append("当前筛选条件下暂无可导出的课程知识卡。")
            lines.append("")

        return {
            "course_id": cid,
            "permanent_only": bool(permanent_only),
            "note_count": note_count,
            "term_count": len(terms),
            "markdown": "\n".join(lines),
        }

    def export_anki_tsv(
        self,
        access: Access,
        *,
        permanent_only: bool = True,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Export course notes as strictly read-only 3-column Anki TSV (never leaks reflections)."""
        if not isinstance(permanent_only, bool):
            raise ValueError("permanent_only must be a boolean")
        eff_now = _finite_ts(now, "now") if now is not None else float(time.time())
        cid = _course_key(access.project)
        course_ids = _list_course_memory_ids(self.svc.path, access.owner, access.project)
        meta_map = self._card_meta_map(access.owner, cid)
        candidate_ids = [
            mid for mid in course_ids
            if not ((meta := meta_map.get(mid)) is not None and (meta["forgotten"] or meta["text_erased"]))
        ]
        field_keys_map = _public_field_keys_batch(self.svc.path, candidate_ids, now=eff_now)
        rows: list[str] = []
        safe_course_tag = _sanitize_anki_tag(cid)
        for mid in candidate_ids:
            meta = meta_map.get(mid)
            hit = self.svc.get_memory(access, mid, now=eff_now)
            if hit is None or not hit.summary:
                continue
            if permanent_only and not hit.permanent:
                continue
            raw_q = str(meta["raw_question"] or "").strip() if meta is not None else ""
            ck = str(meta["canonical_key"] or "").strip() if meta is not None else ""
            front_raw = raw_q or ck or mid[:8]
            back_parts = [str(hit.summary)]
            perm_vals, _soft_vals = self._read_unrestricted_fields(
                access,
                mid,
                hit.version,
                now=eff_now,
                preloaded_keys=(field_keys_map[mid][0], []),
            )
            for fk, fv in perm_vals.items():
                back_parts.append(f"{fk}: {fv}")
            back_raw = "\n".join(back_parts)
            lecture = str(meta["lecture_id"] or "").strip() if meta is not None else ""
            tags = [f"course::{safe_course_tag}", f"lecture::{_sanitize_anki_tag(lecture or 'default')}"]
            if hit.permanent:
                tags.append("permanent")
            if meta is not None and meta["is_demo"]:
                tags.append("demo")
            rows.append(
                "\t".join((
                    _escape_tsv_cell(front_raw),
                    _escape_tsv_cell(back_raw),
                    _escape_tsv_cell(" ".join(tags)),
                ))
            )
        return {
            "format": "studyledger.anki_tsv.v1",
            "course_id": cid,
            "permanent_only": permanent_only,
            "card_count": len(rows),
            "tsv": ("\n".join(rows) + "\n") if rows else "",
        }
