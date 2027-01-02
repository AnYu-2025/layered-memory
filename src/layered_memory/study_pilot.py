"""De-identified Experiment 3 campus pilot telemetry and 48h closed-book A/B harness.

Stores all pilot tables inside StudyLedger's sidecar SQLite database
(``<db_stem>.study.db``) so MemoryService's Schema v4 database stays untouched.

Privacy & honesty guarantees (Plan B Section 6.2):
- Raw participant codes are pseudonymized immediately via per-DB random-salt
  HMAC-SHA256; raw codes and closed-book quiz free text are NEVER persisted.
- No fabricated significance ``p_value`` is ever computed or reported
  (``p_value=None``, descriptive statistics with exact sample sizes ``n`` only).
- Built-in smoke runs execute strictly inside isolated temporary directories
  and carry ``data_origin="synthetic_smoke"``.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import secrets
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable

from layered_memory.cli import DEFAULT_PERMS
from layered_memory.service import DAY, Access, MemoryService, tokens
from layered_memory.study_glossary import write_stdout_utf8 as _write_stdout_utf8
from layered_memory.study_guardrail import StudyLedgerService, _course_key, _review_concepts
from layered_memory.study_recall import load_glossary_equiv_groups, match_concept_with_glossary
from layered_memory.study_schema import _normalize_match_text


PILOT_ARMS: tuple[str, ...] = (
    "control_direct_summary",
    "treatment_guardrail_recall",
)
ALLOWED_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "correction_completed",
        "quiz_confirmed",
        "erase_text_invoked",
        "study_session_completed",
    }
)
MAX_METADATA_JSON_BYTES = 2048

HONESTY_NOTICE_PILOT = (
    "DESCRIPTIVE PILOT TELEMETRY ONLY: Reports exact sample sizes (n) and observed scores "
    "with p_value intentionally omitted (not computed); do not claim statistical significance "
    "without proper study power and preregistered analysis."
)
HONESTY_NOTICE_PILOT_SYNTHETIC = (
    "SYNTHETIC SMOKE CORPUS ONLY: These pilot records verify telemetry aggregation and 48h "
    "eligibility filtering inside an isolated temporary database and are NOT real student data."
)

_PILOT_SCHEMA = """
CREATE TABLE IF NOT EXISTS study_pilot_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS study_pilot_participants (
    participant_hash TEXT NOT NULL,
    owner TEXT NOT NULL,
    course_id TEXT NOT NULL,
    arm TEXT NOT NULL,
    enrolled_at REAL NOT NULL,
    PRIMARY KEY(owner, course_id, participant_hash)
);

CREATE TABLE IF NOT EXISTS study_pilot_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    course_id TEXT NOT NULL,
    participant_hash TEXT NOT NULL,
    event_type TEXT NOT NULL,
    duration_sec REAL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pilot_events_lookup
    ON study_pilot_events(owner, course_id, participant_hash);

CREATE TABLE IF NOT EXISTS study_pilot_quizzes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    course_id TEXT NOT NULL,
    participant_hash TEXT NOT NULL,
    memory_id TEXT NOT NULL,
    arm TEXT NOT NULL,
    study_ts REAL NOT NULL,
    quiz_ts REAL NOT NULL,
    elapsed_hours REAL NOT NULL,
    eligible_48h INTEGER NOT NULL,
    score REAL NOT NULL,
    matched_count INTEGER NOT NULL,
    total_concepts INTEGER NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pilot_quizzes_lookup
    ON study_pilot_quizzes(owner, course_id, arm, eligible_48h);
"""


def _score_concepts(
    response_text: str,
    concepts: list[str],
    fallback_summary: str | None = None,
    glossary_groups: list[list[tuple[str, str]]] | None = None,
) -> tuple[float, int, int]:
    lower_resp = response_text.lower()
    resp_norm = _normalize_match_text(response_text)
    resp_toks = tokens(response_text)
    groups = glossary_groups or []
    if concepts:
        matched = 0
        for concept in concepts:
            c_clean = concept.strip().lower()
            if not c_clean:
                continue
            c_toks = tokens(c_clean)
            if c_clean in lower_resp or (c_toks and c_toks.issubset(resp_toks)):
                matched += 1
            elif groups:
                hit, _alias = match_concept_with_glossary(
                    concept, resp_norm, groups, response_text=response_text
                )
                if hit:
                    matched += 1
        total = max(1, len([c for c in concepts if c.strip()]))
        return round(matched / total, 4), matched, total
    sum_toks = tokens(fallback_summary or "")
    if not sum_toks:
        return 0.0, 0, 0
    matched = len(sum_toks & resp_toks)
    total = len(sum_toks)
    return round(matched / total, 4), matched, total


class StudyPilotService:
    """Manages de-identified pilot enrollment, events, 48h quizzes, and honest reports."""

    def __init__(self, study: StudyLedgerService) -> None:
        self.study = study
        self.svc = study.svc
        self.sidecar_path = study.sidecar_path
        self._salt_cache: bytes | None = None
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.sidecar_path), timeout=10.0)
        conn.execute("PRAGMA busy_timeout = 10000;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_PILOT_SCHEMA)
            row = conn.execute("SELECT value FROM study_pilot_meta WHERE key = 'salt_hex'").fetchone()
            if row is None:
                salt_hex = secrets.token_hex(32)
                conn.execute(
                    "INSERT OR IGNORE INTO study_pilot_meta (key, value) VALUES ('salt_hex', ?)",
                    (salt_hex,),
                )
            conn.commit()
        finally:
            conn.close()

    def _salt_bytes(self) -> bytes:
        if self._salt_cache is not None:
            return self._salt_cache
        conn = self._connect()
        try:
            row = conn.execute("SELECT value FROM study_pilot_meta WHERE key = 'salt_hex'").fetchone()
            if row is None:
                raise RuntimeError("study_pilot_meta salt_hex missing")
            salt = bytes.fromhex(str(row["value"]))
            self._salt_cache = salt
            return salt
        finally:
            conn.close()

    def pseudonymize(self, raw_code: str) -> str:
        """Hash a raw participant code using per-DB random-salt HMAC-SHA256 (24 hex chars)."""
        if not isinstance(raw_code, str) or not raw_code.strip():
            raise ValueError("participant_code must be a non-empty string")
        normalized = raw_code.strip().encode("utf-8")
        digest = hmac.new(self._salt_bytes(), normalized, hashlib.sha256).hexdigest()
        return digest[:24]

    def _get_participant(self, conn: sqlite3.Connection, owner: str, course_id: str, participant_hash: str) -> sqlite3.Row | None:
        return conn.execute(
            """SELECT participant_hash, arm, enrolled_at
               FROM study_pilot_participants
               WHERE owner = ? AND course_id = ? AND participant_hash = ?""",
            (owner, course_id, participant_hash),
        ).fetchone()

    def enroll_participant(
        self,
        access: Access,
        participant_code: str,
        *,
        arm: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Idempotently enroll a participant using only their HMAC-SHA256 pseudonym."""
        if arm is not None and arm not in PILOT_ARMS:
            raise ValueError(f"Invalid arm {arm!r}; expected one of {list(PILOT_ARMS)}")
        p_hash = self.pseudonymize(participant_code)
        cid = _course_key(access.project)
        eff_now = float(now if now is not None else time.time())

        conn = self._connect()
        try:
            existing = self._get_participant(conn, access.owner, cid, p_hash)
            if existing is not None:
                return {
                    "participant_hash": str(existing["participant_hash"]),
                    "course_id": cid,
                    "arm": str(existing["arm"]),
                    "enrolled_at": float(existing["enrolled_at"]),
                    "already_enrolled": True,
                }

            chosen_arm = arm
            if chosen_arm is None:
                counts: dict[str, int] = {a: 0 for a in PILOT_ARMS}
                for row in conn.execute(
                    """SELECT arm, COUNT(*) AS cnt
                       FROM study_pilot_participants
                       WHERE owner = ? AND course_id = ?
                       GROUP BY arm""",
                    (access.owner, cid),
                ).fetchall():
                    a_name = str(row["arm"])
                    if a_name in counts:
                        counts[a_name] = int(row["cnt"])
                c0, c1 = counts[PILOT_ARMS[0]], counts[PILOT_ARMS[1]]
                if c0 < c1:
                    chosen_arm = PILOT_ARMS[0]
                elif c1 < c0:
                    chosen_arm = PILOT_ARMS[1]
                else:
                    chosen_arm = PILOT_ARMS[int(p_hash[-1], 16) % 2]

            cur = conn.execute(
                """INSERT OR IGNORE INTO study_pilot_participants (participant_hash, owner, course_id, arm, enrolled_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (p_hash, access.owner, cid, chosen_arm, eff_now),
            )
            conn.commit()
            if cur.rowcount == 0:
                existing = self._get_participant(conn, access.owner, cid, p_hash)
                if existing is not None:
                    return {
                        "participant_hash": str(existing["participant_hash"]),
                        "course_id": cid,
                        "arm": str(existing["arm"]),
                        "enrolled_at": float(existing["enrolled_at"]),
                        "already_enrolled": True,
                    }
            return {
                "participant_hash": p_hash,
                "course_id": cid,
                "arm": chosen_arm,
                "enrolled_at": eff_now,
                "already_enrolled": False,
            }
        finally:
            conn.close()

    def record_event(
        self,
        access: Access,
        participant_hash: str,
        event_type: str,
        *,
        duration_sec: float | None = None,
        metadata: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Record an allowlisted de-identified telemetry event for an enrolled participant."""
        if event_type not in ALLOWED_EVENT_TYPES:
            raise ValueError(f"Unsupported event_type {event_type!r}; allowed: {sorted(ALLOWED_EVENT_TYPES)}")
        if duration_sec is not None:
            if isinstance(duration_sec, bool) or not math.isfinite(float(duration_sec)) or float(duration_sec) < 0.0:
                raise ValueError("duration_sec must be a finite non-negative number")
            dur_val: float | None = round(float(duration_sec), 3)
        else:
            dur_val = None

        meta_obj = metadata if metadata is not None else {}
        if not isinstance(meta_obj, dict):
            raise ValueError("metadata must be a JSON object")
        meta_json = json.dumps(meta_obj, ensure_ascii=False, sort_keys=True, allow_nan=False)
        if len(meta_json.encode("utf-8")) > MAX_METADATA_JSON_BYTES:
            raise ValueError(f"metadata exceeds {MAX_METADATA_JSON_BYTES} bytes")

        cid = _course_key(access.project)
        eff_now = float(now if now is not None else time.time())
        conn = self._connect()
        try:
            participant = self._get_participant(conn, access.owner, cid, participant_hash)
            if participant is None:
                raise ValueError(f"Unknown participant_hash {participant_hash!r} in course {cid!r}")
            cur = conn.execute(
                """INSERT INTO study_pilot_events
                   (owner, course_id, participant_hash, event_type, duration_sec, metadata_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (access.owner, cid, participant_hash, event_type, dur_val, meta_json, eff_now),
            )
            conn.commit()
            return {
                "event_id": int(cur.lastrowid or 0),
                "participant_hash": participant_hash,
                "course_id": cid,
                "event_type": event_type,
                "duration_sec": dur_val,
                "created_at": eff_now,
            }
        finally:
            conn.close()

    def record_closed_book_quiz(
        self,
        access: Access,
        participant_hash: str,
        memory_id: str,
        response_text: str,
        *,
        study_ts: float,
        quiz_ts: float | None = None,
        expected_concepts: Iterable[str] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Score a closed-book quiz deterministically without persisting raw response text."""
        if not isinstance(response_text, str):
            raise ValueError("response_text must be a string")
        if isinstance(study_ts, bool):
            raise ValueError("study_ts must be a numeric timestamp")
        eff_study_ts = float(study_ts)
        eff_now = float(now if now is not None else time.time())
        eff_quiz_ts = float(quiz_ts if quiz_ts is not None else eff_now)
        if not math.isfinite(eff_study_ts) or not math.isfinite(eff_quiz_ts):
            raise ValueError("study_ts and quiz_ts must be finite numbers")
        if eff_quiz_ts < eff_study_ts:
            raise ValueError("quiz_ts must be greater than or equal to study_ts")

        cid = _course_key(access.project)
        fallback_summary: str | None = None
        if expected_concepts is not None:
            concepts = [str(c).strip() for c in expected_concepts if str(c).strip()]
        else:
            live = self.svc.get_memory(access, memory_id, now=eff_quiz_ts)
            if live is None:
                raise ValueError(f"Memory {memory_id!r} is not live for this access")
            fallback_summary = live.summary
            conn_c = self._connect()
            try:
                crow = conn_c.execute(
                    """SELECT key_concepts_json, concepts_auto, text_erased
                       FROM study_cards
                       WHERE owner = ? AND course_id = ? AND memory_id = ?""",
                    (access.owner, cid, memory_id),
                ).fetchone()
            finally:
                conn_c.close()
            if crow is not None:
                raw_list = _review_concepts(crow, live.summary)
                concepts = [str(c).strip() for c in raw_list if str(c).strip()] if isinstance(raw_list, list) else []
            else:
                concepts = []

        glossary_groups: list[list[tuple[str, str]]] = []
        conn_g = self._connect()
        try:
            glossary_groups = load_glossary_equiv_groups(conn_g, access.owner, cid, attached=False)
        finally:
            conn_g.close()

        score, matched_count, total_concepts = _score_concepts(
            response_text, concepts, fallback_summary, glossary_groups=glossary_groups
        )
        elapsed_seconds = eff_quiz_ts - eff_study_ts
        eligible_48h = elapsed_seconds >= 48.0 * 3600.0
        elapsed_hours = round(elapsed_seconds / 3600.0, 2)

        conn = self._connect()
        try:
            participant = self._get_participant(conn, access.owner, cid, participant_hash)
            if participant is None:
                raise ValueError(f"Unknown participant_hash {participant_hash!r} in course {cid!r}")
            arm = str(participant["arm"])
            cur = conn.execute(
                """INSERT INTO study_pilot_quizzes (
                       owner, course_id, participant_hash, memory_id, arm,
                       study_ts, quiz_ts, elapsed_hours, eligible_48h,
                       score, matched_count, total_concepts, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    access.owner,
                    cid,
                    participant_hash,
                    memory_id,
                    arm,
                    eff_study_ts,
                    eff_quiz_ts,
                    elapsed_hours,
                    1 if eligible_48h else 0,
                    score,
                    matched_count,
                    total_concepts,
                    eff_now,
                ),
            )
            conn.commit()
            return {
                "quiz_id": int(cur.lastrowid or 0),
                "participant_hash": participant_hash,
                "course_id": cid,
                "memory_id": memory_id,
                "arm": arm,
                "elapsed_hours": elapsed_hours,
                "eligible_48h": eligible_48h,
                "score": score,
                "matched_count": matched_count,
                "total_concepts": total_concepts,
            }
        finally:
            conn.close()

    def generate_pilot_report(
        self,
        access: Access,
        *,
        data_origin_override: str | None = None,
    ) -> dict[str, Any]:
        """Aggregate descriptive A/B pilot metrics per arm with p_value intentionally omitted."""
        cid = _course_key(access.project)
        conn = self._connect()
        try:
            p_rows = conn.execute(
                "SELECT participant_hash, arm FROM study_pilot_participants WHERE owner = ? AND course_id = ?",
                (access.owner, cid),
            ).fetchall()
            e_rows = conn.execute(
                """SELECT e.event_type, e.duration_sec, p.arm
                   FROM study_pilot_events e
                   JOIN study_pilot_participants p
                     ON p.owner = e.owner AND p.course_id = e.course_id AND p.participant_hash = e.participant_hash
                   WHERE e.owner = ? AND e.course_id = ?""",
                (access.owner, cid),
            ).fetchall()
            q_rows = conn.execute(
                """SELECT arm, eligible_48h, score
                   FROM study_pilot_quizzes
                   WHERE owner = ? AND course_id = ?""",
                (access.owner, cid),
            ).fetchall()
        finally:
            conn.close()

        arms_out: dict[str, dict[str, Any]] = {}
        for arm in PILOT_ARMS:
            n_part = sum(1 for r in p_rows if str(r["arm"]) == arm)
            arm_quizzes = [r for r in q_rows if str(r["arm"]) == arm]
            elig_scores = [float(r["score"]) for r in arm_quizzes if int(r["eligible_48h"]) == 1]
            arm_events = [r for r in e_rows if str(r["arm"]) == arm]
            corr_durs = [
                float(r["duration_sec"])
                for r in arm_events
                if str(r["event_type"]) == "correction_completed" and r["duration_sec"] is not None
            ]
            arms_out[arm] = {
                "n_participants": n_part,
                "n_quizzes_total": len(arm_quizzes),
                "n_quizzes_48h_eligible": len(elig_scores),
                "mean_score_48h": round(statistics.fmean(elig_scores), 4) if elig_scores else None,
                "median_score_48h": round(float(statistics.median(elig_scores)), 4) if elig_scores else None,
                "mean_correction_sec": round(statistics.fmean(corr_durs), 2) if corr_durs else None,
                "quiz_confirmed_count": sum(1 for r in arm_events if str(r["event_type"]) == "quiz_confirmed"),
                "erase_text_count": sum(1 for r in arm_events if str(r["event_type"]) == "erase_text_invoked"),
            }

        total_participants = len(p_rows)
        origin = data_origin_override or ("empty" if total_participants == 0 else "pilot_recorded")
        notice = HONESTY_NOTICE_PILOT_SYNTHETIC if origin == "synthetic_smoke" else HONESTY_NOTICE_PILOT
        return {
            "course_id": cid,
            "data_origin": origin,
            "honesty_notice": notice,
            "total_participants": total_participants,
            "p_value": None,
            "p_value_policy": "not_computed_honest_descriptive_only",
            "arms": arms_out,
        }


def _fmt_cell(val: Any) -> str:
    return "待实测" if val is None else str(val)


def format_pilot_markdown(report: dict[str, Any]) -> str:
    """Format an honest descriptive A/B pilot report as Markdown."""
    arms = report["arms"]
    ctrl = arms[PILOT_ARMS[0]]
    trt = arms[PILOT_ARMS[1]]
    lines = [
        "# StudyLedger 实验三：脱敏校园试点与 48h 闭卷小测报告",
        "",
        f"> **数据来源**：`{report['data_origin']}`  ",
        f"> **诚实声明**：{report['honesty_notice']}",
        "",
        f"- 课程作用域：`{report['course_id']}`",
        f"- 参与总人数（脱敏哈希）：`n = {report['total_participants']}`",
        "- 显著性检验 `p_value`：`None`（`not_computed_honest_descriptive_only`）",
        "",
        "| 指标 | 对照组：直接看摘要 (`control_direct_summary`) | 实验组：护栏主动回忆 (`treatment_guardrail_recall`) |",
        "| --- | :---: | :---: |",
        f"| 脱敏参与人数 (n) | {ctrl['n_participants']} | {trt['n_participants']} |",
        f"| 闭卷小测总数 | {ctrl['n_quizzes_total']} | {trt['n_quizzes_total']} |",
        f"| 满 48h 有效样本数 | {ctrl['n_quizzes_48h_eligible']} | {trt['n_quizzes_48h_eligible']} |",
        f"| 48h 闭卷平均得分 | {_fmt_cell(ctrl['mean_score_48h'])} | {_fmt_cell(trt['mean_score_48h'])} |",
        f"| 48h 闭卷中位得分 | {_fmt_cell(ctrl['median_score_48h'])} | {_fmt_cell(trt['median_score_48h'])} |",
        f"| 平均纠错耗时 (s) | {_fmt_cell(ctrl['mean_correction_sec'])} | {_fmt_cell(trt['mean_correction_sec'])} |",
        f"| 检验后确认永久次数 | {ctrl['quiz_confirmed_count']} | {trt['quiz_confirmed_count']} |",
        f"| 物理擦除调用次数 | {ctrl['erase_text_count']} | {trt['erase_text_count']} |",
        "",
    ]
    return "\n".join(lines)


def run_pilot_smoke() -> dict[str, Any]:
    """Run an isolated synthetic_smoke pilot aggregation check inside a TemporaryDirectory."""
    t0 = 100.0 * DAY
    perms = frozenset(DEFAULT_PERMS)
    with tempfile.TemporaryDirectory(prefix="lm-study-pilot-smoke-") as tmp:
        db_path = Path(tmp) / "pilot.db"
        svc = MemoryService(str(db_path))
        study = StudyLedgerService(svc)
        pilot = StudyPilotService(study)
        for wal_target in (db_path, study.sidecar_path):
            wconn = sqlite3.connect(str(wal_target))
            try:
                wconn.execute("PRAGMA journal_mode=WAL;")
                wconn.execute("PRAGMA synchronous=NORMAL;")
                wconn.execute("PRAGMA busy_timeout=10000;")
            finally:
                wconn.close()

        acc = Access("pilot-smoke", "SmokeLec", "CS-OS-PILOT-SMOKE", perms)
        cap = study.capture_note(
            acc,
            question="缺页中断处理流程",
            raw_transcript="缺页中断发生时从磁盘调入页面更新页表并恢复执行",
            source_key="smoke-pf",
            summary="缺页中断从磁盘调入页面更新页表并恢复执行",
            canonical_key="page-fault",
            key_concepts=["磁盘调入", "更新页表", "恢复执行"],
            now=t0,
            is_demo=True,
        )

        # Explicitly synthetic fixture participants across both arms
        fixtures = [
            ("SYNTH-CTRL-1", PILOT_ARMS[0], "更新页表", 24.5, 50.0),
            ("SYNTH-CTRL-2", PILOT_ARMS[0], "磁盘调入", 19.0, 52.0),
            ("SYNTH-TRT-1", PILOT_ARMS[1], "磁盘调入 更新页表 恢复执行", 15.2, 49.0),
            ("SYNTH-TRT-2", PILOT_ARMS[1], "磁盘调入 更新页表", 16.8, 51.0),
        ]
        for code, arm, resp, corr_sec, delay_hr in fixtures:
            enr = pilot.enroll_participant(acc, code, arm=arm, now=t0)
            ph = enr["participant_hash"]
            pilot.record_event(acc, ph, "correction_completed", duration_sec=corr_sec, now=t0 + 60)
            if arm == PILOT_ARMS[1]:
                pilot.record_event(acc, ph, "quiz_confirmed", now=t0 + 120)
            pilot.record_closed_book_quiz(
                acc,
                ph,
                cap["memory_id"],
                resp,
                study_ts=t0,
                quiz_ts=t0 + delay_hr * 3600.0,
                now=t0 + delay_hr * 3600.0,
            )

        return pilot.generate_pilot_report(acc, data_origin_override="synthetic_smoke")


def build_pilot_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layered-memory-pilot",
        description="De-identified StudyLedger Experiment 3 pilot telemetry and 48h closed-book A/B reporting.",
    )
    parser.add_argument("--smoke", action="store_true", help="Run isolated synthetic_smoke pilot aggregation check")
    parser.add_argument("--db", type=Path, default=None, help="Existing StudyLedger SQLite DB path")
    parser.add_argument("--owner", default="student", help="Owner identity (default: student)")
    parser.add_argument("--course", default="CS-OS-2026Fall", help="Course/project scope")
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown", help="Output format")
    parser.add_argument("--output", type=Path, default=None, help="Optional UTF-8 output file path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_pilot_parser()
    args = parser.parse_args(argv)
    if args.smoke:
        report = run_pilot_smoke()
    elif args.db is not None:
        svc = MemoryService(str(args.db))
        study = StudyLedgerService(svc)
        pilot = StudyPilotService(study)
        acc = Access(args.owner, "PilotCLI", args.course, frozenset(DEFAULT_PERMS))
        report = pilot.generate_pilot_report(acc)
    else:
        parser.error("Provide either --smoke or --db <path>")

    text = json.dumps(report, ensure_ascii=False, indent=2) if args.format == "json" else format_pilot_markdown(report)
    if args.output is not None:
        args.output.write_text(text, encoding="utf-8")
    else:
        _write_stdout_utf8(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
