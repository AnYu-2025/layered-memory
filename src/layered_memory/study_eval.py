"""Reproducible StudyLedger vs flat-RAG evaluation and SQLite scale benchmark.

Supports both:
- An explicitly labeled ``synthetic_smoke`` corpus for fast automated regression
  verification (never represented as real user experiment data), and
- User-supplied JSON course corpora (tagged ``external_corpus``) for real
  Plan B Experiment 1 evaluation and Experiment 2 delete-vs-WAL benchmarking.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import json
import math
import platform
import re
import sqlite3
import sys
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Iterable

from layered_memory.cli import DEFAULT_PERMS
from layered_memory.policy import scan_text
from layered_memory.service import DAY, Access, Detail, MemoryService, tokens
from layered_memory.study_glossary import write_stdout_utf8 as _write_stdout_utf8
from layered_memory.study_guardrail import StudyLedgerService


MAX_BENCH_COUNT = 5000
PLAN_B_MIN_QUOTAS: dict[str, int] = {
    "ocr_cases": 20,
    "errata_cases": 15,
    "distractor_notes": 100,
    "distractor_courses": 2,
    "target_course_notes": 5,
    "cross_course_queries": 5,
    "decay_notes": 6,
}
_PLACEHOLDER_RE = re.compile(r"TODO_|待填写|REPLACE_WITH_REAL", re.IGNORECASE)
_CORPUS_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("id_card", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")),
    ("phone", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("student_id", re.compile(r"(?i)(?:学号|student[_\s\-]?id)[:：\s]*[A-Za-z0-9_\-]{4,24}")),
)
HONESTY_NOTICE_SYNTHETIC = (
    "SYNTHETIC SMOKE CORPUS ONLY: These metrics verify algorithm behavior on a deterministic "
    "built-in test fixture and are NOT real student/user study results."
)
HONESTY_NOTICE_EXTERNAL = (
    "EXTERNAL CORPUS: Metrics reflect the exact user-supplied corpus run inside an isolated "
    "temporary database; verify provenance and sample sizes before citing."
)


class NaiveFlatRagBaseline:
    """Honest in-memory flat lexical-overlap baseline without scope, errata, or decay."""

    def __init__(self) -> None:
        self._docs: list[dict[str, Any]] = []

    def add(self, doc_id: str, course_id: str, text: str) -> None:
        self._docs.append({"id": doc_id, "course_id": course_id, "text": text, "toks": tokens(text)})

    def search(self, query: str, *, limit: int = 5) -> list[dict[str, Any]]:
        q_toks = tokens(query)
        scored: list[tuple[float, int, dict[str, Any]]] = []
        for idx, doc in enumerate(self._docs):
            d_toks = doc["toks"]
            if not q_toks or not d_toks:
                score = 0.0
            else:
                overlap = len(q_toks & d_toks)
                score = overlap / len(q_toks)
            if score > 0.0:
                scored.append((score, idx, doc))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [item[2] for item in scored[: max(1, limit)]]


def _prompt_token_count(texts: Iterable[str]) -> int:
    total = 0
    for txt in texts:
        if txt:
            total += len(tokens(txt))
    return total


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def build_synthetic_smoke_corpus() -> dict[str, Any]:
    """Return a deterministic synthetic smoke corpus explicitly labeled non-real."""
    return {
        "corpus_origin": "synthetic_smoke",
        "target_course": "CS-OS-SMOKE",
        "glossary": [
            {"canonical_key": "tlb-lookup", "term": "TLB", "aliases": ["快表", "Translation Lookaside Buffer"]},
            {"canonical_key": "page-fault", "term": "缺页中断", "aliases": ["Page Fault", "缺页异常"]},
        ],
        "ocr_cases": [
            {
                "canonical_key": "ocr-pf",
                "question": "缺页中断触发后的步骤",
                "typo_token": "缺页中段",
                "raw_transcript": "OCR原文：缺页中段发生时从磁盘调入页面并更新页表",
                "typo_summary": "缺页中段发生时从磁盘调入页面并更新页表",
                "corrected_summary": "缺页中断发生时从磁盘调入页面并更新页表",
                "query": "缺页 磁盘调入 更新页表",
            },
            {
                "canonical_key": "ocr-sem",
                "question": "信号量 P 操作语义",
                "typo_token": "信豪量",
                "raw_transcript": "OCR原文：信豪量执行 P 操作时计数值减一并在小于零时阻塞",
                "typo_summary": "信豪量执行 P 操作时计数值减一并在小于零时阻塞",
                "corrected_summary": "信号量执行 P 操作时计数值减一并在小于零时阻塞",
                "query": "信号量 操作 计数值 阻塞",
            },
            {
                "canonical_key": "ocr-deadlock",
                "question": "死锁产生条件",
                "typo_token": "死所",
                "raw_transcript": "OCR原文：死所需要互斥占有且等待不可抢占和循环等待",
                "typo_summary": "死所需要互斥占有且等待不可抢占和循环等待",
                "corrected_summary": "死锁需要互斥占有且等待不可抢占和循环等待",
                "query": "互斥 不可抢占 循环等待",
            },
            {
                "canonical_key": "ocr-inode",
                "question": "索引节点 inode 作用",
                "typo_token": "缩引节点",
                "raw_transcript": "OCR原文：缩引节点保存文件权限大小及磁盘块指针",
                "typo_summary": "缩引节点保存文件权限大小及磁盘块指针",
                "corrected_summary": "索引节点保存文件权限大小及磁盘块指针",
                "query": "文件权限 磁盘块 指针",
            },
        ],
        "errata_cases": [
            {
                "canonical_key": "errata-tlb",
                "question": "TLB 未命中如何处理？",
                "old_summary": "TLB 未命中直接终止进程报错段错误 oldmarker",
                "old_marker": "oldmarker",
                "new_summary": "TLB 未命中先查内存多级页表再回填 TLB newmarker",
                "new_marker": "newmarker",
                "query": "TLB 未命中 处理",
            },
            {
                "canonical_key": "errata-sched",
                "question": "时间片轮转 RR 公平性",
                "old_summary": "时间片轮转越大响应越快且不会退化 oldsched",
                "old_marker": "oldsched",
                "new_summary": "时间片轮转过大退化为先来先服务 FCFS newsched",
                "new_marker": "newsched",
                "query": "时间片轮转 退化",
            },
            {
                "canonical_key": "errata-banker",
                "question": "银行家算法目的",
                "old_summary": "银行家算法用于死锁检测并强制杀死进程 oldbank",
                "old_marker": "oldbank",
                "new_summary": "银行家算法用于死锁避免并检查安全序列 newbank",
                "new_marker": "newbank",
                "query": "银行家算法 死锁 安全序列",
            },
            {
                "canonical_key": "errata-thrash",
                "question": "工作集模型作用",
                "old_summary": "工作集模型只统计磁盘碎片数量 oldwork",
                "old_marker": "oldwork",
                "new_summary": "工作集模型用于预估活跃页面抑制抖动 newwork",
                "new_marker": "newwork",
                "query": "工作集模型 作用 抖动",
            },
        ],
        "target_course_notes": [
            {"canonical_key": "tc-1", "summary": "进程调度算法包括时间片轮转和多级反馈队列"},
            {"canonical_key": "tc-2", "summary": "进程调度需要权衡响应时间与吞吐率指标"},
            {"canonical_key": "tc-3", "summary": "多级反馈队列兼顾短作业优先和交互进程调度"},
            {"canonical_key": "tc-4", "summary": "上下文切换保存进程控制块寄存器和内核栈"},
            {"canonical_key": "tc-5", "summary": "实时调度常用速率单调调度和最早截止期优先"},
        ],
        "distractor_notes": [
            {"course_id": "CS-NET", "summary": "进程调度 数据包 路由器 队列拥塞控制 1"},
            {"course_id": "CS-NET", "summary": "进程调度 传输层 TCP 拥塞窗口 多级反馈 2"},
            {"course_id": "CS-NET", "summary": "进程调度 响应时间 吞吐率 套接字编程 3"},
            {"course_id": "CS-NET", "summary": "进程调度 流量控制 滑动窗口 拥塞控制 4"},
            {"course_id": "CS-DB", "summary": "进程调度 事务隔离级别 锁等待 吞吐率 5"},
            {"course_id": "CS-DB", "summary": "进程调度 索引 B+树 缓冲区置换策略 6"},
            {"course_id": "CS-DB", "summary": "进程调度 多版本并发控制 响应时间 7"},
            {"course_id": "CS-DB", "summary": "进程调度 查询优化器 代价估算 多级队列 8"},
            {"course_id": "CS-NET", "summary": "HTTP 缓存控制 ETag 与条件请求 9"},
            {"course_id": "CS-NET", "summary": "DNS 递归查询与权威域名服务器 10"},
            {"course_id": "CS-DB", "summary": "关系代数投影选择与连接算子 11"},
            {"course_id": "CS-DB", "summary": "数据库 WAL 预写日志崩溃恢复 12"},
        ],
        "cross_course_queries": [
            "进程调度 响应时间 吞吐率",
            "进程调度 多级反馈队列",
        ],
        "decay_notes": [
            {"canonical_key": "dec-1", "summary": "课堂临时备注 调度实验环境版本号旧信息 alpha one two three", "permanent": False},
            {"canonical_key": "dec-2", "summary": "课堂临时备注 调度实验提交压缩包命名旧规则 beta four five six", "permanent": False},
            {"canonical_key": "dec-3", "summary": "课堂临时备注 调度实验机房座位临时调整说明 gamma seven eight", "permanent": False},
            {"canonical_key": "dec-4", "summary": "课堂临时备注 调度实验助教答疑时间临时更改 delta nine ten", "permanent": False},
            {"canonical_key": "dec-5", "summary": "课堂临时备注 调度实验报告字体行距参考提示 epsilon", "permanent": False},
            {"canonical_key": "dec-perm", "summary": "核心定理 调度实验核心原则是保障交互响应与避免饥饿", "permanent": True},
        ],
        "decay_query": "调度实验",
    }


def validate_eval_corpus(corpus: Any) -> dict[str, Any]:
    if not isinstance(corpus, dict):
        raise ValueError("eval corpus must be a JSON object")
    required_lists = (
        "ocr_cases",
        "errata_cases",
        "target_course_notes",
        "distractor_notes",
        "cross_course_queries",
        "decay_notes",
    )
    for key in required_lists:
        val = corpus.get(key)
        if not isinstance(val, list) or not val:
            raise ValueError(f"eval corpus field {key!r} must be a non-empty list")
    if not isinstance(corpus.get("target_course"), str) or not corpus["target_course"].strip():
        raise ValueError("eval corpus field 'target_course' must be a non-empty string")
    if not isinstance(corpus.get("decay_query"), str) or not corpus["decay_query"].strip():
        raise ValueError("eval corpus field 'decay_query' must be a non-empty string")
    return corpus


def load_corpus_file(path: Path | str) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    validated = validate_eval_corpus(data)
    out = dict(validated)
    out["corpus_origin"] = "external_corpus"
    return out


def _iter_corpus_strings(obj: Any, prefix: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(obj, str):
        yield prefix or "$", obj
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            yield from _iter_corpus_strings(v, sub)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            sub = f"{prefix}[{idx}]"
            yield from _iter_corpus_strings(item, sub)


def check_plan_b_quotas(corpus: Mapping[str, Any]) -> dict[str, Any]:
    """Check Plan B Section 6.2 sample quotas, template placeholders, and PII/secret hygiene."""
    data = validate_eval_corpus(dict(corpus))
    target_course = str(data["target_course"]).strip()
    distractor_courses = {
        str(item.get("course_id") or "").strip()
        for item in data["distractor_notes"]
        if isinstance(item, Mapping)
    } - {"", target_course}
    decay_perm = sum(
        1 for item in data["decay_notes"] if isinstance(item, Mapping) and bool(item.get("permanent"))
    )
    decay_eph = sum(
        1 for item in data["decay_notes"] if isinstance(item, Mapping) and not bool(item.get("permanent"))
    )
    counts: dict[str, int] = {
        "ocr_cases": len(data["ocr_cases"]),
        "errata_cases": len(data["errata_cases"]),
        "distractor_notes": len(data["distractor_notes"]),
        "distractor_courses": len(distractor_courses),
        "target_course_notes": len(data["target_course_notes"]),
        "cross_course_queries": len(data["cross_course_queries"]),
        "decay_notes": len(data["decay_notes"]),
        "decay_permanent_count": decay_perm,
        "decay_ephemeral_count": decay_eph,
    }
    unmet: list[str] = []
    for key, minimum in PLAN_B_MIN_QUOTAS.items():
        if counts.get(key, 0) < minimum:
            unmet.append(f"{key}: {counts.get(key, 0)} < {minimum}")
    if decay_perm < 1:
        unmet.append("decay_permanent_count: 0 < 1")
    if decay_eph < 1:
        unmet.append("decay_ephemeral_count: 0 < 1")

    placeholder_hits: list[str] = []
    privacy_findings: list[dict[str, Any]] = []
    for field_path, text in _iter_corpus_strings(data):
        if not text:
            continue
        if _PLACEHOLDER_RE.search(text):
            placeholder_hits.append(field_path)
        for rule_name, pattern in _CORPUS_PII_PATTERNS:
            hits = pattern.findall(text)
            if hits:
                privacy_findings.append({"path": field_path, "rule": rule_name, "count": len(hits)})
        secret_matches = scan_text(text)
        if secret_matches:
            rule_counts: dict[str, int] = {}
            for m in secret_matches:
                rule_counts[m.rule] = rule_counts.get(m.rule, 0) + 1
            for rule_name, cnt in sorted(rule_counts.items()):
                privacy_findings.append({"path": field_path, "rule": rule_name, "count": cnt})

    ready = not unmet and not placeholder_hits and not privacy_findings
    return {
        "ready": ready,
        "target_course": target_course,
        "counts": counts,
        "quotas": dict(PLAN_B_MIN_QUOTAS),
        "unmet_quotas": unmet,
        "placeholder_hits": placeholder_hits,
        "privacy_findings": privacy_findings,
        "honesty_notice": (
            "PLAN B QUOTA & HYGIENE CHECK: Validates minimum sample sizes, unreplaced placeholders, "
            "and secret/PII hygiene without echoing raw sensitive text."
        ),
    }


def format_quota_markdown(report: Mapping[str, Any]) -> str:
    status = "READY" if report.get("ready") else "NOT READY"
    lines = [
        f"# 方案 B 实验一语料就绪检查（{status}）",
        "",
        f"> {report.get('honesty_notice', '')}",
        "",
        f"- 目标课程：`{report.get('target_course', '')}`",
        "",
        "| 检查项 | 当前数量 | 方案 B 最低要求 | 状态 |",
        "| --- | ---: | ---: | :---: |",
    ]
    counts = report.get("counts") or {}
    quotas = report.get("quotas") or {}
    for key, minimum in quotas.items():
        actual = int(counts.get(key, 0))
        ok = "OK" if actual >= int(minimum) else "不足"
        lines.append(f"| `{key}` | {actual} | {minimum} | {ok} |")
    lines.append(f"| `decay_permanent_count` | {counts.get('decay_permanent_count', 0)} | 1 | {'OK' if int(counts.get('decay_permanent_count', 0)) >= 1 else '不足'} |")
    lines.append(f"| `decay_ephemeral_count` | {counts.get('decay_ephemeral_count', 0)} | 1 | {'OK' if int(counts.get('decay_ephemeral_count', 0)) >= 1 else '不足'} |")
    placeholders = list(report.get("placeholder_hits") or [])
    privacy = list(report.get("privacy_findings") or [])
    lines.extend(["", f"- 未替换模板占位符：{len(placeholders)} 处"])
    for item in placeholders[:20]:
        lines.append(f"  - `{item}`")
    lines.append(f"- 隐私 / 密钥风险项：{len(privacy)} 项（不回显原文）")
    for item in privacy[:20]:
        lines.append(f"  - `{item['path']}` (`{item['rule']}`, count={item['count']})")
    return "\n".join(lines) + "\n"


def _sanitize_md_code(value: Any) -> str:
    """Keep inline Markdown code spans single-line and free of raw backticks."""
    return str(value).replace("\r", " ").replace("\n", " ").replace("`", "'").strip()


def format_benchmark_markdown(bench_report: Mapping[str, Any]) -> str:
    """Format a standalone delete-vs-WAL SQLite scale benchmark as Markdown."""
    lines = ["## SQLite delete vs WAL 规模微基准", ""]
    dev_meta = bench_report.get("device_meta") or {}
    if dev_meta:
        meta_desc = " / ".join(f"{_sanitize_md_code(k)}={_sanitize_md_code(v)}" for k, v in dev_meta.items())
        lines.extend([f"- 测试设备信息：`{meta_desc}`", ""])
    lines.extend([
        "| 模式 | 条数 | 应用层重开初始化 ms | 写入 ms/条 | 检索 P50 ms | 检索 P95 ms | +30d 衰减 ms | 主库字节 | 旁路库字节 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for row in bench_report.get("results") or []:
        lines.append(
            f"| `{row['journal_mode']}` | {row['count']} | {row.get('cold_start_ms', 0.0)} | "
            f"{row['record_ms_per_item']} | "
            f"{row['search_p50_ms']} | {row['search_p95_ms']} | {row['decay_30d_ms']} | "
            f"{row['primary_db_bytes']} | {row['sidecar_db_bytes']} |"
        )
    lines.extend([
        "",
        "> 注：`应用层重开初始化 ms`（`cold_start_ms`）为同进程热页缓存下的重新打开初始化耗时。",
        "",
    ])
    return "\n".join(lines)


def run_controlled_eval(corpus: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run controlled StudyLedger vs NaiveFlatRagBaseline evaluation in an isolated temp dir."""
    data = validate_eval_corpus(build_synthetic_smoke_corpus() if corpus is None else corpus)
    origin = str(data.get("corpus_origin") or "external_corpus")
    notice = HONESTY_NOTICE_SYNTHETIC if origin == "synthetic_smoke" else HONESTY_NOTICE_EXTERNAL
    target_course = str(data["target_course"])
    t0 = 100.0 * DAY

    baseline = NaiveFlatRagBaseline()

    with tempfile.TemporaryDirectory(prefix="lm-study-eval-") as tmp:
        db_path = Path(tmp) / "eval.db"
        svc = MemoryService(str(db_path))
        study = StudyLedgerService(svc)
        # Temp-only WAL + NORMAL sync keeps Windows NTFS eval runs fast without
        # altering MemoryService's default journal mode or run_scale_benchmark().
        for wal_target in (db_path, study.sidecar_path):
            wconn = sqlite3.connect(str(wal_target))
            try:
                wconn.execute("PRAGMA journal_mode=WAL;")
                wconn.execute("PRAGMA synchronous=NORMAL;")
                wconn.execute("PRAGMA busy_timeout=10000;")
            finally:
                wconn.close()
        perms = frozenset(DEFAULT_PERMS)
        acc = Access("eval-owner", "EvalLec", target_course, perms)

        for g in data.get("glossary") or []:
            study.glossary.upsert_term(
                "eval-owner",
                target_course,
                str(g["canonical_key"]),
                str(g["term"]),
                [str(a) for a in (g.get("aliases") or [])],
                now=t0,
            )

        # Group A: OCR typo capture -> dual-column correction
        ocr_cases = data["ocr_cases"]
        for i, case in enumerate(ocr_cases):
            cap = study.capture_note(
                acc,
                question=str(case["question"]),
                raw_transcript=str(case["raw_transcript"]),
                source_key=f"ocr-{i}",
                summary=str(case["typo_summary"]),
                canonical_key=str(case["canonical_key"]),
                now=t0,
            )
            study.correct_note(
                acc,
                cap["memory_id"],
                cap["version"],
                new_summary=str(case["corrected_summary"]),
                reason="eval-correction",
                now=t0 + 60,
            )
            # Flat RAG appends corrected chunk alongside raw OCR chunk
            baseline.add(f"ocr-raw-{i}", target_course, str(case["typo_summary"]))
            baseline.add(f"ocr-cor-{i}", target_course, str(case["corrected_summary"]))

        ocr_base_err = 0
        ocr_sl_err = 0
        for case in ocr_cases:
            typo = str(case["typo_token"])
            q = str(case["query"])
            b_hits = baseline.search(q, limit=3)
            if any(typo in h["text"] for h in b_hits):
                ocr_base_err += 1
            s_hits = study.glossary.hybrid_search(svc, acc, q, limit=3, now=t0 + 120).hits
            if any(typo in (h.hit.summary or "") for h in s_hits):
                ocr_sl_err += 1

        # Group B: Errata conflict arbitration
        errata_cases = data["errata_cases"]
        for i, case in enumerate(errata_cases):
            old_cap = study.capture_note(
                acc,
                question=str(case["question"]),
                raw_transcript=str(case["old_summary"]),
                source_key=f"err-old-{i}",
                summary=str(case["old_summary"]),
                canonical_key=str(case["canonical_key"]),
                now=t0,
            )
            svc.confirm_memory(acc, old_cap["memory_id"], old_cap["version"], include_summary=True, now=t0)
            study.submit_errata(
                acc,
                canonical_key=str(case["canonical_key"]),
                question=str(case["question"]),
                raw_errata_text=str(case["new_summary"]),
                source_key=f"err-new-{i}",
                new_summary=str(case["new_summary"]),
                evidence_key=f"ev-{i}",
                verified_at=t0 + 5 * DAY,
                now=t0 + 5 * DAY,
            )
            baseline.add(f"err-old-{i}", target_course, str(case["old_summary"]))
            baseline.add(f"err-new-{i}", target_course, str(case["new_summary"]))

        err_base_ok = 0
        err_sl_ok = 0
        for case in errata_cases:
            q = str(case["query"])
            new_m = str(case["new_marker"])
            old_m = str(case["old_marker"])
            b_top = baseline.search(q, limit=1)
            if b_top and new_m in b_top[0]["text"] and old_m not in b_top[0]["text"]:
                err_base_ok += 1
            s_top = study.glossary.hybrid_search(svc, acc, q, limit=1, now=t0 + 5 * DAY).hits
            if s_top and new_m in (s_top[0].hit.summary or "") and old_m not in (s_top[0].hit.summary or ""):
                err_sl_ok += 1

        # Group C: Cross-course distractor isolation (Precision@5)
        for i, note in enumerate(data["target_course_notes"]):
            study.capture_note(
                acc,
                question=f"tc-{i}",
                raw_transcript=str(note["summary"]),
                source_key=f"tc-{i}",
                summary=str(note["summary"]),
                canonical_key=str(note["canonical_key"]),
                now=t0,
            )
            baseline.add(f"tc-{i}", target_course, str(note["summary"]))
        for i, note in enumerate(data["distractor_notes"]):
            dist_course = str(note["course_id"])
            dist_acc = Access("eval-owner", "DistLec", dist_course, perms)
            study.capture_note(
                dist_acc,
                question=f"dist-{i}",
                raw_transcript=str(note["summary"]),
                source_key=f"dist-{i}",
                summary=str(note["summary"]),
                canonical_key=f"dist-{i}",
                now=t0,
            )
            baseline.add(f"dist-{i}", dist_course, str(note["summary"]))

        # Build lookup of StudyLedger memory_ids belonging to target course
        tc_ids = {
            c["memory_id"]
            for c in study.get_workspace_snapshot(acc, now=t0)["cards"]
        }
        p5_base_scores: list[float] = []
        p5_sl_scores: list[float] = []
        # Precision@5 = TP / len(returned[:5]) (standard precision; zero when empty).
        for q in data["cross_course_queries"]:
            b5 = baseline.search(str(q), limit=5)
            p5_base_scores.append(
                (sum(1 for h in b5 if h["course_id"] == target_course) / len(b5)) if b5 else 0.0
            )
            s5 = study.glossary.hybrid_search(svc, acc, str(q), limit=5, now=t0).hits
            p5_sl_scores.append(
                (sum(1 for h in s5 if h.hit.memory_id in tc_ids) / len(s5)) if s5 else 0.0
            )

        # Group D: Prompt token reduction before vs after 90-day decay
        dec_course = f"{target_course}-DECAY"
        dec_acc = Access("eval-owner", "DecLec", dec_course, perms)
        dec_baseline = NaiveFlatRagBaseline()
        for i, note in enumerate(data["decay_notes"]):
            cap = study.capture_note(
                dec_acc,
                question=f"dec-{i}",
                raw_transcript=str(note["summary"]),
                source_key=f"dec-{i}",
                summary=str(note["summary"]),
                canonical_key=str(note["canonical_key"]),
                now=t0,
            )
            if note.get("permanent"):
                svc.confirm_memory(dec_acc, cap["memory_id"], cap["version"], include_summary=True, now=t0)
            dec_baseline.add(f"dec-{i}", dec_course, str(note["summary"]))

        dq = str(data["decay_query"])
        b_before = _prompt_token_count(h["text"] for h in dec_baseline.search(dq, limit=10))
        sl_before = _prompt_token_count(
            h.hit.summary or ""
            for h in study.glossary.hybrid_search(svc, dec_acc, dq, limit=10, now=t0).hits
        )
        svc.run_decay(dec_acc, now=t0 + 91 * DAY, project=dec_course)
        b_after = _prompt_token_count(h["text"] for h in dec_baseline.search(dq, limit=10))
        sl_after = _prompt_token_count(
            h.hit.summary or ""
            for h in study.glossary.hybrid_search(svc, dec_acc, dq, limit=10, now=t0 + 91 * DAY).hits
        )

    return {
        "corpus_origin": origin,
        "honesty_notice": notice,
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "case_counts": {
            "ocr_cases": len(ocr_cases),
            "errata_cases": len(errata_cases),
            "target_course_notes": len(data["target_course_notes"]),
            "distractor_notes": len(data["distractor_notes"]),
            "decay_notes": len(data["decay_notes"]),
        },
        "metrics": {
            "ocr_error_recurrence_rate": {
                "baseline_flat_rag": round(ocr_base_err / len(ocr_cases), 4),
                "studyledger": round(ocr_sl_err / len(ocr_cases), 4),
            },
            "errata_latest_hit_rate": {
                "baseline_flat_rag": round(err_base_ok / len(errata_cases), 4),
                "studyledger": round(err_sl_ok / len(errata_cases), 4),
            },
            "cross_course_precision_at_5": {
                "baseline_flat_rag": round(sum(p5_base_scores) / len(p5_base_scores), 4),
                "studyledger": round(sum(p5_sl_scores) / len(p5_sl_scores), 4),
            },
            "prompt_tokens_before_decay": {
                "baseline_flat_rag": b_before,
                "studyledger": sl_before,
            },
            "prompt_tokens_after_90d_decay": {
                "baseline_flat_rag": b_after,
                "studyledger": sl_after,
            },
        },
    }


def run_scale_benchmark(
    counts: Iterable[int] = (50, 200),
    *,
    compare_wal: bool = True,
    device_meta: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Measure real record/search/decay latency and DB size in delete vs WAL modes."""
    count_list = [int(c) for c in counts]
    if not count_list:
        raise ValueError("counts must not be empty")
    for c in count_list:
        if c < 1 or c > MAX_BENCH_COUNT:
            raise ValueError(f"benchmark count {c} out of range [1, {MAX_BENCH_COUNT}]")

    modes = ("delete", "wal") if compare_wal else ("delete",)
    results: list[dict[str, Any]] = []
    t0 = 100.0 * DAY
    perms = frozenset(DEFAULT_PERMS)

    with tempfile.TemporaryDirectory(prefix="lm-study-bench-") as tmp:
        for mode in modes:
            for n in count_list:
                db_path = Path(tmp) / f"bench_{mode}_{n}.db"
                svc = MemoryService(str(db_path))
                if mode == "wal":
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("PRAGMA journal_mode=WAL;")
                        conn.execute("PRAGMA busy_timeout=10000;")
                    finally:
                        conn.close()
                study = StudyLedgerService(svc)
                acc = Access("bench-owner", "BenchLec", "CS-BENCH", perms)

                t_rec_start = time.perf_counter()
                for i in range(n):
                    study.capture_note(
                        acc,
                        question=f"概念 {i}",
                        raw_transcript=f"第 {i} 条虚拟内存分页转换与调度笔记",
                        source_key=f"b-{i}",
                        summary=f"第 {i} 条虚拟内存分页转换与调度笔记",
                        canonical_key=f"bk-{i}",
                        details=[Detail("note_ext", "补充", f"补充细节 {i}", depth=4)],
                        now=t0,
                    )
                rec_ms = (time.perf_counter() - t_rec_start) * 1000.0

                search_samples_ms: list[float] = []
                for q in ("虚拟内存 分页", "调度笔记", "转换 虚拟内存", "分页 调度", "概念 0"):
                    for _ in range(4):
                        ts = time.perf_counter()
                        svc.search(acc, q, limit=10, now=t0)
                        search_samples_ms.append((time.perf_counter() - ts) * 1000.0)

                t_dec_start = time.perf_counter()
                acts = svc.run_decay(acc, now=t0 + 30 * DAY, project="CS-BENCH")
                dec_ms = (time.perf_counter() - t_dec_start) * 1000.0

                t_cold_start = time.perf_counter()
                fresh_svc = MemoryService(str(db_path))
                _ = StudyLedgerService(fresh_svc)
                cold_ms = (time.perf_counter() - t_cold_start) * 1000.0

                results.append({
                    "journal_mode": mode,
                    "count": n,
                    "cold_start_ms": round(cold_ms, 3),
                    "record_total_ms": round(rec_ms, 2),
                    "record_ms_per_item": round(rec_ms / n, 3),
                    "search_p50_ms": round(_percentile(search_samples_ms, 50), 3),
                    "search_p95_ms": round(_percentile(search_samples_ms, 95), 3),
                    "decay_30d_ms": round(dec_ms, 2),
                    "decay_30d_actions": len(acts),
                    "primary_db_bytes": db_path.stat().st_size,
                    "sidecar_db_bytes": study.sidecar_path.stat().st_size,
                })

    clean_meta = {
        str(k): str(v).strip()
        for k, v in (device_meta or {}).items()
        if str(v).strip()
    }
    return {
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "cold_start_note": "in-process reopen/init latency under warm OS page cache",
        "device_meta": clean_meta,
        "results": results,
    }


def format_eval_markdown(
    eval_report: dict[str, Any],
    bench_report: dict[str, Any] | None = None,
) -> str:
    m = eval_report["metrics"]
    lines = [
        "# StudyLedger 可控对照评测报告",
        "",
        f"> **语料来源**：`{eval_report['corpus_origin']}`  ",
        f"> **诚实声明**：{eval_report['honesty_notice']}",
        "",
        f"- 运行环境：`{eval_report['platform']}` / Python `{eval_report['python_version']}`",
        f"- 样本规模：`{json.dumps(eval_report['case_counts'], ensure_ascii=False)}`",
        "",
        "## 一、对照指标（Naive Flat RAG vs StudyLedger）",
        "",
        "| 指标 | Naive Flat RAG 基线 | StudyLedger |",
        "| --- | :---: | :---: |",
        f"| OCR 纠错后错误复发率（越低越好） | {m['ocr_error_recurrence_rate']['baseline_flat_rag']:.4f} | {m['ocr_error_recurrence_rate']['studyledger']:.4f} |",
        f"| 勘误冲突最新证据命中率（越高越好） | {m['errata_latest_hit_rate']['baseline_flat_rag']:.4f} | {m['errata_latest_hit_rate']['studyledger']:.4f} |",
        f"| 跨课干扰 Precision@5（越高越好） | {m['cross_course_precision_at_5']['baseline_flat_rag']:.4f} | {m['cross_course_precision_at_5']['studyledger']:.4f} |",
        f"| 衰减前 Prompt Token 数 | {m['prompt_tokens_before_decay']['baseline_flat_rag']} | {m['prompt_tokens_before_decay']['studyledger']} |",
        f"| 90 天衰减后 Prompt Token 数 | {m['prompt_tokens_after_90d_decay']['baseline_flat_rag']} | {m['prompt_tokens_after_90d_decay']['studyledger']} |",
        "",
    ]
    if bench_report is not None:
        lines.extend([
            "## 二、" + format_benchmark_markdown(bench_report).lstrip("# ").strip(),
            "",
        ])
    return "\n".join(lines)


def build_eval_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layered-memory-eval",
        description="Run reproducible StudyLedger vs flat-RAG evaluation and SQLite delete/WAL benchmarks.",
    )
    parser.add_argument("--corpus", type=Path, default=None, help="Optional JSON corpus path (default: synthetic_smoke)")
    parser.add_argument("--check-quotas", action="store_true", help="Validate Plan B quotas, placeholders, and PII/secret hygiene, then exit (0=ready, 1=not ready)")
    parser.add_argument("--bench-counts", default="50,200", help="Comma-separated counts for SQLite benchmark")
    parser.add_argument("--no-bench", action="store_true", help="Skip the SQLite delete vs WAL benchmark")
    parser.add_argument("--device-model", default="", help="Optional real test device model label")
    parser.add_argument("--device-soc", default="", help="Optional test device SoC label")
    parser.add_argument("--device-ram", default="", help="Optional test device RAM label")
    parser.add_argument("--device-os", default="", help="Optional test device OS label")
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown", help="Output format")
    parser.add_argument("--output", type=Path, default=None, help="Optional UTF-8 output file path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_eval_parser()
    args = parser.parse_args(argv)
    corpus = load_corpus_file(args.corpus) if args.corpus is not None else None
    if args.check_quotas:
        target = build_synthetic_smoke_corpus() if corpus is None else corpus
        quota_report = check_plan_b_quotas(target)
        if args.format == "json":
            text = json.dumps(quota_report, ensure_ascii=False, indent=2)
        else:
            text = format_quota_markdown(quota_report)
        if args.output is not None:
            args.output.write_text(text, encoding="utf-8")
        else:
            _write_stdout_utf8(text)
        return 0 if quota_report["ready"] else 1
    eval_report = run_controlled_eval(corpus)
    bench_report: dict[str, Any] | None = None
    if not args.no_bench:
        counts = [int(p.strip()) for p in str(args.bench_counts).split(",") if p.strip()]
        device_meta = {
            "model": str(args.device_model),
            "soc": str(args.device_soc),
            "ram": str(args.device_ram),
            "os": str(args.device_os),
        }
        bench_report = run_scale_benchmark(counts, compare_wal=True, device_meta=device_meta)

    if args.format == "json":
        text = json.dumps({"eval": eval_report, "benchmark": bench_report}, ensure_ascii=False, indent=2)
    else:
        text = format_eval_markdown(eval_report, bench_report)

    if args.output is not None:
        args.output.write_text(text, encoding="utf-8")
    else:
        _write_stdout_utf8(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
