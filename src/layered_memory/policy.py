"""Declarative policy, retention quota, and secret/PII hygiene guard.

Zero-dependency, strictly read-only companion over a MemoryService database.
Never writes memory rows and never creates ``memory_links`` or
``memory_audit_log``. Visibility, expiry, owner, scope, project, session,
and L1 summary redaction always go through public ``MemoryService`` APIs.
Findings and reports never echo raw secret values or L2 field text.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import math
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from layered_memory.audit import AUDIT_TABLE, verify_chain
from layered_memory.service import (
    Access,
    MemoryService,
    stamp,
)


DEFAULT_MAX_BYTES = 1_048_576
MAX_CUSTOM_RULES = 16
MAX_CUSTOM_PATTERN_CHARS = 256
MAX_RULE_NAME_BYTES = 64
MAX_SCAN_MEMORIES = 2000
MAX_VIOLATIONS = 1000
VALID_SCOPES = frozenset({"user", "project", "session"})
VALID_SEVERITIES = frozenset({"error", "warning"})
POLICY_KEYS = frozenset({
    "max_memories",
    "max_memories_per_scope",
    "max_unconfirmed_ratio",
    "require_expiry_scopes",
    "max_ttl_seconds",
    "scan_secrets",
    "require_audit_chain_intact",
})
_RULE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")

# Built-in detectors. Patterns stay in this module; findings never include
# the matched substring.
_BUILTIN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{40,}")),
    ("github_token", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("api_sk", re.compile(r"sk-(?:ant-)?[A-Za-z0-9_\-]{16,}")),
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----"
            r"(?:[\s\S]{0,65536}?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----)?"
        ),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")),
    (
        "password_assignment",
        re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S+"),
    ),
    (
        "api_key_assignment",
        re.compile(r"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key)\s*[:=]\s*\S+"),
    ),
)


def _connect_ro(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.row_factory = sqlite3.Row
    return conn


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _require_text(text: Any, *, max_bytes: int) -> str:
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if "\x00" in text:
        raise ValueError("text contains NUL bytes")
    encoded = text.encode("utf-8")
    if len(encoded) > max_bytes:
        raise ValueError(f"text exceeds {max_bytes} UTF-8 bytes")
    return text


def _require_max_bytes(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("max_bytes must be a positive integer")
    if value < 1 or value > DEFAULT_MAX_BYTES:
        raise ValueError(f"max_bytes must be an integer in [1, {DEFAULT_MAX_BYTES}]")
    return value


def _require_rule_name(value: Any) -> str:
    if not isinstance(value, str) or not _RULE_NAME_RE.fullmatch(value):
        raise ValueError("custom rule name must be an identifier")
    if len(value.encode("utf-8")) > MAX_RULE_NAME_BYTES:
        raise ValueError(f"custom rule name exceeds {MAX_RULE_NAME_BYTES} UTF-8 bytes")
    return value


def _compile_custom_rules(
    custom_rules: Any,
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    if custom_rules is None:
        return ()
    items: list[tuple[Any, Any]] = []
    if isinstance(custom_rules, Mapping):
        items = list(custom_rules.items())
    elif isinstance(custom_rules, Sequence) and not isinstance(custom_rules, (str, bytes)):
        for entry in custom_rules:
            if isinstance(entry, Mapping):
                items.append((entry.get("name"), entry.get("pattern")))
            elif isinstance(entry, Sequence) and not isinstance(entry, (str, bytes)) and len(entry) == 2:
                items.append((entry[0], entry[1]))
            else:
                raise ValueError("custom_rules entries must be name/pattern pairs")
    else:
        raise ValueError("custom_rules must be a mapping or a list of rules")
    if len(items) > MAX_CUSTOM_RULES:
        raise ValueError(f"custom_rules exceeds {MAX_CUSTOM_RULES} entries")
    compiled: list[tuple[str, re.Pattern[str]]] = []
    seen: set[str] = set()
    builtin_names = {name for name, _pattern in _BUILTIN_RULES}
    for raw_name, raw_pattern in items:
        name = _require_rule_name(raw_name)
        if name in seen or name in builtin_names:
            raise ValueError(f"duplicate custom rule name {name!r}")
        if not isinstance(raw_pattern, str):
            raise ValueError(f"custom rule {name!r} pattern must be a string")
        if not raw_pattern:
            raise ValueError(f"custom rule {name!r} pattern is empty")
        if len(raw_pattern) > MAX_CUSTOM_PATTERN_CHARS:
            raise ValueError(
                f"custom rule {name!r} pattern exceeds {MAX_CUSTOM_PATTERN_CHARS} characters"
            )
        try:
            compiled.append((name, re.compile(raw_pattern)))
        except re.error as exc:
            raise ValueError(f"invalid custom regex for rule {name!r}") from exc
        seen.add(name)
    return tuple(compiled)


def _iter_matches(
    text: str,
    rules: Iterable[tuple[str, re.Pattern[str]]],
) -> list[ScanMatch]:
    found: list[ScanMatch] = []
    for name, pattern in rules:
        for match in pattern.finditer(text):
            start, end = match.span()
            if end <= start:
                continue
            found.append(ScanMatch(rule=name, start=start, end=end))
    found.sort(key=lambda item: (item.start, -(item.end - item.start), item.rule))
    selected: list[ScanMatch] = []
    occupied_until = -1
    for item in found:
        if item.start < occupied_until:
            continue
        selected.append(item)
        occupied_until = item.end
    selected.sort(key=lambda item: (item.start, item.end, item.rule))
    return selected


@dataclass(frozen=True)
class ScanMatch:
    """A secret-pattern hit. Never stores the matched raw substring."""

    rule: str
    start: int
    end: int

    def to_dict(self) -> dict[str, Any]:
        payload = {"rule": self.rule, "start": self.start, "end": self.end}
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


def scan_text(
    text: str,
    custom_rules: Any = None,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> list[ScanMatch]:
    """Return deterministic secret-pattern matches without echoing secrets."""
    cap = _require_max_bytes(max_bytes)
    body = _require_text(text, max_bytes=cap)
    rules = _BUILTIN_RULES + _compile_custom_rules(custom_rules)
    return _iter_matches(body, rules)


def redact_text(
    text: str,
    custom_rules: Any = None,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> str:
    """Replace secret-pattern matches with ``[REDACTED:<rule>]``."""
    matches = scan_text(text, custom_rules, max_bytes=max_bytes)
    if not matches:
        return text
    pieces: list[str] = []
    cursor = 0
    for match in matches:
        pieces.append(text[cursor:match.start])
        pieces.append(f"[REDACTED:{match.rule}]")
        cursor = match.end
    pieces.append(text[cursor:])
    return "".join(pieces)


def _require_optional_int(value: Any, name: str, *, minimum: int = 0) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer >= {minimum}")
    if value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def _require_optional_ratio(value: Any, name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number in [0.0, 1.0]")
    number = float(value)
    if not math.isfinite(number) or number < 0.0 or number > 1.0:
        raise ValueError(f"{name} must be a finite number in [0.0, 1.0]")
    return number


def _require_optional_ttl(value: Any, name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite positive number")
    number = float(value)
    if not math.isfinite(number) or number <= 0.0:
        raise ValueError(f"{name} must be a finite positive number")
    return number


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _require_scope_name(value: Any, name: str) -> str:
    if not isinstance(value, str) or value not in VALID_SCOPES:
        raise ValueError(f"{name} must be user, project, or session")
    return value


def _require_scope_quota_map(value: Any) -> dict[str, int]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError("max_memories_per_scope must be an object")
    cleaned: dict[str, int] = {}
    for raw_key, raw_limit in value.items():
        scope = _require_scope_name(raw_key, "max_memories_per_scope key")
        limit = _require_optional_int(raw_limit, f"max_memories_per_scope.{scope}")
        if limit is None:
            raise ValueError(f"max_memories_per_scope.{scope} must be an integer >= 0")
        cleaned[scope] = limit
    return {key: cleaned[key] for key in sorted(cleaned)}


def _require_scope_list(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise ValueError("require_expiry_scopes must be a list of scopes")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in value:
        scope = _require_scope_name(item, "require_expiry_scopes item")
        if scope not in seen:
            cleaned.append(scope)
            seen.add(scope)
    return cleaned


@dataclass
class MemoryPolicy:
    """Declarative retention, confirmation, expiry, and hygiene policy."""

    max_memories: int | None = None
    max_memories_per_scope: dict[str, int] = field(default_factory=dict)
    max_unconfirmed_ratio: float | None = None
    require_expiry_scopes: list[str] = field(default_factory=list)
    max_ttl_seconds: float | None = None
    scan_secrets: bool = True
    require_audit_chain_intact: bool = False

    def __post_init__(self) -> None:
        self.max_memories = _require_optional_int(self.max_memories, "max_memories")
        self.max_memories_per_scope = _require_scope_quota_map(self.max_memories_per_scope)
        self.max_unconfirmed_ratio = _require_optional_ratio(
            self.max_unconfirmed_ratio, "max_unconfirmed_ratio"
        )
        self.require_expiry_scopes = _require_scope_list(self.require_expiry_scopes)
        self.max_ttl_seconds = _require_optional_ttl(self.max_ttl_seconds, "max_ttl_seconds")
        self.scan_secrets = _require_bool(self.scan_secrets, "scan_secrets")
        self.require_audit_chain_intact = _require_bool(
            self.require_audit_chain_intact, "require_audit_chain_intact"
        )

    @classmethod
    def from_dict(cls, payload: Any) -> MemoryPolicy:
        if payload is None:
            return cls()
        if not isinstance(payload, Mapping):
            raise ValueError("policy must be a JSON object")
        extra = sorted(str(key) for key in payload if str(key) not in POLICY_KEYS)
        if extra:
            raise ValueError("policy contains unsupported keys: " + ", ".join(extra))
        scan_secrets = True if "scan_secrets" not in payload else payload.get("scan_secrets")
        require_audit = (
            False
            if "require_audit_chain_intact" not in payload
            else payload.get("require_audit_chain_intact")
        )
        if not isinstance(scan_secrets, bool):
            raise ValueError("scan_secrets must be a boolean")
        if not isinstance(require_audit, bool):
            raise ValueError("require_audit_chain_intact must be a boolean")
        return cls(
            max_memories=payload.get("max_memories"),
            max_memories_per_scope=payload.get("max_memories_per_scope") or {},
            max_unconfirmed_ratio=payload.get("max_unconfirmed_ratio"),
            require_expiry_scopes=payload.get("require_expiry_scopes") or [],
            max_ttl_seconds=payload.get("max_ttl_seconds"),
            scan_secrets=scan_secrets,
            require_audit_chain_intact=require_audit,
        )

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "max_memories": self.max_memories,
            "max_memories_per_scope": dict(self.max_memories_per_scope),
            "max_unconfirmed_ratio": self.max_unconfirmed_ratio,
            "require_expiry_scopes": list(self.require_expiry_scopes),
            "max_ttl_seconds": self.max_ttl_seconds,
            "scan_secrets": self.scan_secrets,
            "require_audit_chain_intact": self.require_audit_chain_intact,
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class PolicyViolation:
    rule: str
    severity: str
    message: str
    memory_id: str | None
    scope: str | None

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "memory_id": self.memory_id,
            "scope": self.scope,
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class PolicyReport:
    passed: bool
    error_count: int
    warning_count: int
    checked_memories: int
    violations: tuple[PolicyViolation, ...]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "passed": self.passed,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "checked_memories": self.checked_memories,
            "violations": [item.to_dict() for item in self.violations],
            "summary": self.summary,
        }
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return payload


@dataclass(frozen=True)
class _VisibleMemory:
    memory_id: str
    key: str
    scope: str
    summary: str
    confirmed: bool
    started: float
    expires_at: float | None


def _as_policy(policy: MemoryPolicy | Mapping[str, Any] | None) -> MemoryPolicy:
    if policy is None:
        return MemoryPolicy()
    if isinstance(policy, MemoryPolicy):
        return policy
    return MemoryPolicy.from_dict(policy)


def _as_service(service: MemoryService | str | Path) -> MemoryService | None:
    if isinstance(service, MemoryService):
        if not service.path:
            raise ValueError("policy requires a filesystem SQLite path")
        return service
    path = Path(service)
    if not path.is_file():
        return None
    return MemoryService(path, read_only=True)


def _memory_key(row: sqlite3.Row) -> str:
    if row["canonical_key"]:
        return str(row["canonical_key"])
    if row["fact_key"]:
        return str(row["fact_key"])
    return ""


def _visible_memories(
    service: MemoryService,
    access: Access,
    now: float,
) -> list[_VisibleMemory]:
    path = Path(service.path)
    if not path.is_file():
        return []
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return []
    try:
        if not _table_exists(conn, "memories"):
            return []
        rows = conn.execute(
            """SELECT id, scope, fact_key, canonical_key, started, expires, permanent
               FROM memories
               WHERE owner = ? AND forgotten = 0
               ORDER BY started ASC, id ASC
               LIMIT ?""",
            (access.owner, MAX_SCAN_MEMORIES),
        ).fetchall()
    finally:
        conn.close()
    visible: list[_VisibleMemory] = []
    for row in rows:
        hit = service.get_memory(access, str(row["id"]), now=now)
        if hit is None or hit.summary is None:
            continue
        expires_raw = row["expires"]
        visible.append(
            _VisibleMemory(
                memory_id=str(row["id"]),
                key=_memory_key(row),
                scope=str(row["scope"]),
                summary=str(hit.summary),
                confirmed=bool(hit.permanent) or bool(row["permanent"]),
                started=float(row["started"] or 0.0),
                expires_at=None if expires_raw is None else float(expires_raw),
            )
        )
    return visible


def _add_violation(
    violations: list[PolicyViolation],
    *,
    rule: str,
    severity: str,
    message: str,
    memory_id: str | None = None,
    scope: str | None = None,
) -> None:
    if severity not in VALID_SEVERITIES:
        raise ValueError("severity must be error or warning")
    if len(violations) >= MAX_VIOLATIONS:
        return
    violations.append(
        PolicyViolation(
            rule=rule,
            severity=severity,
            message=message,
            memory_id=memory_id,
            scope=scope,
        )
    )


def _scan_l1_secrets(item: _VisibleMemory, violations: list[PolicyViolation]) -> None:
    for field_name, text in (("key", item.key), ("summary", item.summary)):
        if not text:
            continue
        for match in scan_text(text):
            _add_violation(
                violations,
                rule="secret_detected",
                severity="error",
                message=(
                    f"L1 {field_name} matched secret rule {match.rule} "
                    f"at offsets {match.start}:{match.end}"
                ),
                memory_id=item.memory_id,
                scope=item.scope,
            )


def evaluate_policy(
    service: MemoryService | str | Path,
    access: Access,
    policy: MemoryPolicy | Mapping[str, Any] | None = None,
    now: float | None = None,
) -> PolicyReport:
    """Evaluate a declarative policy over Access-visible memories, read-only."""
    if not isinstance(access, Access):
        raise ValueError("access must be an Access")
    resolved = _as_policy(policy)
    at = stamp(now)
    svc = _as_service(service)
    visible = [] if svc is None else _visible_memories(svc, access, at)
    violations: list[PolicyViolation] = []

    if resolved.max_memories is not None and len(visible) > resolved.max_memories:
        _add_violation(
            violations,
            rule="max_memories",
            severity="error",
            message=(
                f"visible memory count {len(visible)} exceeds quota "
                f"{resolved.max_memories}"
            ),
        )
    elif resolved.max_memories is not None and len(visible) == resolved.max_memories:
        _add_violation(
            violations,
            rule="max_memories",
            severity="warning",
            message=f"visible memory count {len(visible)} is at quota {resolved.max_memories}",
        )

    scope_counts: dict[str, int] = {}
    for item in visible:
        scope_counts[item.scope] = scope_counts.get(item.scope, 0) + 1
    for scope, limit in resolved.max_memories_per_scope.items():
        count = scope_counts.get(scope, 0)
        if count > limit:
            _add_violation(
                violations,
                rule="max_memories_per_scope",
                severity="error",
                message=f"visible {scope} memory count {count} exceeds quota {limit}",
                scope=scope,
            )

    if resolved.max_unconfirmed_ratio is not None:
        if visible:
            unconfirmed = sum(1 for item in visible if not item.confirmed)
            ratio = unconfirmed / float(len(visible))
        else:
            ratio = 0.0
        if ratio > resolved.max_unconfirmed_ratio:
            _add_violation(
                violations,
                rule="max_unconfirmed_ratio",
                severity="error",
                message=(
                    f"unconfirmed ratio {ratio:.6f} exceeds limit "
                    f"{resolved.max_unconfirmed_ratio:.6f}"
                ),
            )

    require_expiry = set(resolved.require_expiry_scopes)
    for item in visible:
        if item.scope in require_expiry and item.expires_at is None:
            _add_violation(
                violations,
                rule="require_expiry",
                severity="error",
                message="memory is missing required expires_at",
                memory_id=item.memory_id,
                scope=item.scope,
            )
        elif item.expires_at is None:
            _add_violation(
                violations,
                rule="missing_expiry",
                severity="warning",
                message="memory has no expires_at",
                memory_id=item.memory_id,
                scope=item.scope,
            )
        if resolved.max_ttl_seconds is not None:
            if item.expires_at is None:
                _add_violation(
                    violations,
                    rule="max_ttl_seconds",
                    severity="error",
                    message="memory TTL is unbounded and exceeds max_ttl_seconds",
                    memory_id=item.memory_id,
                    scope=item.scope,
                )
            else:
                ttl = item.expires_at - item.started
                if ttl > resolved.max_ttl_seconds:
                    _add_violation(
                        violations,
                        rule="max_ttl_seconds",
                        severity="error",
                        message=(
                            f"memory TTL {ttl:.6f}s exceeds max_ttl_seconds "
                            f"{resolved.max_ttl_seconds:.6f}"
                        ),
                        memory_id=item.memory_id,
                        scope=item.scope,
                    )
        if resolved.scan_secrets:
            _scan_l1_secrets(item, violations)

    if resolved.require_audit_chain_intact and svc is not None:
        path = Path(svc.path)
        table_present = False
        if path.is_file():
            try:
                conn = _connect_ro(path)
            except sqlite3.Error:
                conn = None
            if conn is not None:
                try:
                    table_present = _table_exists(conn, AUDIT_TABLE)
                finally:
                    conn.close()
        if table_present:
            report = verify_chain(db_path_or_conn=path)
            if not report.ok:
                _add_violation(
                    violations,
                    rule="require_audit_chain_intact",
                    severity="error",
                    message=(
                        "audit hash chain is broken"
                        + (
                            ""
                            if report.first_broken_seq is None
                            else f" at seq {report.first_broken_seq}"
                        )
                    ),
                )

    violations.sort(
        key=lambda item: (
            0 if item.severity == "error" else 1,
            item.rule,
            item.scope or "",
            item.memory_id or "",
            item.message,
        )
    )
    error_count = sum(1 for item in violations if item.severity == "error")
    warning_count = sum(1 for item in violations if item.severity == "warning")
    passed = error_count == 0
    summary = (
        f"{len(visible)} memories checked, {error_count} errors, {warning_count} warnings"
    )
    return PolicyReport(
        passed=passed,
        error_count=error_count,
        warning_count=warning_count,
        checked_memories=len(visible),
        violations=tuple(violations),
        summary=summary,
    )


def load_policy_file(path: str | Path) -> MemoryPolicy:
    """Load and validate a JSON policy file from a trusted operator path."""
    target = Path(path)
    raw = target.read_bytes()
    if len(raw) > DEFAULT_MAX_BYTES:
        raise ValueError(f"policy file exceeds {DEFAULT_MAX_BYTES} UTF-8 bytes")
    if b"\x00" in raw:
        raise ValueError("policy file contains NUL bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("policy file is not valid UTF-8") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("policy file is not valid JSON") from exc
    return MemoryPolicy.from_dict(payload)


def scan_payload(
    text: str,
    custom_rules: Any = None,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    """Return findings plus redacted text. Findings never include raw secrets."""
    findings = [match.to_dict() for match in scan_text(text, custom_rules, max_bytes=max_bytes)]
    payload = {
        "findings": findings,
        "match_count": len(findings),
        "redacted_text": redact_text(text, custom_rules, max_bytes=max_bytes),
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload
