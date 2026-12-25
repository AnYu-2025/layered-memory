from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from copy import copy
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from typing import NamedTuple
from uuid import uuid4


DAY = 86_400
APP_ID = 0x4D454D33
SCHEMA_VERSION = 4
MAX_ID = 2**63 - 1

SCHEMA = """
CREATE TABLE points (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    session TEXT NOT NULL,
    project TEXT NOT NULL,
    source_hash TEXT NOT NULL UNIQUE,
    question TEXT NOT NULL,
    answer TEXT NOT NULL,
    created REAL NOT NULL,
    hidden INTEGER NOT NULL DEFAULT 0 CHECK(hidden IN (0, 1))
);
CREATE INDEX point_window
    ON points(owner, session, project, hidden, created DESC, id DESC);

CREATE TABLE memories (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    scope TEXT NOT NULL CHECK(scope IN ('user', 'project', 'session')),
    scope_ref TEXT NOT NULL,
    session_project TEXT NOT NULL,
    fact_key TEXT,
    canonical_key TEXT,
    kind TEXT NOT NULL,
    summary TEXT,
    permission TEXT,
    expires REAL,
    valid_from REAL,
    valid_to REAL,
    started REAL NOT NULL,
    observed REAL,
    confirmed_at REAL,
    confirmed_seq INTEGER UNIQUE,
    permanent INTEGER NOT NULL DEFAULT 0 CHECK(permanent IN (0, 1)),
    forgotten INTEGER NOT NULL DEFAULT 0 CHECK(forgotten IN (0, 1)),
    version INTEGER NOT NULL DEFAULT 1,
    revision INTEGER NOT NULL DEFAULT 1,
    summary_revision INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX memory_scope
    ON memories(owner, forgotten, scope, scope_ref, session_project);
CREATE INDEX memory_group
    ON memories(owner, scope, scope_ref, session_project, fact_key);

CREATE TABLE fields (
    memory_id TEXT NOT NULL REFERENCES memories(id),
    key TEXT NOT NULL,
    label TEXT NOT NULL,
    value TEXT,
    depth INTEGER NOT NULL CHECK(depth BETWEEN 1 AND 10),
    permission TEXT,
    expires REAL,
    permanent INTEGER NOT NULL DEFAULT 0 CHECK(permanent IN (0, 1)),
    deleted REAL,
    PRIMARY KEY(memory_id, key)
);
CREATE TABLE membership (
    point_id INTEGER PRIMARY KEY REFERENCES points(id) ON DELETE CASCADE,
    memory_id TEXT NOT NULL REFERENCES memories(id)
);
CREATE INDEX membership_memory ON membership(memory_id);

CREATE TABLE adopted (
    memory_id TEXT NOT NULL REFERENCES memories(id),
    point_id INTEGER NOT NULL REFERENCES points(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    recorded REAL NOT NULL,
    PRIMARY KEY(memory_id, point_id, revision)
);
CREATE INDEX adopted_point ON adopted(point_id);

CREATE TABLE attestations (
    memory_id TEXT NOT NULL REFERENCES memories(id),
    revision INTEGER NOT NULL,
    evidence_hash TEXT NOT NULL,
    observed REAL NOT NULL,
    recorded REAL NOT NULL,
    PRIMARY KEY(memory_id, revision, evidence_hash)
);
CREATE TABLE retention_jobs (
    memory_id TEXT NOT NULL REFERENCES memories(id),
    stage INTEGER NOT NULL,
    executed REAL NOT NULL,
    PRIMARY KEY(memory_id, stage)
);
CREATE TABLE tombstones (
    source_hash TEXT PRIMARY KEY,
    forgotten_at REAL NOT NULL
);
"""


def number(value, name):
    if type(value) not in (int, float):
        raise ValueError(f"{name} must be a finite number")
    try:
        value = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number")
    return value


def stamp(value=None):
    return time.time() if value is None else number(value, "timestamp")


def bounded_int(value, lower, upper, name):
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError(f"{name} must be an integer in [{lower}, {upper}]")
    return value


def clean(value, name, max_bytes=4096):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} is required")
    value = value.strip()
    if len(value.encode("utf-8")) > max_bytes:
        raise ValueError(f"{name} exceeds {max_bytes} UTF-8 bytes")
    return value


def optional_text(value, name, max_bytes=256):
    return None if value is None else clean(value, name, max_bytes)


def key_list(keys, *, allow_empty=False):
    if not isinstance(keys, (list, tuple)) or len(keys) > 64:
        raise ValueError("field keys must be a list or tuple of at most 64 items")
    if not keys and not allow_empty:
        raise ValueError("at least one field key is required")
    return tuple(dict.fromkeys(clean(k, "field key", 128) for k in keys))


def fingerprint(owner, key):
    return hashlib.sha256(f"{len(owner)}:{owner}{key}".encode()).hexdigest()


def tokens(text):
    result = set(re.findall(r"[a-z0-9_]+", text))
    for phrase in re.findall(r"[\u3400-\u9fff]+", text):
        result.update(phrase)
        result.update(phrase[i:i + 2] for i in range(len(phrase) - 1))
    return result


def relevance(query, text):
    query, text = query.lower().strip(), text.lower()
    if query and query in text:
        return 1.0
    a, b = tokens(query), tokens(text)
    return len(a & b) / math.sqrt(len(a) * len(b)) if a and b else 0.0


@dataclass(frozen=True)
class Access:
    """仅由可信服务端构造；不要直接反序列化客户端传来的权限。"""
    owner: str
    session: str
    project: str | None = None
    permissions: frozenset[str] = frozenset()

    def __post_init__(self):
        for name in ("owner", "session", "project"):
            value = getattr(self, name)
            if name == "project" and value is None:
                continue
            if clean(value, name, 256) != value:
                raise ValueError(f"{name} has surrounding whitespace")
        if not isinstance(self.permissions, frozenset) or any(
            not isinstance(p, str) or not p for p in self.permissions
        ):
            raise ValueError("permissions must be a frozenset of nonempty strings")

    @property
    def location(self):
        return self.owner, self.session, self.project or ""


@dataclass(frozen=True)
class Detail:
    key: str
    label: str
    value: str
    depth: int = 1
    permission: str | None = None
    expires_at: float | None = None


@dataclass(frozen=True)
class Draft:
    summary: str
    fact_key: str
    scope: str = "user"
    kind: str = "fact"
    canonical_key: str | None = None
    permission: str | None = None
    expires_at: float | None = None
    valid_from: float | None = None
    valid_to: float | None = None
    details: tuple[Detail, ...] = ()
    observed_at: float | None = None


@dataclass(frozen=True)
class Admission:
    status: str
    memory_id: str | None = None
    version: int | None = None
    # 对已有组：这些是提交审查的键，不代表数据库中不存在。
    pending_details: tuple[str, ...] = ()


@dataclass(frozen=True)
class Hit:
    memory_id: str
    version: int
    level: str
    score: float
    summary: str | None
    permanent: bool


@dataclass(frozen=True)
class Search:
    point_ids: tuple[int, ...]
    hits: tuple[Hit, ...]
    constraints: tuple[Hit, ...]


@dataclass(frozen=True)
class Ticket:
    location: tuple[str, str, str]
    memory_id: str
    version: int
    keys: frozenset[str]
    max_depth: int
    deadline: float


class _DecayChange(NamedTuple):
    memory_id: str
    version: int
    stages: tuple[int, ...]
    actions: tuple[tuple[str, str, str, str | None], ...]
    bumps: int


class MemoryService:
    def __init__(
        self, path, *, short_seconds=0.04, points_per_second=250, short_cap=24, read_only: bool = False
    ) -> None:
        self.path = str(Path(path).resolve()) if str(path) not in ("", ":memory:") else ""
        if not self.path:
            raise ValueError("use a SQLite file")
        seconds = number(short_seconds, "short_seconds")
        speed = number(points_per_second, "points_per_second")
        cap = bounded_int(short_cap, 0, 100, "short_cap")
        if seconds < 0 or speed < 0:
            raise ValueError("short-term budget cannot be negative")
        self.short_limit = math.floor(min(cap, seconds * speed))
        self._tickets: dict[str, Ticket] = {}
        self._ticket_lock = Lock()
        self._bound_db: sqlite3.Connection | None = None
        self._closed = False

        self._read_only = read_only
        if not read_only:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._transaction(write=not read_only) as db:
            identity = tuple(
                db.execute(f"PRAGMA {name}").fetchone()[0]
                for name in ("application_id", "user_version")
            )
            if identity == (APP_ID, SCHEMA_VERSION):
                return
            if read_only:
                raise ValueError(f"read-only mode requires an existing schema v{SCHEMA_VERSION} database")
            if identity == (APP_ID, 3):
                db.execute(
                    """ALTER TABLE memories
                       ADD COLUMN summary_revision INTEGER NOT NULL DEFAULT 1"""
                )
                db.execute("UPDATE memories SET summary_revision = revision")
                db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                return
            occupied = db.execute(
                "SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1"
            ).fetchone()
            if identity != (0, 0) or occupied:
                raise ValueError("incompatible database; use a new SQLite file")
            for sql in SCHEMA.split(";"):
                if sql.strip():
                    db.execute(sql)
            db.execute(f"PRAGMA application_id = {APP_ID}")
            db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    @contextmanager
    def atomic(self) -> Iterator[MemoryService]:
        """Group operations on the yielded service into one SQLite transaction.

        Only the yielded handle participates. It is thread-confined, has its
        own ticket cache and expires at block exit. An exception rolls back
        the block. Nested blocks on that handle use SQLite savepoints.
        """
        with self._transaction(write=True) as db:
            session = copy(self)
            session._bound_db = db
            session._tickets = {}
            session._ticket_lock = Lock()
            try:
                yield session
            finally:
                session._closed = True
                session._bound_db = None
                session._tickets.clear()

    @contextmanager
    def _transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        if self._closed:
            raise RuntimeError("transaction handle has expired")
        if self._bound_db is not None:
            db = self._bound_db
            # SQLite resolves repeated savepoint names to the innermost one.
            # Never restart an implicitly aborted transaction (e.g. disk full).
            if not db.in_transaction:
                raise RuntimeError("transaction was aborted")
            db.execute("SAVEPOINT memory_call")
            try:
                yield db
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK TO memory_call")
                    db.execute("RELEASE memory_call")
                raise
            else:
                db.execute("RELEASE memory_call")
            return

        if self._read_only and write:
            raise PermissionError("read-only service cannot write to the database")
        target = Path(self.path).as_uri() + "?mode=ro" if self._read_only else self.path
        db = sqlite3.connect(target, uri=self._read_only, isolation_level=None, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _require(access, permission):
        if permission not in access.permissions:
            raise PermissionError(f"{permission} is required")

    @staticmethod
    def _allows(access, permission):
        return permission is None or permission in access.permissions

    @staticmethod
    def _scope(access, scope):
        if scope == "user":
            return access.owner, ""
        if scope == "project" and access.project is not None:
            return access.project, ""
        if scope == "session":
            return access.session, access.project or ""
        raise ValueError("invalid scope for this access context")

    def _scoped(self, access, m):
        if m is None or m["forgotten"] or m["owner"] != access.owner:
            return False
        if m["scope"] == "project" and access.project is None:
            return False
        return (m["scope_ref"], m["session_project"]) == self._scope(access, m["scope"])

    @staticmethod
    def _memory(db, memory_id):
        return db.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()

    @staticmethod
    def _retention_start(m):
        return m["started"]

    def _memory_live(self, access, m, at):
        return (
            self._scoped(access, m)
            and m["started"] <= at
            and (m["valid_from"] is None or m["valid_from"] <= at)
            and (m["valid_to"] is None or at <= m["valid_to"])
        )

    def _summary_live(self, access, m, at):
        return (
            self._memory_live(access, m, at)
            and m["summary"] is not None
            and self._allows(access, m["permission"])
            and (m["expires"] is None or at < m["expires"])
            and (m["permanent"] or at < self._retention_start(m) + 90 * DAY)
        )

    def _field_live(self, m, f, at):
        return (
            f["deleted"] is None and f["value"] is not None
            and (f["expires"] is None or at < f["expires"])
            and (f["permanent"] or at < self._retention_start(m) + 75 * DAY)
        )

    @staticmethod
    def _point(db, access, point_id, at):
        return db.execute("""
            SELECT id, question, answer FROM points
            WHERE owner = ? AND session = ? AND project = ?
              AND id = ? AND hidden = 0 AND created <= ?
        """, (*access.location, point_id, at)).fetchone()

    def record_point(self, access, question, answer, *, source_key, now=None):
        self._require(access, "conversation:write")
        q = clean(question, "question", 8192)
        a = clean(answer, "answer", 16384)
        at = stamp(now)
        digest = fingerprint(access.owner, clean(source_key, "source_key"))
        with self._transaction(write=True) as db:
            if db.execute("SELECT 1 FROM tombstones WHERE source_hash = ?", (digest,)).fetchone():
                raise ValueError("forgotten source cannot be replayed")
            old = db.execute("SELECT * FROM points WHERE source_hash = ?", (digest,)).fetchone()
            if old is not None:
                if (
                    not old["hidden"]
                    and (old["owner"], old["session"], old["project"]) == access.location
                    and (old["question"], old["answer"]) == (q, a)
                ):
                    return old["id"]
                raise ValueError("source_key already belongs to a different point")
            return db.execute("""
                INSERT INTO points(owner, session, project, source_hash, question, answer, created)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (*access.location, digest, q, a, at)).lastrowid

    def read_point(self, access, point_id, *, now=None):
        self._require(access, "conversation:read")
        bounded_int(point_id, 1, MAX_ID, "point_id")
        with self._transaction() as db:
            row = self._point(db, access, point_id, stamp(now))
            return None if row is None else (row["question"], row["answer"])

    def _short_ids(self, db, access, query, at):
        n = self.short_limit
        if n == 0 or "conversation:read" not in access.permissions:
            return ()
        where = """
            FROM points WHERE owner = ? AND session = ? AND project = ?
              AND hidden = 0 AND created <= ?
            ORDER BY created DESC, id DESC LIMIT ?
        """
        args = (*access.location, at)
        if not query:
            return tuple(r["id"] for r in db.execute("SELECT id " + where, (*args, n)))
        rows = db.execute(
            "SELECT id, question " + where, (*args, min(4 * n, 200))
        ).fetchall()
        keep = min(2, n)
        best = sorted(rows[keep:], key=lambda r: relevance(query, r["question"]), reverse=True)
        return tuple(r["id"] for r in [*rows[:keep], *best[:n - keep]])

    def _details(self, access, details, at):
        if not isinstance(details, (list, tuple)) or len(details) > 64:
            raise ValueError("details must contain at most 64 items")
        rows = {}
        for d in details:
            key = clean(d.key, "field key", 128)
            label = clean(d.label, "field label", 256)
            value = clean(d.value, "field value", 8192)
            permission = optional_text(d.permission, "field permission")
            depth = bounded_int(d.depth, 1, 10, "depth")
            expires = None if d.expires_at is None else stamp(d.expires_at)
            if key in rows or (expires is not None and expires <= at):
                raise ValueError("duplicate or expired detail")
            if not self._allows(access, permission):
                raise PermissionError("cannot assign this field permission")
            rows[key] = (key, label, value, depth, permission, expires)
        return rows

    @staticmethod
    def _insert_details(db, mid, rows):
        db.executemany("""
            INSERT INTO fields(memory_id, key, label, value, depth, permission, expires)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, [(mid, *item) for item in rows.values()])

    def consolidate(self, access, point_id, draft, *, admission_score, now=None):
        self._require(access, "memory:write")
        bounded_int(point_id, 1, MAX_ID, "point_id")
        at = stamp(now)
        score = number(admission_score, "admission_score")
        if not 0 <= score <= 1:
            raise ValueError("admission_score must be in [0, 1]")

        with self._transaction(write=True) as db:
            if not self._point(db, access, point_id, at):
                return Admission("rejected")
            old = db.execute("""
                SELECT m.* FROM membership g JOIN memories m ON m.id = g.memory_id
                WHERE g.point_id = ?
            """, (point_id,)).fetchone()
            if old is not None:
                if not self._scoped(access, old) or not self._allows(access, old["permission"]):
                    return Admission("rejected")
                # 幂等重试不依赖事实是否已经生效，也不读取旧字段键。
                pending = key_list(tuple(d.key for d in draft.details), allow_empty=True)
                return Admission("linked", old["id"], old["version"], pending)
            if score < 0.70:
                return Admission("rejected")

            ref, project = self._scope(access, draft.scope)
            summary = clean(draft.summary, "summary")
            fact_key = clean(draft.fact_key, "fact_key", 256)
            kind = clean(draft.kind, "kind", 64)
            canonical = optional_text(draft.canonical_key, "canonical_key")
            permission = optional_text(draft.permission, "summary permission")
            if not self._allows(access, permission):
                raise PermissionError("cannot assign this summary permission")
            start, end, expires, observed = (
                None if value is None else stamp(value)
                for value in (draft.valid_from, draft.valid_to, draft.expires_at, draft.observed_at)
            )
            effective_start = max(at, start) if start is not None else at
            if (
                (end is not None and end < effective_start)
                or (expires is not None and expires <= effective_start)
                or (observed is not None and observed > at)
                or (kind == "constraint" and observed is not None)
            ):
                raise ValueError("invalid validity, expiry or observation time")
            details = self._details(access, draft.details, effective_start)

            # 相似度用于召回，不用于认定两个事实相等。
            old = db.execute("""
                SELECT id, version FROM memories
                WHERE owner = ? AND scope = ? AND scope_ref = ? AND session_project = ?
                  AND fact_key = ? AND kind = ? AND canonical_key IS ?
                  AND summary = ? AND permission IS ? AND expires IS ?
                  AND valid_from IS ? AND valid_to IS ?
                  AND forgotten = 0 AND started <= ?
                  AND (permanent = 1 OR started + ? > ?)
                ORDER BY started, id LIMIT 1
            """, (
                access.owner, draft.scope, ref, project, fact_key, kind, canonical,
                summary, permission, expires, start, end, at, 90 * DAY, at,
            )).fetchone()
            if old is None:
                mid = uuid4().hex
                db.execute("""
                    INSERT INTO memories(
                        id, owner, scope, scope_ref, session_project, fact_key,
                        canonical_key, kind, summary, permission, expires,
                        valid_from, valid_to, started, observed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    mid, access.owner, draft.scope, ref, project, fact_key, canonical,
                    kind, summary, permission, expires, start, end, at, observed,
                ))
                self._insert_details(db, mid, details)
                result = Admission("created", mid, 1)
            else:
                result = Admission("linked", old["id"], old["version"], tuple(details))
            db.execute("INSERT INTO membership VALUES (?, ?)", (point_id, result.memory_id))
            return result

    def _field_rows(self, db, access, m, at, max_depth=10):
        return {
            f["key"]: f for f in db.execute("""
                SELECT * FROM fields WHERE memory_id = ? AND depth <= ? ORDER BY depth, key
            """, (m["id"], max_depth))
            if self._field_live(m, f, at) and self._allows(access, f["permission"])
        }

    def _field_manager(self, access):
        self._require(access, "memory:write")
        self._require(access, "memory:manage_fields")

    def classify_details(self, access, memory_id, version, details, *, now=None):
        self._field_manager(access)
        bounded_int(version, 1, MAX_ID, "version")
        at = stamp(now)
        proposed = self._details(access, details, at)
        with self._transaction() as db:
            m = self._memory(db, memory_id)
            if not self._summary_live(access, m, at) or m["version"] != version:
                return None
            existing = {
                f["key"]: f for f in db.execute("SELECT * FROM fields WHERE memory_id = ?", (memory_id,))
            }
            result = {}
            for key, item in proposed.items():
                f = existing.get(key)
                if f is None:
                    result[key] = "new"
                elif not self._allows(access, f["permission"]):
                    result[key] = "review_required"
                elif not self._field_live(m, f, at):
                    result[key] = "unavailable"
                else:
                    current = (key, f["label"], f["value"], f["depth"], f["permission"], f["expires"])
                    result[key] = "unchanged" if current == item else "conflict"
            return result

    def append_details(self, access, memory_id, version, details, *, now=None):
        self._field_manager(access)
        bounded_int(version, 1, MAX_ID, "version")
        at = stamp(now)
        rows = self._details(access, details, at)
        with self._transaction(write=True) as db:
            m = self._memory(db, memory_id)
            if (
                not self._summary_live(access, m, at) or m["version"] != version
                or at >= self._retention_start(m) + 75 * DAY
            ):
                return None
            existing = {
                r[0] for r in db.execute("SELECT key FROM fields WHERE memory_id = ?", (memory_id,))
            }
            if existing.intersection(rows) or len(existing) + len(rows) > 64:
                raise ValueError("field already reserved or field capacity exceeded")
            if not rows:
                return version
            self._insert_details(db, memory_id, rows)
            return self._bump(db, memory_id, version)

    @staticmethod
    def _bump(db, mid, version):
        db.execute("UPDATE memories SET version = version + 1 WHERE id = ?", (mid,))
        return version + 1

    def correct_detail(self, access, memory_id, version, key, value, *, now=None):
        self._field_manager(access)
        bounded_int(version, 1, MAX_ID, "version")
        key, value = clean(key, "field key", 128), clean(value, "field value", 8192)
        at = stamp(now)
        with self._transaction(write=True) as db:
            m = self._memory(db, memory_id)
            if not self._memory_live(access, m, at) or m["version"] != version:
                return None
            f = self._field_rows(db, access, m, at).get(key)
            if f is None:
                return None
            if f["permanent"]:
                self._require(access, "memory:confirm")
                if not self._summary_live(access, m, at):
                    self._require(access, "memory:read_pinned")
            elif not self._summary_live(access, m, at):
                return None
            if f["value"] == value:
                return version
            db.execute("UPDATE fields SET value = ? WHERE memory_id = ? AND key = ?", (value, memory_id, key))
            return self._bump(db, memory_id, version)

    def correct_summary(self, access, memory_id, version, summary, *, observed_at=None, now=None):
        self._require(access, "memory:write")
        bounded_int(version, 1, MAX_ID, "version")
        summary = clean(summary, "summary")
        at = stamp(now)
        update_observed = observed_at is not None
        observed = stamp(observed_at) if update_observed else None
        if update_observed and observed > at:
            raise ValueError("observation cannot be in the future")
        with self._transaction(write=True) as db:
            m = self._memory(db, memory_id)
            if not self._memory_live(access, m, at) or m["version"] != version:
                return None
            if not self._allows(access, m["permission"]):
                return None
            if m["summary"] == summary:
                return version
            if m["permanent"]:
                self._require(access, "memory:confirm")
            if m["kind"] == "constraint" and update_observed:
                raise ValueError("constraint wording does not take an observation time")
            if update_observed:
                db.execute("""
                    UPDATE memories
                    SET summary = ?, observed = ?, version = version + 1,
                        revision = revision + 1,
                        summary_revision = summary_revision + 1
                    WHERE id = ?
                """, (summary, observed, memory_id))
            else:
                # Omitting observed_at preserves any existing observation time.
                db.execute("""
                    UPDATE memories
                    SET summary = ?, version = version + 1,
                        revision = revision + 1,
                        summary_revision = summary_revision + 1
                    WHERE id = ?
                """, (summary, memory_id))
            return version + 1

    def confirm_memory(
        self,
        access,
        memory_id,
        version,
        *,
        include_summary=True,
        field_keys=(),
        now=None,
    ):
        self._require(access, "memory:write")
        self._require(access, "memory:confirm")
        bounded_int(version, 1, MAX_ID, "version")
        keys = key_list(field_keys, allow_empty=include_summary)
        at = stamp(now)

        with self._transaction(write=True) as db:
            m = self._memory(db, memory_id)
            if not self._memory_live(access, m, at) or m["version"] != version:
                return None
            if include_summary and not self._summary_live(access, m, at):
                return None
            metadata = {
                f["key"]: f
                for f in db.execute(
                    "SELECT * FROM fields WHERE memory_id = ?",
                    (memory_id,),
                )
            }
            if keys and any(
                key not in metadata
                or metadata[key]["deleted"] is not None
                or not self._allows(access, metadata[key]["permission"])
                or not self._field_live(m, metadata[key], at)
                for key in keys
            ):
                return None

            changed = False
            if include_summary and not m["permanent"]:
                confirmed_seq = db.execute(
                    "SELECT COALESCE(MAX(confirmed_seq), 0) + 1 FROM memories"
                ).fetchone()[0]
                db.execute(
                    """UPDATE memories
                       SET permanent = 1, confirmed_at = ?, confirmed_seq = ?
                       WHERE id = ?""",
                    (at, confirmed_seq, memory_id),
                )
                changed = True
            for key in keys:
                if not metadata[key]["permanent"]:
                    db.execute(
                        "UPDATE fields SET permanent = 1 WHERE memory_id = ? AND key = ?",
                        (memory_id, key),
                    )
                    changed = True
            if not changed:
                return version
            db.execute(
                """UPDATE memories
                   SET version = version + 1, revision = revision + 1
                   WHERE id = ?""",
                (memory_id,),
            )
            return version + 1

    def _forget(self, db, memory_id, at, *, erase_text=False):
        affected = db.execute(
            """SELECT point_id FROM membership WHERE memory_id = ?
               UNION
               SELECT point_id FROM adopted WHERE memory_id = ?""",
            (memory_id, memory_id),
        ).fetchall()
        for (point_id,) in affected:
            db.execute(
                """INSERT OR IGNORE INTO tombstones(source_hash, forgotten_at)
                   SELECT source_hash, ? FROM points WHERE id = ?""",
                (at, point_id),
            )
            if erase_text:
                db.execute(
                    "UPDATE points SET question = '', answer = '', hidden = 1 WHERE id = ?",
                    (point_id,),
                )
            else:
                db.execute("UPDATE points SET hidden = 1 WHERE id = ?", (point_id,))
        db.execute("DELETE FROM adopted WHERE memory_id = ?", (memory_id,))
        db.execute("DELETE FROM membership WHERE memory_id = ?", (memory_id,))
        db.execute("DELETE FROM fields WHERE memory_id = ?", (memory_id,))
        db.execute("DELETE FROM attestations WHERE memory_id = ?", (memory_id,))
        db.execute("DELETE FROM retention_jobs WHERE memory_id = ?", (memory_id,))
        db.execute(
            """UPDATE memories
               SET summary = NULL, fact_key = NULL, canonical_key = NULL,
                   kind = 'forgotten', permission = NULL, expires = NULL,
                   valid_from = NULL, valid_to = NULL, observed = NULL,
                   confirmed_at = NULL, confirmed_seq = NULL,
                   forgotten = 1, permanent = 0,
                   version = version + 1, revision = revision + 1
               WHERE id = ? AND forgotten = 0""",
            (memory_id,),
        )

    def forget_memory(self, access, memory_id, *, now=None, erase_text=False):
        self._require(access, "memory:forget")
        if erase_text:
            self._require(access, "conversation:erase")
        at = stamp(now)
        with self._transaction(write=True) as db:
            m = self._memory(db, memory_id)
            if not self._scoped(access, m) or m["forgotten"]:
                return False
            self._forget(db, memory_id, at, erase_text=bool(erase_text))
            return True

    def erase_point_text(self, access, point_id, *, now=None):
        self._require(access, "conversation:erase")
        bounded_int(point_id, 1, MAX_ID, "point_id")
        at = stamp(now)
        with self._transaction(write=True) as db:
            row = db.execute(
                """SELECT source_hash, question, answer FROM points
                   WHERE owner = ? AND session = ? AND project = ?
                     AND id = ? AND created <= ?""",
                (*access.location, point_id, at),
            ).fetchone()
            if row is None or (row["question"] == "" and row["answer"] == ""):
                return False
            db.execute(
                """INSERT OR IGNORE INTO tombstones(source_hash, forgotten_at)
                   VALUES (?, ?)""",
                (row["source_hash"], at),
            )
            db.execute(
                "UPDATE points SET question = '', answer = '', hidden = 1 WHERE id = ?",
                (point_id,),
            )
            return True

    def record_adoption(self, access, memory_id, version, point_id, *, now=None):
        self._require(access, "memory:write")
        bounded_int(version, 1, MAX_ID, "version")
        bounded_int(point_id, 1, MAX_ID, "point_id")
        at = stamp(now)
        with self._transaction(write=True) as db:
            m = self._memory(db, memory_id)
            if not self._summary_live(access, m, at) or m["version"] != version:
                return False
            if self._point(db, access, point_id, at) is None:
                return False
            cursor = db.execute(
                """INSERT OR IGNORE INTO adopted
                   (memory_id, point_id, revision, recorded)
                   VALUES (?, ?, ?, ?)""",
                (memory_id, point_id, m["revision"], at),
            )
            return cursor.rowcount > 0

    def attest(
        self,
        access,
        memory_id,
        version,
        *,
        evidence_key,
        observed_at,
        now=None,
    ):
        self._require(access, "memory:evidence")
        self._require(access, "memory:attest")
        bounded_int(version, 1, MAX_ID, "version")
        at = stamp(now)
        observed = stamp(observed_at)
        if observed > at:
            raise ValueError("attestation cannot be observed in the future")
        evidence = fingerprint(access.owner, clean(evidence_key, "evidence_key", 512))
        with self._transaction(write=True) as db:
            m = self._memory(db, memory_id)
            if not self._memory_live(access, m, at) or m["version"] != version:
                return False
            if not self._allows(access, m["permission"]):
                return False
            cursor = db.execute(
                """INSERT OR IGNORE INTO attestations
                   (memory_id, revision, evidence_hash, observed, recorded)
                   VALUES (?, ?, ?, ?, ?)""",
                (memory_id, m["summary_revision"], evidence, observed, at),
            )
            return cursor.rowcount > 0

    def get_memory(self, access, memory_id, *, now=None):
        """Fetch one memory by id when it is summary-live for this access.

        Unlike search, this does not depend on query tokens. Returns a Hit
        with level ``"ID"`` and the live summary text, or None.
        """
        at = stamp(now)
        with self._transaction() as db:
            m = self._memory(db, memory_id)
            if not self._summary_live(access, m, at):
                return None
            return Hit(
                m["id"],
                m["version"],
                "ID",
                1.0,
                m["summary"],
                bool(m["permanent"]),
            )

    def permanent_field_catalog(
        self, access, memory_id, *, max_depth=1, now=None
    ):
        self._require(access, "memory:read_pinned")
        bounded_int(max_depth, 1, 10, "max_depth")
        at = stamp(now)
        with self._transaction() as db:
            m = self._memory(db, memory_id)
            if not self._memory_live(access, m, at):
                return None
            catalog = tuple(
                (key, field["label"], field["depth"])
                for key, field in self._field_rows(
                    db, access, m, at, max_depth
                ).items()
                if field["permanent"]
            )
            if not catalog:
                return None
            return m["version"], catalog

    def field_catalog(
        self,
        access,
        query,
        memory_id,
        version,
        *,
        max_depth=1,
        now=None,
    ):
        return self._issue_ticket(
            access, memory_id, version, max_depth, now, include_search=True, query=query
        )

    def issue_detail_ticket(
        self, access, memory_id, version, *, max_depth=1, now=None
    ) -> str | None:
        """Issue a five-second detail ticket without collecting search context."""
        result = self._issue_ticket(access, memory_id, version, max_depth, now)
        return None if result is None else result[1]

    def _issue_ticket(
        self, access, memory_id, version, max_depth, now, *, include_search=False, query=""
    ):
        self._require(access, "memory:read_pinned")
        bounded_int(version, 1, MAX_ID, "version")
        bounded_int(max_depth, 1, 10, "max_depth")
        at = stamp(now)
        with self._transaction() as db:
            m = self._memory(db, memory_id)
            if not self._summary_live(access, m, at) or m["version"] != version:
                return None
            fields = self._field_rows(db, access, m, at, max_depth)
            visible = frozenset(key for key, field in fields.items() if not field["permanent"])
            search = None
            if include_search:
                _, constraints = self._search(db, access, query, at, 0, constraints_only=True)
                search = Search(self._short_ids(db, access, query, at), (), constraints)

        token = secrets.token_urlsafe(24)
        with self._ticket_lock:
            issued = time.monotonic()
            # Fixed TTL and serialized issuance keep deadlines in insertion order.
            # Collect unused expired tokens even if nobody ever looks them up.
            expired = []
            for old_token, ticket in self._tickets.items():
                if ticket.deadline > issued:
                    break
                expired.append(old_token)
            for old_token in expired:
                del self._tickets[old_token]
            self._tickets[token] = Ticket(
                access.location, memory_id, version, visible, max_depth, issued + 5
            )
        return search, token

    @staticmethod
    def _requested_keys(keys):
        if not isinstance(keys, (list, tuple)) or not 1 <= len(keys) <= 64:
            return None
        for key in keys:
            if not isinstance(key, str) or not key or len(key) > 128:
                return None
        return tuple(dict.fromkeys(keys))

    def _ticket_for(self, access, token, wanted):
        if not isinstance(token, str) or wanted is None:
            return None
        with self._ticket_lock:
            ticket = self._tickets.get(token)
            if ticket is None:
                return None
            if ticket.deadline <= time.monotonic():
                # Drop expired tickets on lookup (compatible; stops map growth).
                self._tickets.pop(token, None)
                return None
            if ticket.location != access.location or not set(wanted).issubset(ticket.keys):
                return None
            return ticket

    def _open_ticket(self, db, access, ticket, wanted, at):
        if ticket is None or ticket.deadline <= time.monotonic():
            return None
        m = self._memory(db, ticket.memory_id)
        if not self._summary_live(access, m, at) or m["version"] != ticket.version:
            return None
        fields = self._field_rows(db, access, m, at, ticket.max_depth)
        if any(
            key not in fields or fields[key]["permanent"]
            for key in wanted
        ):
            return None
        return {key: fields[key]["value"] for key in wanted}

    def open_details(self, access, token, keys, *, now=None):
        wanted = self._requested_keys(keys)
        ticket = self._ticket_for(access, token, wanted)
        at = stamp(now)
        with self._transaction() as db:
            return self._open_ticket(db, access, ticket, wanted, at)

    def retrieve_locked(self, access, token, keys, *, now=None):
        wanted = self._requested_keys(keys)
        ticket = self._ticket_for(access, token, wanted)
        at = stamp(now)
        with self._transaction() as db:
            points = self._short_ids(db, access, "", at)
            _, constraints = self._search(
                db, access, "", at, 0, constraints_only=True
            )
            values = self._open_ticket(db, access, ticket, wanted, at)
            return Search(points, (), constraints), values

    def read_permanent_details(
        self, access, memory_id, version, keys, *, max_depth=1, now=None
    ):
        self._require(access, "memory:read_pinned")
        bounded_int(version, 1, MAX_ID, "version")
        bounded_int(max_depth, 1, 10, "max_depth")
        wanted = self._requested_keys(keys)
        if wanted is None:
            return None
        at = stamp(now)
        with self._transaction() as db:
            m = self._memory(db, memory_id)
            if (
                not self._memory_live(access, m, at)
                or m["version"] != version
            ):
                return None
            fields = self._field_rows(db, access, m, at, max_depth)
            if any(
                key not in fields or not fields[key]["permanent"]
                for key in wanted
            ):
                return None
            return {key: fields[key]["value"] for key in wanted}

    def _search(
        self,
        db,
        access,
        query,
        at,
        limit,
        *,
        constraints_only=False,
    ):
        if constraints_only:
            rows = db.execute(
                """SELECT * FROM memories
                   WHERE owner = ? AND forgotten = 0
                     AND permanent = 1 AND kind = 'constraint'""",
                (access.owner,),
            )
        else:
            rows = db.execute(
                """SELECT m.*,
                          (SELECT MAX(a.observed) FROM attestations a
                           WHERE a.memory_id = m.id
                             AND a.revision = m.summary_revision
                             AND a.recorded <= ?
                             AND a.observed <= ?) AS verified_at
                   FROM memories m
                   WHERE m.owner = ? AND m.forgotten = 0""",
                (at, at, access.owner),
            )
        visible = []
        constraint_groups = {}
        specificity = {"session": 3, "project": 2, "user": 1}
        for m in rows:
            if not self._summary_live(access, m, at):
                continue
            if m["permanent"] and m["kind"] == "constraint":
                # Constraints use scope specificity, then confirmation order.
                key = (m["kind"], m["canonical_key"] or m["id"])
                order = (specificity.get(m["scope"], 0), m["confirmed_seq"] or 0)
                if key not in constraint_groups or order > constraint_groups[key][0]:
                    hit = Hit(m["id"], m["version"], "L2", 1.0, m["summary"], True)
                    constraint_groups[key] = (order, hit)
                continue
            r = relevance(query, m["summary"])
            if r < 0.30:
                continue
            age = (at - self._retention_start(m)) / DAY
            retention = 1.0 if m["permanent"] else next(
                value
                for day, value in ((30, 1.0), (45, 0.8), (60, 0.65), (75, 0.4), (90, 0.2))
                if age < day
            )
            score = 0.70 * r + 0.15 * retention + 0.15
            level = "L3" if score >= 0.65 else "L2" if score >= 0.50 else "L1"
            visible.append(
                (
                    m,
                    Hit(
                        m["id"],
                        m["version"],
                        level,
                        score,
                        None if level == "L1" else m["summary"],
                        bool(m["permanent"]),
                    ),
                )
            )

        winners = []
        groups = {}
        for m, hit in visible:
            if m["canonical_key"] is None:
                winners.append(hit)
                continue
            key = (
                m["scope"], m["scope_ref"], m["session_project"],
                m["kind"], m["canonical_key"],
            )
            groups.setdefault(key, []).append((m, hit))

        def state_time(memory):
            if memory["verified_at"] is not None:
                return memory["verified_at"]
            if memory["observed"] is not None:
                return memory["observed"]
            return float("-inf")

        for members in groups.values():
            permanent = [item for item in members if item[0]["permanent"]]
            if permanent:
                preferred = max(
                    permanent,
                    key=lambda item: (
                        item[0]["confirmed_seq"] or 0,
                        state_time(item[0]),
                        item[1].score,
                    ),
                )
                preferred_time = state_time(preferred[0])
                newer_verified = [
                    item
                    for item in members
                    if not item[0]["permanent"]
                    and item[1].summary is not None
                    and item[0]["verified_at"] is not None
                    and state_time(item[0]) > preferred_time
                ]
                if newer_verified:
                    preferred = max(
                        newer_verified,
                        key=lambda item: (state_time(item[0]), item[1].score),
                    )
            else:
                preferred = max(
                    members,
                    key=lambda item: (
                        item[1].summary is not None,
                        state_time(item[0]),
                        item[1].score,
                    ),
                )
            winners.append(preferred[1])

        selected_constraints = tuple(item[1] for item in constraint_groups.values())
        selected_constraints = tuple(
            sorted(selected_constraints, key=lambda h: (h.permanent, h.score, h.memory_id), reverse=True)
        )
        winners.sort(
            key=lambda h: (h.summary is not None, h.permanent, h.score, h.memory_id),
            reverse=True,
        )
        return tuple(winners[:limit]), selected_constraints

    def search(self, access, query, *, limit=10, now=None):
        if not isinstance(query, str) or len(query.encode("utf-8")) > 4096:
            raise ValueError("query must be text of at most 4096 bytes")
        limit = bounded_int(limit, 1, 50, "limit")
        at = stamp(now)
        with self._transaction() as db:
            hits, constraints = self._search(db, access, query, at, limit)
            return Search(self._short_ids(db, access, query, at), hits, constraints)

    def _decay_scope(self, access, project, session):
        self._require(access, "memory:decay_owner")
        if session is not None and project is None:
            raise ValueError("session filter requires project")
        return optional_text(project, "project"), optional_text(session, "session")

    def _decay_changes(self, db, owner, at, project, session) -> Iterator[_DecayChange]:
        """Read just the retention metadata and simulate each stage in order."""
        sql = """SELECT id, version, started, permanent, expires, summary IS NOT NULL AS has_summary
                 FROM memories WHERE owner = ? AND forgotten = 0"""
        args = [owner]
        if session is not None:
            sql += " AND scope = 'session' AND scope_ref = ? AND session_project = ?"
            args.extend((session, project))
        elif project is not None:
            sql += """ AND ((scope = 'project' AND scope_ref = ?)
                         OR (scope = 'session' AND session_project = ?))"""
            args.extend((project, project))
        sql += " ORDER BY scope, scope_ref, session_project, rowid"

        for memory in db.execute(sql, args):
            mid = memory["id"]
            start = self._retention_start(memory)
            stages: tuple[int, ...] = ()
            if at >= start + 30 * DAY:
                done = {r[0] for r in db.execute(
                    "SELECT stage FROM retention_jobs WHERE memory_id = ?", (mid,)
                )}
                stages = tuple(
                    stage for stage in (30, 45, 60, 75, 90)
                    if stage not in done and at >= start + stage * DAY
                )

            actions: list[tuple[str, str, str, str | None]] = []
            bumps = 0
            has_summary = memory["has_summary"]
            if has_summary and memory["expires"] is not None and memory["expires"] <= at:
                actions.append((mid, "expire", "summary", None))
                has_summary = False
                bumps += 1

            # Expirations precede the age-based stages. The day-60 denominator
            # includes all non-permanent fields, even ones already deleted.
            total = 0
            pinned = False
            remaining = []
            expired = False
            for field in db.execute(
                """SELECT key, depth, permanent, expires, deleted
                   FROM fields WHERE memory_id = ? ORDER BY key""", (mid,)
            ):
                if not field["permanent"]:
                    total += 1
                if field["deleted"] is not None:
                    continue
                if field["expires"] is not None and field["expires"] <= at:
                    actions.append((mid, "expire", "field", field["key"]))
                    expired = True
                elif field["permanent"]:
                    pinned = True
                else:
                    remaining.append((-field["depth"], field["key"]))
            if expired:
                bumps += 1

            # Stage 30/45/60 take deepest first with ties broken by key.
            # Stage 75 historically returns all remaining keys in key order.
            remaining.sort()
            for stage in stages:
                if stage == 90:
                    if not memory["permanent"]:
                        actions.append((mid, "external", "summary", None))
                        has_summary = False
                        bumps += 1
                    continue
                if stage in (30, 45):
                    action, count = "delete", 1
                elif stage == 60:
                    # Keep at most floor(total / 4) non-permanent fields.
                    action, count = "partial", max(0, len(remaining) - total // 4)
                else:
                    remaining.sort(key=lambda item: item[1])
                    action, count = "details", len(remaining)
                if count and remaining:
                    actions.extend((mid, action, "field", key) for _, key in remaining[:count])
                    del remaining[:count]
                    bumps += 1

            # Final pinned content can expire after the day-90 job is complete.
            if at >= start + 90 * DAY and not has_summary and not pinned and not remaining:
                actions.append((mid, "forget", "memory", None))
            if stages or actions:
                yield _DecayChange(mid, memory["version"], stages, tuple(actions), bumps)

    @staticmethod
    def _decay_report(db, owner, at, project, session, changes):
        # Include silent jobs and the original version in the fingerprint.
        # An edit can change what will be deleted without changing any key.
        digest = hashlib.sha256()

        def include(row):
            digest.update(json.dumps(row, separators=(",", ":")).encode("ascii"))
            digest.update(b"\n")

        include(("decay-v1", owner, at, project, session))
        visible_points = set()
        actions = []
        memory_count = 0
        stage_count = 0
        for change in changes:
            include(change)
            stage_count += len(change.stages)
            if not change.actions:
                continue
            memory_count += 1
            actions.extend(change.actions)
            if change.actions[-1][1] != "forget":
                continue
            # Linking or adopting a point does not bump the memory version.
            # The same point can be affected by more than one forgotten memory.
            mid = change.memory_id
            for point_id, hidden in db.execute(
                """SELECT id, hidden FROM points WHERE id IN (
                       SELECT point_id FROM membership WHERE memory_id = ?
                       UNION SELECT point_id FROM adopted WHERE memory_id = ?
                   ) ORDER BY id""", (mid, mid)
            ):
                include(("point", point_id, hidden))
                if not hidden:
                    visible_points.add(point_id)
            # Evidence is append-only until forgotten, also without a version bump.
            count = db.execute(
                "SELECT COUNT(*) FROM attestations WHERE memory_id = ?", (mid,)
            ).fetchone()[0]
            include(("evidence", count))
        return {
            "now": at, "project": project, "session": session,
            "actions": tuple(actions), "action_count": len(actions),
            "memory_count": memory_count, "point_count": len(visible_points),
            "stage_count": stage_count,
            "plan_id": digest.hexdigest(),
        }

    def preview_decay(self, access, *, now=None, project=None, session=None) -> dict:
        """Preview the exact retention actions in a read-only snapshot.

        Use the returned now, project, session and plan_id to guard run_decay.
        Only stage_count includes silent stages. point_count excludes hidden points.
        """
        project, session = self._decay_scope(access, project, session)
        at = stamp(now)
        with self._transaction() as db:
            changes = self._decay_changes(db, access.owner, at, project, session)
            return self._decay_report(db, access.owner, at, project, session, changes)

    def run_decay(
        self, access, *, now=None, project=None, session=None, expected_plan_id=None
    ):
        """Apply retention to an owner, optionally checking a preview under the write lock.

        Without filters all scopes are eligible. A project filter includes its
        project and session memories. Adding session restricts the operation
        to just that session in the specified project.
        """
        project, session = self._decay_scope(access, project, session)
        at = stamp(now)
        with self._transaction(write=True) as db:
            changes = tuple(self._decay_changes(db, access.owner, at, project, session))
            if expected_plan_id is not None:
                report = self._decay_report(db, access.owner, at, project, session, changes)
                if report["plan_id"] != expected_plan_id:
                    raise ValueError("decay plan changed or invalid; preview again before applying")
            for mid, _, stages, actions, bumps in changes:
                db.executemany(
                    "INSERT INTO retention_jobs(memory_id, stage, executed) VALUES (?, ?, ?)",
                    ((mid, stage, at) for stage in stages),
                )
                if not actions:
                    continue
                db.executemany(
                    """UPDATE fields SET value = NULL, deleted = ?
                       WHERE memory_id = ? AND key = ? AND deleted IS NULL""",
                    ((at, mid, key) for _, _, target, key in actions if target == "field"),
                )
                if any(target == "summary" for _, _, target, _ in actions):
                    db.execute("UPDATE memories SET summary = NULL WHERE id = ?", (mid,))
                if bumps:
                    db.execute(
                        "UPDATE memories SET version = version + ?, revision = revision + ? WHERE id = ?",
                        (bumps, bumps, mid),
                    )
                if actions[-1][1] == "forget":
                    self._forget(db, mid, at)
        return tuple(action for change in changes for action in change.actions)
