# SPDX-License-Identifier: MIT
"""Deterministic property and invariant fuzzing for MemoryService and grounding."""

from __future__ import annotations

import hashlib
import json
import random
import sqlite3
import tempfile
import time
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest.mock import patch

from layered_memory import DAY, Access, Detail, Draft, MemoryService
from layered_memory.audit import AUDIT_TABLE
from layered_memory.doctor import run_doctor
from layered_memory.graph import GRAPH_TABLE
from layered_memory.grounding import ground_claim, ground_claims, memory_provenance


SEED = 20261229
NOW = 100 * DAY
APP_ID = 0x4D454D33
SCHEMA_VERSION = 4
ALL_PERMS = frozenset({
    "conversation:read",
    "conversation:write",
    "conversation:erase",
    "memory:write",
    "memory:manage_fields",
    "memory:confirm",
    "memory:read_pinned",
    "memory:forget",
    "memory:decay_owner",
    "memory:evidence",
    "memory:attest",
})
LAZY_TABLES = (
    GRAPH_TABLE,
    AUDIT_TABLE,
    "memory_proposals",
    "memory_watches",
)
SUMMARIES = (
    "alpha pork rice lunch",
    "bravo oolong tea cold",
    "charlie cache writes allowed",
    "delta api port 8080",
    "echo 晚饭是猪脚饭",
    "foxtrot 会议室可以使用",
)


def _canary(owner: str, session: str, project: str, index: int) -> str:
    digest = hashlib.sha256(
        f"{owner}|{session}|{project}|{index}".encode("utf-8")
    ).hexdigest()[:12]
    return f"zxq{digest}"
FIELD_KEYS = ("addr", "note", "code", "slot")


def _rng(salt: int = 0) -> random.Random:
    return random.Random(SEED + salt)


def _pragma_identity(db: Path) -> tuple[int, int]:
    conn = sqlite3.connect(str(db))
    try:
        app_id = int(conn.execute("PRAGMA application_id").fetchone()[0])
        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        return app_id, user_version
    finally:
        conn.close()


def _table_names(db: Path) -> set[str]:
    conn = sqlite3.connect(str(db))
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        return {str(row[0]) for row in rows}
    finally:
        conn.close()


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _db_fingerprint(db: Path) -> tuple[str, str, str, tuple[str, ...]]:
    tables: tuple[str, ...] = ()
    if db.is_file():
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            ).fetchall()
            tables = tuple(str(row[0]) for row in rows)
        finally:
            conn.close()
    return (
        _sha256_file(db),
        _sha256_file(Path(str(db) + "-wal")),
        _sha256_file(Path(str(db) + "-shm")),
        tables,
    )


def _row_counts(db: Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        names = [
            str(row[0])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            )
        ]
        for name in names:
            counts[name] = int(conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0])
    finally:
        conn.close()
    return counts


def _assert_schema_and_doctor(test: unittest.TestCase, db: Path, *, now: float) -> None:
    app_id, user_version = _pragma_identity(db)
    test.assertEqual(app_id, APP_ID)
    test.assertEqual(user_version, SCHEMA_VERSION)
    report = run_doctor(db, now=now)
    test.assertEqual(report.status, "ok", report.to_dict())


@dataclass
class TrackedMemory:
    memory_id: str
    owner: str
    session: str
    project: str
    scope: str
    summary: str
    canary: str
    version: int
    permanent: bool = False
    forgotten: bool = False
    expires_at: float | None = None
    field_keys: tuple[str, ...] = ()
    started: float = NOW


@dataclass
class Principal:
    owner: str
    session: str
    project: str
    access: Access
    memories: list[TrackedMemory] = field(default_factory=list)


class InvariantFuzzTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="lm-inv-fuzz-")
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "memory.db"
        self.svc = MemoryService(self.db)

    def _principals(self) -> list[Principal]:
        specs = (
            ("owner-a", "sess-a", "proj-a"),
            ("owner-a", "sess-b", "proj-a"),
            ("owner-a", "sess-a", "proj-b"),
            ("owner-b", "sess-a", "proj-a"),
        )
        return [
            Principal(owner, session, project, Access(owner, session, project, ALL_PERMS))
            for owner, session, project in specs
        ]

    def _live_hit(self, tracked: TrackedMemory, access: Access, now: float) -> Any:
        return self.svc.get_memory(access, tracked.memory_id, now=now)

    def _refresh(self, tracked: TrackedMemory, access: Access, now: float) -> None:
        hit = self._live_hit(tracked, access, now)
        if hit is None:
            return
        tracked.version = int(hit.version)
        tracked.permanent = bool(hit.permanent)
        if hit.summary:
            tracked.summary = str(hit.summary)

    def _record(
        self,
        principal: Principal,
        rng: random.Random,
        *,
        now: float,
        index: int,
    ) -> TrackedMemory | None:
        canary = _canary(principal.owner, principal.session, principal.project, index)
        summary = f"{rng.choice(SUMMARIES)} {canary}"
        scope = rng.choice(("user", "project", "session"))
        details = ()
        field_keys: tuple[str, ...] = ()
        if rng.random() < 0.7:
            key = rng.choice(FIELD_KEYS)
            field_keys = (key,)
            details = (Detail(key, key, f"value-{canary}", depth=rng.randint(1, 3)),)
        point = self.svc.record_point(
            principal.access,
            f"q-{index}",
            f"a-{index}",
            source_key=f"{principal.owner}-{principal.session}-{principal.project}-{index}-{rng.randrange(1_000_000)}",
            now=now,
        )
        admission = self.svc.consolidate(
            principal.access,
            point,
            Draft(
                summary,
                f"fact-{index}",
                scope=scope,
                details=details,
            ),
            admission_score=1,
            now=now,
        )
        if admission.status != "created" or admission.memory_id is None:
            return None
        tracked = TrackedMemory(
            memory_id=admission.memory_id,
            owner=principal.owner,
            session=principal.session,
            project=principal.project,
            scope=scope,
            summary=summary,
            canary=canary,
            version=int(admission.version or 1),
            field_keys=field_keys,
            started=now,
        )
        principal.memories.append(tracked)
        return tracked

    def _in_scope(self, tracked: TrackedMemory, principal: Principal) -> bool:
        if tracked.owner != principal.owner or tracked.forgotten:
            return False
        if tracked.scope == "user":
            return True
        if tracked.scope == "project":
            return tracked.project == principal.project
        return tracked.session == principal.session and tracked.project == principal.project

    def _visible(
        self,
        tracked: TrackedMemory,
        principal: Principal,
        now: float,
    ) -> bool:
        if not self._in_scope(tracked, principal):
            return False
        if tracked.expires_at is not None and now >= tracked.expires_at:
            return False
        return self.svc.get_memory(principal.access, tracked.memory_id, now=now) is not None

    def test_schema_doctor_invariants_after_random_operation_sequences(self) -> None:
        started = time.perf_counter()
        principals = self._principals()
        tickets: list[tuple[Principal, TrackedMemory, str, tuple[str, ...]]] = []
        clock = {"mono": 10.0}

        def _mono() -> float:
            return clock["mono"]

        with patch("layered_memory.service.time.monotonic", side_effect=_mono):
            for salt in range(3):
                rng = _rng(salt)
                now = NOW
                index = 0
                for step in range(28):
                    principal = rng.choice(principals)
                    op = rng.choice((
                        "record",
                        "record",
                        "confirm",
                        "edit",
                        "forget",
                        "ticket",
                        "verify",
                        "attest",
                        "decay",
                        "search",
                    ))
                    if op == "record" or not principal.memories:
                        self._record(principal, rng, now=now, index=index)
                        index += 1
                    elif op == "confirm":
                        tracked = rng.choice(principal.memories)
                        self._refresh(tracked, principal.access, now)
                        self.svc.confirm_memory(
                            principal.access,
                            tracked.memory_id,
                            tracked.version,
                            include_summary=True,
                            now=now,
                        )
                        self._refresh(tracked, principal.access, now)
                    elif op == "edit":
                        tracked = rng.choice(principal.memories)
                        self._refresh(tracked, principal.access, now)
                        new_summary = f"{tracked.summary} edit{step}"
                        version = self.svc.correct_summary(
                            principal.access,
                            tracked.memory_id,
                            tracked.version,
                            new_summary,
                            now=now,
                        )
                        if version is not None:
                            tracked.version = int(version)
                            tracked.summary = new_summary
                    elif op == "forget":
                        tracked = rng.choice(principal.memories)
                        if self.svc.forget_memory(
                            principal.access, tracked.memory_id, now=now
                        ):
                            tracked.forgotten = True
                    elif op == "ticket":
                        tracked = rng.choice(principal.memories)
                        self._refresh(tracked, principal.access, now)
                        if tracked.field_keys:
                            token = self.svc.issue_detail_ticket(
                                principal.access,
                                tracked.memory_id,
                                tracked.version,
                                now=now,
                            )
                            if token is not None:
                                tickets.append(
                                    (principal, tracked, token, tracked.field_keys)
                                )
                    elif op == "verify" and tickets:
                        owner, tracked, token, keys = rng.choice(tickets)
                        self.svc.open_details(owner.access, token, list(keys), now=now)
                    elif op == "attest":
                        tracked = rng.choice(principal.memories)
                        self._refresh(tracked, principal.access, now)
                        self.svc.attest(
                            principal.access,
                            tracked.memory_id,
                            tracked.version,
                            evidence_key=f"ev-{salt}-{step}",
                            observed_at=now,
                            now=now,
                        )
                    elif op == "decay":
                        now = NOW + rng.choice((0, 30, 45, 60, 75, 90)) * DAY
                        self.svc.run_decay(principal.access, now=now)
                    else:
                        tracked = rng.choice(principal.memories)
                        self.svc.search(principal.access, tracked.canary, now=now)
                    seen_owners: set[str] = set()
                    for item in principals:
                        if item.owner in seen_owners:
                            continue
                        seen_owners.add(item.owner)
                        self.svc.run_decay(item.access, now=now)
                    _assert_schema_and_doctor(self, self.db, now=now)
                    clock["mono"] += 0.25
        self.assertLess(time.perf_counter() - started, 8.0)

    def test_permission_and_scope_isolation_never_leaks(self) -> None:
        rng = _rng(11)
        principals = self._principals()
        now = NOW
        index = 0
        for principal in principals:
            for _ in range(3):
                tracked = self._record(principal, rng, now=now, index=index)
                index += 1
                if tracked is None:
                    continue
                if rng.random() < 0.6:
                    self.svc.confirm_memory(
                        principal.access,
                        tracked.memory_id,
                        tracked.version,
                        include_summary=True,
                        now=now,
                    )
                    tracked.permanent = True
        expired_owner = principals[0]
        expired = self._record(expired_owner, rng, now=now, index=index)
        index += 1
        assert expired is not None
        # Recreate with an explicit expiry by forgetting the unconstrained row
        # and writing a dedicated expired canary.
        self.svc.forget_memory(expired_owner.access, expired.memory_id, now=now)
        expired.forgotten = True
        point = self.svc.record_point(
            expired_owner.access,
            "expired-q",
            "expired-a",
            source_key="expired-scope-canary",
            now=now,
        )
        admission = self.svc.consolidate(
            expired_owner.access,
            point,
            Draft(
                "expired isolation canary EXPIRED_SCOPE_CANARY",
                "expired-fact",
                expires_at=now + 5,
            ),
            admission_score=1,
            now=now,
        )
        self.assertEqual(admission.status, "created")
        forgotten = self._record(principals[1], rng, now=now, index=index)
        assert forgotten is not None
        self.svc.forget_memory(principals[1].access, forgotten.memory_id, now=now)
        forgotten.forgotten = True

        later = now + 10
        all_tracked = [item for principal in principals for item in principal.memories]
        for reader in principals:
            for tracked in all_tracked:
                grounded = ground_claim(
                    self.svc,
                    tracked.summary,
                    reader.access,
                    now=later,
                    include_unconfirmed=True,
                )
                provenance = memory_provenance(
                    self.svc, tracked.memory_id, reader.access, now=later
                )
                visible = self._visible(tracked, reader, later)
                hits = self.svc.search(
                    reader.access, tracked.canary, now=later
                ).hits
                citation_ids = {
                    str(item["memory_id"]) for item in grounded.get("citations", [])
                }
                citation_blob = json.dumps(grounded.get("citations", []), ensure_ascii=False)
                if visible:
                    self.assertTrue(
                        any(hit.memory_id == tracked.memory_id for hit in hits),
                        tracked.canary,
                    )
                    self.assertTrue(provenance["found"])
                    self.assertEqual(provenance["memory_id"], tracked.memory_id)
                    self.assertNotIn("L2_", json.dumps(provenance, ensure_ascii=False))
                else:
                    self.assertFalse(
                        any(hit.memory_id == tracked.memory_id for hit in hits)
                    )
                    self.assertNotIn(tracked.memory_id, citation_ids)
                    self.assertNotIn(tracked.canary, citation_blob)
                    self.assertFalse(provenance.get("found"))
                    self.assertNotIn("summary", provenance)
                    self.assertNotIn(tracked.canary, json.dumps(provenance, ensure_ascii=False))
            expired_ground = ground_claim(
                self.svc,
                "expired isolation canary EXPIRED_SCOPE_CANARY",
                reader.access,
                now=later,
                include_unconfirmed=True,
            )
            expired_citations = json.dumps(
                expired_ground.get("citations", []), ensure_ascii=False
            )
            if reader.owner == expired_owner.owner:
                self.assertEqual(expired_ground["verdict"], "ungrounded")
            self.assertNotIn("EXPIRED_SCOPE_CANARY", expired_citations)
            self.assertEqual(expired_ground.get("citations"), [])
            forgotten_hits = self.svc.search(
                reader.access, forgotten.canary, now=later
            ).hits
            self.assertEqual(forgotten_hits, ())
        self.assertTrue(
            self.svc.forget_memory(
                expired_owner.access, str(admission.memory_id), now=later
            )
        )
        _assert_schema_and_doctor(self, self.db, now=later)

    def test_staged_decay_monotonicity_and_permanent_pin_safety(self) -> None:
        access = Access("decay-owner", "decay-sess", "decay-proj", ALL_PERMS)
        started = NOW
        permanent_ids: list[str] = []
        ephemeral_ids: list[str] = []
        forgotten_ids: list[str] = []
        for index in range(4):
            point = self.svc.record_point(
                access, f"p{index}", "ans", source_key=f"perm-{index}", now=started
            )
            admission = self.svc.consolidate(
                access,
                point,
                Draft(
                    f"permanent pin memory {index} PIN_CANARY_{index}",
                    f"perm-{index}",
                    details=(
                        Detail("keep", "keep", f"pinned-{index}"),
                        Detail("tmp", "tmp", f"temp-{index}", depth=2),
                    ),
                ),
                admission_score=1,
                now=started,
            )
            assert admission.memory_id is not None
            version = self.svc.confirm_memory(
                access,
                admission.memory_id,
                int(admission.version or 1),
                include_summary=True,
                field_keys=["keep"],
                now=started,
            )
            self.assertIsNotNone(version)
            permanent_ids.append(admission.memory_id)
        for index in range(4):
            point = self.svc.record_point(
                access, f"e{index}", "ans", source_key=f"eph-{index}", now=started
            )
            admission = self.svc.consolidate(
                access,
                point,
                Draft(
                    f"ephemeral decay memory {index} EPH_CANARY_{index}",
                    f"eph-{index}",
                    details=(
                        Detail("d", "d", "vd", depth=4),
                        Detail("c", "c", "vc", depth=3),
                        Detail("b", "b", "vb", depth=2),
                        Detail("a", "a", "va", depth=1),
                    ),
                ),
                admission_score=1,
                now=started,
            )
            assert admission.memory_id is not None
            ephemeral_ids.append(admission.memory_id)
        gone_point = self.svc.record_point(
            access, "gone", "ans", source_key="gone-decay", now=started
        )
        gone = self.svc.consolidate(
            access,
            gone_point,
            Draft("forgotten must stay gone GONE_CANARY", "gone-decay"),
            admission_score=1,
            now=started,
        )
        assert gone.memory_id is not None
        self.assertTrue(self.svc.forget_memory(access, gone.memory_id, now=started))
        forgotten_ids.append(gone.memory_id)

        previous_live_fields: dict[str, int] = {}
        for mid in ephemeral_ids:
            previous_live_fields[mid] = 4

        for day in (30, 45, 60, 75, 90):
            at = started + day * DAY
            self.svc.run_decay(access, now=at)
            _assert_schema_and_doctor(self, self.db, now=at)
            for index, mid in enumerate(permanent_ids):
                hit = self.svc.get_memory(access, mid, now=at)
                self.assertIsNotNone(hit, f"permanent lost at day {day}")
                assert hit is not None
                self.assertTrue(hit.permanent)
                self.assertIn(f"PIN_CANARY_{index}", hit.summary or "")
                catalog = self.svc.permanent_field_catalog(access, mid, now=at)
                self.assertIsNotNone(catalog)
                hits = self.svc.search(access, f"PIN_CANARY_{index}", now=at).hits
                self.assertTrue(any(item.memory_id == mid for item in hits))
            for mid in forgotten_ids:
                self.assertIsNone(self.svc.get_memory(access, mid, now=at))
                self.assertEqual(
                    self.svc.search(access, "GONE_CANARY", now=at).hits,
                    (),
                )
                grounded = ground_claim(
                    access=access,
                    service=self.svc,
                    claim="forgotten must stay gone GONE_CANARY",
                    now=at,
                    include_unconfirmed=True,
                )
                self.assertNotIn(mid, json.dumps(grounded, ensure_ascii=False))
            conn = sqlite3.connect(str(self.db))
            try:
                for mid in ephemeral_ids:
                    live = int(
                        conn.execute(
                            """SELECT COUNT(*) FROM fields
                               WHERE memory_id = ? AND deleted IS NULL
                                 AND permanent = 0""",
                            (mid,),
                        ).fetchone()[0]
                    )
                    self.assertLessEqual(live, previous_live_fields[mid])
                    previous_live_fields[mid] = live
                    forgotten = int(
                        conn.execute(
                            "SELECT forgotten FROM memories WHERE id = ?",
                            (mid,),
                        ).fetchone()[0]
                    )
                    if day < 90:
                        self.assertEqual(forgotten, 0)
                    if forgotten:
                        self.assertIsNone(self.svc.get_memory(access, mid, now=at))
            finally:
                conn.close()
            self.svc.run_decay(access, now=at)
            for mid in forgotten_ids:
                self.assertIsNone(self.svc.get_memory(access, mid, now=at))

        after = started + 90 * DAY
        for mid in ephemeral_ids:
            self.assertIsNone(self.svc.get_memory(access, mid, now=after))
        for index, mid in enumerate(permanent_ids):
            hit = self.svc.get_memory(access, mid, now=after)
            self.assertIsNotNone(hit)
            assert hit is not None
            self.assertIn("PIN_CANARY_", hit.summary or "")

    def test_ticket_and_attestation_replay_resistance(self) -> None:
        rng = _rng(23)
        access = Access("ticket-owner", "ticket-sess", "ticket-proj", ALL_PERMS)
        other = Access("ticket-owner", "other-sess", "ticket-proj", ALL_PERMS)
        clock = {"mono": 20.0}

        def _mono() -> float:
            return clock["mono"]

        with patch("layered_memory.service.time.monotonic", side_effect=_mono):
            memories: list[tuple[str, int, str]] = []
            for index in range(5):
                point = self.svc.record_point(
                    access,
                    f"t{index}",
                    "ans",
                    source_key=f"ticket-{index}",
                    now=NOW,
                )
                key = f"k{index}"
                admission = self.svc.consolidate(
                    access,
                    point,
                    Draft(
                        f"ticket memory {index} {rng.choice(SUMMARIES)}",
                        f"ticket-{index}",
                        details=(Detail(key, key, f"secret-{index}"),),
                    ),
                    admission_score=1,
                    now=NOW,
                )
                assert admission.memory_id is not None
                memories.append((admission.memory_id, int(admission.version or 1), key))

            live_tokens: list[tuple[str, str, str]] = []
            for mid, version, key in memories:
                token = self.svc.issue_detail_ticket(access, mid, version, now=NOW)
                self.assertIsNotNone(token)
                assert token is not None
                opened = self.svc.open_details(access, token, [key], now=NOW)
                self.assertEqual(opened, {key: f"secret-{key[1:]}"})
                live_tokens.append((token, mid, key))
                self.assertIsNone(self.svc.open_details(other, token, [key], now=NOW))

            revoked: list[tuple[str, str]] = []
            for token, mid, key in live_tokens[:2]:
                hit = self.svc.get_memory(access, mid, now=NOW)
                assert hit is not None
                new_version = self.svc.correct_summary(
                    access, mid, hit.version, f"{hit.summary} revoked", now=NOW
                )
                self.assertIsNotNone(new_version)
                revoked.append((token, key))
                for _ in range(3):
                    self.assertIsNone(self.svc.open_details(access, token, [key], now=NOW))

            forgotten_token, forgotten_mid, forgotten_key = live_tokens[2]
            self.assertTrue(self.svc.forget_memory(access, forgotten_mid, now=NOW))
            for _ in range(3):
                self.assertIsNone(
                    self.svc.open_details(access, forgotten_token, [forgotten_key], now=NOW)
                )

            clock["mono"] += 5.0
            for token, _mid, key in live_tokens:
                for _ in range(3):
                    self.assertIsNone(self.svc.open_details(access, token, [key], now=NOW))
                    self.assertIsNone(self.svc.open_details(other, token, [key], now=NOW))

            attest_mid, attest_version, _key = memories[3]
            hit = self.svc.get_memory(access, attest_mid, now=NOW)
            assert hit is not None
            first = self.svc.attest(
                access,
                attest_mid,
                hit.version,
                evidence_key="replay-evidence",
                observed_at=NOW,
                now=NOW,
            )
            self.assertTrue(first)
            for _ in range(4):
                replay = self.svc.attest(
                    access,
                    attest_mid,
                    hit.version,
                    evidence_key="replay-evidence",
                    observed_at=NOW,
                    now=NOW,
                )
                self.assertFalse(replay)
            stale = self.svc.attest(
                access,
                attest_mid,
                attest_version + 9,
                evidence_key="replay-evidence-2",
                observed_at=NOW,
                now=NOW,
            )
            self.assertFalse(stale)
        _assert_schema_and_doctor(self, self.db, now=NOW)

    def test_grounding_read_only_purity_on_fresh_and_populated_db(self) -> None:
        access = Access("pure-owner", "pure-sess", "pure-proj", ALL_PERMS)
        fresh_tables = _table_names(self.db)
        fresh_counts = _row_counts(self.db)
        before_fresh = _db_fingerprint(self.db)
        empty = ground_claim(
            MemoryService(self.db, read_only=True),
            "anything at all",
            access,
            now=NOW,
        )
        self.assertEqual(empty["verdict"], "ungrounded")
        batch = ground_claims(
            MemoryService(self.db, read_only=True),
            claims=["anything at all", "另一条主张"],
            access=access,
            now=NOW,
        )
        self.assertEqual(batch["summary"]["total"], 2)
        missing = memory_provenance(
            MemoryService(self.db, read_only=True),
            "missing-id",
            access,
            now=NOW,
        )
        self.assertEqual(missing, {"found": False, "memory_id": "missing-id"})
        self.assertEqual(_table_names(self.db), fresh_tables)
        self.assertEqual(_row_counts(self.db), fresh_counts)
        self.assertEqual(_db_fingerprint(self.db)[0], before_fresh[0])
        for name in LAZY_TABLES:
            self.assertNotIn(name, _table_names(self.db))

        point = self.svc.record_point(
            access, "pure", "answer", source_key="pure-src", now=NOW
        )
        admission = self.svc.consolidate(
            access,
            point,
            Draft(
                "populated purity pork rice",
                "pure-src",
                details=(Detail("secret", "secret", "L2_PURITY_SECRET"),),
            ),
            admission_score=1,
            now=NOW,
        )
        assert admission.memory_id is not None
        self.svc.confirm_memory(
            access,
            admission.memory_id,
            int(admission.version or 1),
            include_summary=True,
            now=NOW,
        )
        before = _db_fingerprint(self.db)
        before_counts = _row_counts(self.db)
        before_tables = _table_names(self.db)
        grounded = ground_claim(
            self.svc, "populated purity pork rice", access, now=NOW
        )
        self.assertEqual(grounded["verdict"], "supported")
        self.assertNotIn("L2_PURITY_SECRET", json.dumps(grounded, ensure_ascii=False))
        ground_claims(
            self.svc,
            text="populated purity pork rice. quantum bananas orbit pluto.",
            access=access,
            now=NOW,
        )
        provenance = memory_provenance(
            self.svc, admission.memory_id, access, now=NOW
        )
        self.assertTrue(provenance["found"])
        self.assertNotIn("L2_PURITY_SECRET", json.dumps(provenance, ensure_ascii=False))
        self.assertEqual(_db_fingerprint(self.db)[0], before[0])
        self.assertEqual(_row_counts(self.db), before_counts)
        self.assertEqual(_table_names(self.db), before_tables)
        for name in LAZY_TABLES:
            self.assertNotIn(name, _table_names(self.db))
        _assert_schema_and_doctor(self, self.db, now=NOW)
