"""Opt-in StudyLedger MCP tools and read-only resources.

Study operations bind to the process ``Access``. Tool and resource
arguments cannot change owner, permissions, course scope, or the business
clock. Every payload is sanitized so ``reflection`` and other locked or
private fields never leave this module.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import math
import sqlite3
from typing import Any, Callable, Mapping
from urllib.parse import unquote, urlparse

from layered_memory.grounding import ground_claim, ground_claims
from layered_memory.service import Access, Detail, MemoryService, bounded_int, clean, key_list
from layered_memory.study_guardrail import StudyLedgerService, _course_key
from layered_memory.study_ingest import StudyIngestService
from layered_memory.study_relay import StudyRelayService


JsonDict = dict[str, Any]
StudyHandler = Callable[[Mapping[str, Any]], Any]

STUDY_WRITE_TOOLS = frozenset({
    "study_record",
    "study_review",
})

STUDY_FORBIDDEN_ARG_KEYS = frozenset({
    "owner",
    "session",
    "project",
    "permissions",
    "db",
    "access",
    "read_only",
    "now",
    "perm",
    "allowed_permissions",
    "course",
    "course_id",
    "reflection",
    "reflection_permission",
})

PRIVATE_FIELD_KEYS = frozenset({
    "reflection",
    "reflection_permission",
    "secret",
    "password",
    "token",
    "api_key",
    "authorization",
})

LOCKED_VALUE_KEYS = frozenset({
    "old_value",
    "new_value",
    "value",
    "raw_value",
    "reflection",
})

STUDY_RESOURCE_URIS = (
    "study://courses",
    "study://due",
    "study://glossary",
)

STUDY_VERIFY_DEFAULT_LIMIT = 5
STUDY_VERIFY_MAX_LIMIT = 20
STUDY_VERIFY_CLAIM_MAX_BYTES = 4096
STUDY_VERIFY_TEXT_MAX_BYTES = 65536


def bind_study_access(access: Access, course: str | None) -> Access:
    """Return Access whose project matches the configured StudyLedger course."""
    project = course if course is not None else access.project
    if project == "":
        project = None
    return Access(access.owner, access.session, project, access.permissions)


def normalize_course_flag(course: str | None) -> str | None:
    if course is None:
        return None
    cleaned = course.strip()
    if not cleaned:
        raise ValueError("--course must be a non-empty course id")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("--course contains control characters")
    if len(cleaned.encode("utf-8")) > 256:
        raise ValueError("--course exceeds 256 UTF-8 bytes")
    return cleaned


def sanitize_study_payload(value: Any) -> Any:
    """Drop reflection and locked/private fields from any StudyLedger payload."""
    return _sanitize(value)


def _is_private_key(key: str) -> bool:
    lowered = key.strip().lower()
    return lowered in PRIVATE_FIELD_KEYS or lowered.endswith("_reflection")


def _looks_locked_record(mapping: Mapping[str, Any]) -> bool:
    for marker in ("field_name", "key", "field", "name"):
        raw = mapping.get(marker)
        if isinstance(raw, str) and _is_private_key(raw.split(":", 1)[-1]):
            return True
    permission = mapping.get("permission")
    return isinstance(permission, str) and bool(permission.strip())


def _sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        locked = _looks_locked_record(value)
        out: JsonDict = {}
        for key, item in value.items():
            if not isinstance(key, str) or _is_private_key(key):
                continue
            if locked and key in LOCKED_VALUE_KEYS:
                out[key] = "[redacted]"
                continue
            out[key] = _sanitize(item)
        return out
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize(item) for item in value]
    return value


def _require_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be an object")
    return value


def reject_study_forbidden(args: Mapping[str, Any]) -> None:
    blocked = sorted(key for key in args if key in STUDY_FORBIDDEN_ARG_KEYS)
    if blocked:
        raise PermissionError(
            "tool arguments cannot override server Access, course, or clock: "
            + ", ".join(blocked)
        )


def _reject_unknown(args: Mapping[str, Any], allowed: frozenset[str]) -> None:
    extra = sorted(key for key in args if key not in allowed)
    if extra:
        raise ValueError("unknown argument(s): " + ", ".join(extra))


def _as_str(args: Mapping[str, Any], key: str, *, required: bool, max_bytes: int) -> str | None:
    if key not in args or args[key] is None:
        if required:
            raise ValueError(f"{key} is required")
        return None
    value = args[key]
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    return clean(value, key, max_bytes)


def _as_int(args: Mapping[str, Any], key: str, *, required: bool, lower: int, upper: int) -> int | None:
    if key not in args or args[key] is None:
        if required:
            raise ValueError(f"{key} is required")
        return None
    value = args[key]
    if type(value) is not int:
        raise ValueError(f"{key} must be an integer")
    return bounded_int(value, lower, upper, key)


def _as_bool(args: Mapping[str, Any], key: str, *, default: bool) -> bool:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if type(value) is not bool:
        raise ValueError(f"{key} must be a boolean")
    return value


def _as_float(args: Mapping[str, Any], key: str, *, required: bool) -> float | None:
    if key not in args or args[key] is None:
        if required:
            raise ValueError(f"{key} is required")
        return None
    value = args[key]
    if type(value) not in (int, float) or isinstance(value, bool):
        raise ValueError(f"{key} must be a finite number")
    number = float(value)
    if number != number or number in (float("inf"), float("-inf")):
        raise ValueError(f"{key} must be a finite number")
    return number


def _as_str_list(args: Mapping[str, Any], key: str, *, required: bool) -> list[str] | None:
    if key not in args or args[key] is None:
        if required:
            raise ValueError(f"{key} is required")
        return None
    value = args[key]
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"{key} must be a list of strings")
    return list(key_list(value, allow_empty=not required))


def _details_from_fields(raw: Any) -> tuple[Detail, ...]:
    if raw is None:
        return ()
    items: list[Detail] = []
    if isinstance(raw, dict):
        for key, value in raw.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValueError("fields object keys and values must be strings")
            if _is_private_key(key):
                raise PermissionError("locked or private fields cannot be written through MCP")
            items.append(Detail(clean(key, "field key", 128), clean(key, "field key", 128), value))
        return tuple(items)
    if not isinstance(raw, list):
        raise ValueError("fields must be an object or a list")
    if len(raw) > 64:
        raise ValueError("fields must contain at most 64 items")
    for index, item in enumerate(raw):
        if isinstance(item, str):
            if "=" not in item:
                raise ValueError(f"fields[{index}] must be key=value")
            key, value = item.split("=", 1)
            if _is_private_key(key):
                raise PermissionError("locked or private fields cannot be written through MCP")
            items.append(Detail(clean(key, "field key", 128), clean(key, "field key", 128), value))
            continue
        mapping = _require_mapping(item, f"fields[{index}]")
        extra = sorted(k for k in mapping if k not in {"key", "label", "value", "depth", "permission", "expires_at"})
        if extra:
            raise ValueError(f"fields[{index}] has unknown keys: {', '.join(extra)}")
        key = mapping.get("key")
        value = mapping.get("value")
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError(f"fields[{index}] requires string key and value")
        if _is_private_key(key):
            raise PermissionError("locked or private fields cannot be written through MCP")
        permission = mapping.get("permission")
        if permission is not None:
            raise PermissionError("permission-locked fields cannot be written through MCP")
        label = mapping.get("label", key)
        if not isinstance(label, str):
            raise ValueError(f"fields[{index}].label must be a string")
        depth = mapping.get("depth", 1)
        if type(depth) is not int:
            raise ValueError(f"fields[{index}].depth must be an integer")
        expires_at = mapping.get("expires_at")
        if expires_at is not None:
            if type(expires_at) not in (int, float) or isinstance(expires_at, bool):
                raise ValueError(f"fields[{index}].expires_at must be a finite number")
            expires_at = float(expires_at)
            if not math.isfinite(expires_at):
                raise ValueError(f"fields[{index}].expires_at must be a finite number")
        items.append(Detail(key, label, value, depth=depth, expires_at=expires_at))
    return tuple(items)


def _tool(
    name: str,
    description: str,
    properties: JsonDict,
    required: list[str],
    *,
    read_only: bool,
    destructive: bool = False,
) -> JsonDict:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": properties,
            "required": required,
        },
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": read_only and not destructive,
            "openWorldHint": False,
        },
    }


def study_tool_definitions() -> list[JsonDict]:
    str_prop = {"type": "string"}
    int_prop = {"type": "integer"}
    bool_prop = {"type": "boolean"}
    num_prop = {"type": "number"}
    fields_prop = {
        "description": "Public field map {key: value}, key=value strings, or field objects. reflection is rejected.",
        "oneOf": [
            {"type": "object", "additionalProperties": {"type": "string"}},
            {"type": "array"},
        ],
    }
    return [
        _tool(
            "study_record",
            "Record a StudyLedger note/mistake card in the server-bound course. "
            "Access, course, now, and reflection cannot be supplied by the client.",
            {
                "question": str_prop,
                "raw_transcript": str_prop,
                "answer": str_prop,
                "source_key": str_prop,
                "summary": str_prop,
                "canonical_key": str_prop,
                "source_type": str_prop,
                "source_ref": str_prop,
                "key_concepts": {"type": "array", "items": str_prop},
                "fields": fields_prop,
            },
            ["question", "source_key", "summary", "canonical_key"],
            read_only=False,
        ),
        _tool(
            "study_due",
            "List due StudyLedger reviews for the bound owner and course. "
            "Returns spoiler-free recall prompts only.",
            {},
            [],
            read_only=True,
        ),
        _tool(
            "study_quiz",
            "Fetch a versioned spoiler-free recall quiz for one visible study card.",
            {"memory_id": str_prop},
            ["memory_id"],
            read_only=True,
        ),
        _tool(
            "study_hint",
            "Request a spoiler-free Socratic hint (level 1-3) for a visible study card.",
            {
                "memory_id": str_prop,
                "hint_level": {"type": "integer", "minimum": 1, "maximum": 3},
            },
            ["memory_id"],
            read_only=True,
        ),
        _tool(
            "study_review",
            "Submit a version-aware recall attempt. Stale versions are rejected without scoring.",
            {
                "memory_id": str_prop,
                "response_text": str_prop,
                "version": int_prop,
                "auto_confirm": bool_prop,
                "pass_threshold": num_prop,
            },
            ["memory_id", "response_text", "version"],
            read_only=False,
        ),
        _tool(
            "study_export_markdown",
            "Export sanitized course Markdown. Reflection and permission-locked fields are omitted.",
            {"permanent_only": bool_prop},
            [],
            read_only=True,
        ),
        _tool(
            "study_glossary",
            "List glossary terms for the bound owner and course.",
            {},
            [],
            read_only=True,
        ),
        _tool(
            "study_courses",
            "List StudyLedger course ids visible to the bound owner.",
            {},
            [],
            read_only=True,
        ),
        _tool(
            "study_verify_claim",
            "Read-only deterministic claim grounding against the bound course. "
            "Pass exactly one of claim or text. Access, course, and now stay server-bound. "
            "Citations are L1-only and sanitized.",
            {
                "claim": str_prop,
                "text": str_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            [],
            read_only=True,
        ),
    ]


def study_resource_definitions() -> list[JsonDict]:
    return [
        {
            "uri": "study://courses",
            "name": "study_courses",
            "description": "StudyLedger course ids for the bound owner. No card text.",
            "mimeType": "application/json",
        },
        {
            "uri": "study://due",
            "name": "study_due",
            "description": "Due StudyLedger reviews for the bound course. Spoiler-free prompts only.",
            "mimeType": "application/json",
        },
        {
            "uri": "study://glossary",
            "name": "study_glossary",
            "description": "Glossary terms for the bound owner and course.",
            "mimeType": "application/json",
        },
    ]


class StudyMcpBridge:
    """StudyLedger operations bound to one Access, course, and clock."""

    def __init__(
        self,
        service: MemoryService,
        access: Access,
        *,
        now: float | None,
        course: str | None,
    ) -> None:
        self.service = service
        self.access = bind_study_access(access, course)
        self.now = now
        self.course = _course_key(self.access.project)
        self.study = StudyLedgerService(service)
        self.ingest = StudyIngestService(self.study)
        self.relay = StudyRelayService(self.study)

    def handlers(self) -> dict[str, StudyHandler]:
        return {
            "study_record": self.tool_record,
            "study_due": self.tool_due,
            "study_quiz": self.tool_quiz,
            "study_hint": self.tool_hint,
            "study_review": self.tool_review,
            "study_export_markdown": self.tool_export_markdown,
            "study_glossary": self.tool_glossary,
            "study_courses": self.tool_courses,
            "study_verify_claim": self.tool_verify_claim,
        }

    def _clock(self) -> float | None:
        return self.now

    def _visible_card(self, memory_id: str) -> sqlite3.Row | None:
        live = self.service.get_memory(self.access, memory_id, now=self._clock())
        if live is None:
            return None
        conn = self.study._connect()
        try:
            row = conn.execute(
                """SELECT * FROM study_cards
                   WHERE owner = ? AND course_id = ? AND memory_id = ?""",
                (self.access.owner, self.course, memory_id),
            ).fetchone()
        finally:
            conn.close()
        return row

    def _course_ids(self) -> list[str]:
        conn = self.study._connect()
        try:
            rows = conn.execute(
                """SELECT DISTINCT course_id FROM study_cards
                   WHERE owner = ?
                   ORDER BY course_id""",
                (self.access.owner,),
            ).fetchall()
        finally:
            conn.close()
        courses = [str(row["course_id"]) for row in rows]
        if self.course not in courses:
            courses.insert(0, self.course)
        return courses

    def _due_reviews(self) -> list[JsonDict]:
        snapshot = self.study.get_workspace_snapshot(self.access, now=self._clock())
        due: list[JsonDict] = []
        for item in snapshot.get("due_reviews", []):
            if not isinstance(item, dict):
                continue
            memory_id = item.get("memory_id")
            if not isinstance(memory_id, str):
                continue
            if self._visible_card(memory_id) is None:
                continue
            due.append({
                "memory_id": memory_id,
                "canonical_key": item.get("canonical_key"),
                "lecture_id": item.get("lecture_id"),
                "recall_prompt": item.get("recall_prompt"),
                "stage_index": item.get("stage_index"),
                "next_review_at": item.get("next_review_at"),
                "is_demo": item.get("is_demo"),
            })
        return due

    def _glossary_terms(self) -> list[JsonDict]:
        terms = self.study.glossary.list_terms(
            self.access.owner,
            self.access.project,
            include_global=(self.access.project is None),
        )
        payload: list[JsonDict] = []
        for entry in terms:
            item = entry.to_dict()
            item.pop("owner", None)
            payload.append(item)
        return payload

    def tool_record(self, args: Mapping[str, Any]) -> JsonDict:
        allowed = frozenset({
            "question",
            "raw_transcript",
            "answer",
            "source_key",
            "summary",
            "canonical_key",
            "source_type",
            "source_ref",
            "key_concepts",
            "fields",
        })
        reject_study_forbidden(args)
        _reject_unknown(args, allowed)
        question = _as_str(args, "question", required=True, max_bytes=8192)
        source_key = _as_str(args, "source_key", required=True, max_bytes=4096)
        summary = _as_str(args, "summary", required=True, max_bytes=4096)
        canonical_key = _as_str(args, "canonical_key", required=True, max_bytes=256)
        raw_transcript = _as_str(args, "raw_transcript", required=False, max_bytes=16384)
        answer = _as_str(args, "answer", required=False, max_bytes=16384)
        if raw_transcript is None and answer is None:
            raise ValueError("raw_transcript or answer is required")
        if raw_transcript is not None and answer is not None and raw_transcript != answer:
            raise ValueError("raw_transcript and answer must match when both are provided")
        transcript = raw_transcript if raw_transcript is not None else answer
        assert question is not None and source_key is not None
        assert summary is not None and canonical_key is not None and transcript is not None
        source_type = _as_str(args, "source_type", required=False, max_bytes=64) or "ocr_board"
        source_ref = _as_str(args, "source_ref", required=False, max_bytes=1024) or ""
        concepts = _as_str_list(args, "key_concepts", required=False) or []
        result = self.study.capture_note(
            self.access,
            question=question,
            raw_transcript=transcript,
            source_key=source_key,
            summary=summary,
            canonical_key=canonical_key,
            source_type=source_type,
            source_ref=source_ref,
            key_concepts=concepts,
            details=_details_from_fields(args.get("fields")),
            reflection=None,
            now=self._clock(),
        )
        return sanitize_study_payload(result)

    def tool_due(self, args: Mapping[str, Any]) -> JsonDict:
        reject_study_forbidden(args)
        _reject_unknown(args, frozenset())
        due = self._due_reviews()
        return sanitize_study_payload({
            "course_id": self.course,
            "due_reviews": due,
            "count": len(due),
        })

    def tool_quiz(self, args: Mapping[str, Any]) -> JsonDict:
        reject_study_forbidden(args)
        _reject_unknown(args, frozenset({"memory_id"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=128)
        assert memory_id is not None
        if self._visible_card(memory_id) is None:
            return sanitize_study_payload({"found": False, "memory_id": memory_id})
        quiz = self.study.get_recall_quiz(self.access, memory_id, now=self._clock())
        if quiz is None:
            return sanitize_study_payload({"found": False, "memory_id": memory_id})
        payload = dict(quiz)
        payload["found"] = True
        return sanitize_study_payload(payload)

    def tool_hint(self, args: Mapping[str, Any]) -> JsonDict:
        reject_study_forbidden(args)
        _reject_unknown(args, frozenset({"memory_id", "hint_level"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=128)
        assert memory_id is not None
        hint_level = _as_int(args, "hint_level", required=False, lower=1, upper=3)
        if self._visible_card(memory_id) is None:
            raise ValueError(f"Study card {memory_id!r} is not visible in the bound course")
        hint = self.ingest.generate_socratic_hint(
            self.access,
            memory_id,
            hint_level=1 if hint_level is None else hint_level,
            now=self._clock(),
        )
        return sanitize_study_payload(hint)

    def tool_review(self, args: Mapping[str, Any]) -> JsonDict:
        reject_study_forbidden(args)
        _reject_unknown(
            args,
            frozenset({"memory_id", "response_text", "version", "auto_confirm", "pass_threshold"}),
        )
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=128)
        response_text = _as_str(args, "response_text", required=True, max_bytes=16384)
        version = _as_int(args, "version", required=True, lower=1, upper=1_000_000_000)
        assert memory_id is not None and response_text is not None and version is not None
        if self._visible_card(memory_id) is None:
            raise ValueError(f"Study card {memory_id!r} is not visible in the bound course")
        auto_confirm = _as_bool(args, "auto_confirm", default=False)
        threshold = _as_float(args, "pass_threshold", required=False)
        kwargs: JsonDict = {
            "now": self._clock(),
            "auto_confirm": auto_confirm,
            "version": version,
        }
        if threshold is not None:
            kwargs["pass_threshold"] = threshold
        result = self.study.submit_recall_attempt(
            self.access,
            memory_id,
            response_text,
            **kwargs,
        )
        return sanitize_study_payload(result)

    def tool_export_markdown(self, args: Mapping[str, Any]) -> JsonDict:
        reject_study_forbidden(args)
        _reject_unknown(args, frozenset({"permanent_only"}))
        permanent_only = _as_bool(args, "permanent_only", default=False)
        exported = self.relay.export_course_markdown(
            self.access,
            permanent_only=permanent_only,
            now=self._clock() if self._clock() is not None else None,
        )
        return sanitize_study_payload(exported)

    def tool_glossary(self, args: Mapping[str, Any]) -> JsonDict:
        reject_study_forbidden(args)
        _reject_unknown(args, frozenset())
        terms = self._glossary_terms()
        return sanitize_study_payload({
            "course_id": self.course,
            "terms": terms,
            "count": len(terms),
        })

    def tool_courses(self, args: Mapping[str, Any]) -> JsonDict:
        reject_study_forbidden(args)
        _reject_unknown(args, frozenset())
        courses = self._course_ids()
        return sanitize_study_payload({
            "owner": self.access.owner,
            "active_course": self.course,
            "courses": courses,
            "count": len(courses),
        })

    def tool_verify_claim(self, args: Mapping[str, Any]) -> JsonDict:
        reject_study_forbidden(args)
        _reject_unknown(args, frozenset({"claim", "text", "limit"}))
        claim = _as_str(args, "claim", required=False, max_bytes=STUDY_VERIFY_CLAIM_MAX_BYTES)
        text = _as_str(args, "text", required=False, max_bytes=STUDY_VERIFY_TEXT_MAX_BYTES)
        provided = [name for name, value in (("claim", claim), ("text", text)) if value is not None]
        if len(provided) != 1:
            raise ValueError("study_verify_claim requires exactly one of claim or text")
        limit = _as_int(
            args,
            "limit",
            required=False,
            lower=1,
            upper=STUDY_VERIFY_MAX_LIMIT,
        )
        cap = STUDY_VERIFY_DEFAULT_LIMIT if limit is None else limit
        access = bind_study_access(self.access, self.course)
        now = self._clock()
        if claim is not None:
            report = ground_claim(
                self.service,
                claim,
                access,
                limit=cap,
                now=now,
                include_unconfirmed=True,
            )
            payload = dict(report)
        else:
            assert text is not None
            payload = dict(
                ground_claims(
                    self.service,
                    text=text,
                    access=access,
                    limit=cap,
                    now=now,
                    include_unconfirmed=True,
                )
            )
        payload["course_id"] = self.course
        payload["read_only"] = True
        return sanitize_study_payload(payload)

    def read_resource(self, uri: str) -> JsonDict:
        parsed = urlparse(uri)
        if parsed.scheme != "study":
            raise ValueError("unsupported study resource uri")
        target = unquote(uri)
        if target == "study://courses":
            return self.tool_courses({})
        if target == "study://due":
            return self.tool_due({})
        if target == "study://glossary":
            return self.tool_glossary({})
        raise ValueError("resource not found")

    def payload_text(self, payload: Any) -> str:
        return json.dumps(sanitize_study_payload(payload), ensure_ascii=False)
