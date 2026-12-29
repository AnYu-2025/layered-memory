"""Security-hardened MCP JSON-RPC 2.0 stdio server for layered-memory.

Optional sidecar around ``MemoryService``. ``Access`` is constructed only
from trusted process flags; tool arguments cannot change owner, session,
project, or permissions. Stdio speaks newline-delimited JSON (current MCP)
and Content-Length framing (legacy clients, including Windows CRLF).
Exposes tools plus read-only resources and guidance prompts. Standard
library only.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import json
import math
import os
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable, Mapping
from urllib.parse import unquote, urlparse

from layered_memory import (
    DAY,
    MAX_ID,
    Access,
    Detail,
    Draft,
    Hit,
    MemoryService,
    Search,
    __version__,
    bounded_int,
    clean,
    key_list,
)
from layered_memory.audit import AuditLog, record_surface_event
from layered_memory.cli import DEFAULT_PERMS
from layered_memory.doctor import run_doctor
from layered_memory.consolidate import ConsolidationAdvisor
from layered_memory.graph import MemoryGraph
from layered_memory.handoff import (
    MAX_PACKET_BYTES,
    create_handoff_packet,
    import_handoff_packet,
    verify_handoff_packet,
)
from layered_memory.ingest import DEFAULT_MAX_BYTES, export_markdown, ingest_text
from layered_memory.packer import pack_context
from layered_memory.policy import DEFAULT_MAX_BYTES as POLICY_MAX_BYTES
from layered_memory.policy import evaluate_policy, scan_payload
from layered_memory.snapshots import snapshot_readiness
from layered_memory.sync_bundle import (
    MAX_BUNDLE_BYTES as SYNC_MAX_BUNDLE_BYTES,
    export_sync_bundle,
    preview_sync_import,
)
from layered_memory.explain import explain_recall, why_not
from layered_memory.grounding import ground_claim, ground_claims, memory_provenance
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
from layered_memory.mcp_study import (
    STUDY_WRITE_TOOLS,
    StudyMcpBridge,
    bind_study_access,
    normalize_course_flag,
    sanitize_study_payload,
    study_resource_definitions,
    study_tool_definitions,
)


SERVER_NAME = "layered-memory"
LATEST_PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS = (
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
)
DEFAULT_MAX_MESSAGE_BYTES = 1 * 1024 * 1024
MIN_MAX_MESSAGE_BYTES = 256
MAX_MAX_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_HEADER_BYTES = 8192
MAX_JSON_DEPTH = 32
MAX_BATCH_ITEMS = 16

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
SERVER_NOT_INITIALIZED = -32002

READ_PERMS = frozenset({"conversation:read", "memory:read_pinned"})
WRITE_TOOLS = frozenset({
    "memory_record",
    "memory_confirm",
    "memory_forget",
    "memory_erase_point",
    "memory_decay",
    "memory_append",
    "memory_correct_summary",
    "memory_correct_detail",
    "memory_attest",
    "memory_link",
    "memory_unlink",
    "memory_consolidate_apply",
    "memory_propose",
    "memory_add_watch",
    "memory_remove_watch",
})
FORBIDDEN_ARG_KEYS = frozenset({
    "owner",
    "session",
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

CLIENT_CONFIG_CHOICES = (
    "cursor",
    "claude-desktop",
    "qwen-code",
    "codex",
    "generic",
)

JsonDict = dict[str, Any]
ToolHandler = Callable[["McpMemoryServer", Mapping[str, Any]], Any]


class ProtocolError(Exception):
    """JSON-RPC protocol failure with a stable error code."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class FramingError(Exception):
    """Unrecoverable stdio framing failure."""


def _json_depth(value: Any, depth: int = 0) -> int:
    if depth > MAX_JSON_DEPTH:
        return depth
    if isinstance(value, dict):
        if not value:
            return depth
        return max(_json_depth(item, depth + 1) for item in value.values())
    if isinstance(value, list):
        if not value:
            return depth
        return max(_json_depth(item, depth + 1) for item in value)
    return depth


def _dumps(payload: Any) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _hit_dict(hit: Hit) -> JsonDict:
    return {
        "memory_id": hit.memory_id,
        "version": hit.version,
        "level": hit.level,
        "score": hit.score,
        "summary": hit.summary,
        "permanent": hit.permanent,
    }


def _search_dict(search: Search) -> JsonDict:
    return {
        "point_ids": list(search.point_ids),
        "hits": [_hit_dict(hit) for hit in search.hits],
        "constraints": [
            {
                "memory_id": hit.memory_id,
                "version": hit.version,
                "summary": hit.summary,
                "permanent": hit.permanent,
            }
            for hit in search.constraints
        ],
    }


def parse_permission_flags(
    permissions: str | None,
    perm_items: list[str] | tuple[str, ...],
) -> tuple[str, ...]:
    """Parse ``--permissions`` CSV and repeatable ``--perm`` values."""
    collected: list[str] = []
    if permissions is not None:
        for raw in permissions.split(","):
            item = raw.strip()
            if item:
                collected.append(item)
    for raw in perm_items:
        item = raw.strip()
        if item:
            collected.append(item)
    if not collected:
        return DEFAULT_PERMS
    # Preserve order while dropping duplicates.
    return tuple(dict.fromkeys(collected))


def bind_access(
    *,
    owner: str,
    session: str,
    project: str | None,
    permissions: tuple[str, ...],
    read_only: bool,
) -> Access:
    granted = frozenset(permissions)
    if read_only:
        granted = granted & READ_PERMS
    return Access(owner, session, project, granted)


def _require_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be an object")
    return value


def _reject_forbidden(args: Mapping[str, Any]) -> None:
    blocked = sorted(key for key in args if key in FORBIDDEN_ARG_KEYS)
    if blocked:
        raise PermissionError(
            "tool arguments cannot override server Access or clock: "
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


def _as_raw_str(args: Mapping[str, Any], key: str, *, required: bool, max_bytes: int) -> str | None:
    """Like ``_as_str`` but allows empty / whitespace-only text (search queries)."""
    if key not in args or args[key] is None:
        if required:
            raise ValueError(f"{key} is required")
        return None
    value = args[key]
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    if len(value.encode("utf-8")) > max_bytes:
        raise ValueError(f"{key} exceeds {max_bytes} UTF-8 bytes")
    return value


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


def _details_from_args(raw: Any) -> tuple[Detail, ...]:
    if raw is None:
        return ()
    items: list[Detail] = []
    if isinstance(raw, dict):
        for key, value in raw.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValueError("fields object keys and values must be strings")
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
        label = mapping.get("label", key)
        if not isinstance(label, str):
            raise ValueError(f"fields[{index}].label must be a string")
        depth = mapping.get("depth", 1)
        if type(depth) is not int:
            raise ValueError(f"fields[{index}].depth must be an integer")
        permission = mapping.get("permission")
        if permission is not None and not isinstance(permission, str):
            raise ValueError(f"fields[{index}].permission must be a string")
        expires_at = mapping.get("expires_at")
        if expires_at is not None:
            if type(expires_at) not in (int, float) or isinstance(expires_at, bool):
                raise ValueError(f"fields[{index}].expires_at must be a finite number")
            expires_at = float(expires_at)
        items.append(Detail(key, label, value, depth=depth, permission=permission, expires_at=expires_at))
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


def tool_definitions() -> list[JsonDict]:
    str_prop = {"type": "string"}
    int_prop = {"type": "integer"}
    bool_prop = {"type": "boolean"}
    num_prop = {"type": "number"}
    fields_prop = {
        "description": "Field map {key: value}, key=value strings, or field objects.",
        "oneOf": [
            {"type": "object", "additionalProperties": {"type": "string"}},
            {"type": "array"},
        ],
    }
    return [
        _tool(
            "memory_record",
            "Record a conversation point and optionally consolidate a summary. "
            "Access is bound by the server; owner/permissions/now are rejected.",
            {
                "question": str_prop,
                "answer": str_prop,
                "source_key": str_prop,
                "summary": str_prop,
                "fact_key": str_prop,
                "scope": {"type": "string", "enum": ["user", "project", "session"]},
                "kind": str_prop,
                "canonical_key": str_prop,
                "summary_permission": str_prop,
                "expires_at": num_prop,
                "valid_from": num_prop,
                "valid_to": num_prop,
                "observed_at": num_prop,
                "admission_score": num_prop,
                "fields": fields_prop,
            },
            ["question", "answer", "source_key"],
            read_only=False,
        ),
        _tool(
            "memory_search",
            "Search visible summaries. L1 hits keep memory_id/score and set summary to null.",
            {
                "query": str_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            ["query"],
            read_only=True,
        ),
        _tool(
            "memory_get",
            "Fetch one summary-live memory by id (level ID). Returns found=false when hidden.",
            {"memory_id": str_prop},
            ["memory_id"],
            read_only=True,
        ),
        _tool(
            "memory_read_point",
            "Read a conversation point by id. Requires conversation:read.",
            {"point_id": int_prop},
            ["point_id"],
            read_only=True,
        ),
        _tool(
            "memory_confirm",
            "Confirm a summary and/or fields as permanent. Requires memory:write and memory:confirm.",
            {
                "memory_id": str_prop,
                "version": int_prop,
                "include_summary": bool_prop,
                "field_keys": {"type": "array", "items": str_prop},
            },
            ["memory_id", "version"],
            read_only=False,
        ),
        _tool(
            "memory_forget",
            "Forget a memory. Default leaves point text; erase_text=true scrubs question/answer "
            "and requires conversation:erase.",
            {
                "memory_id": str_prop,
                "erase_text": bool_prop,
            },
            ["memory_id"],
            read_only=False,
            destructive=True,
        ),
        _tool(
            "memory_erase_point",
            "Scrub one point's question/answer, hide it, and write a tombstone.",
            {"point_id": int_prop},
            ["point_id"],
            read_only=False,
            destructive=True,
        ),
        _tool(
            "memory_read_fields",
            "Read permanent field values. Requires memory:read_pinned.",
            {
                "memory_id": str_prop,
                "version": int_prop,
                "field_keys": {"type": "array", "items": str_prop},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 10},
            },
            ["memory_id", "version", "field_keys"],
            read_only=True,
        ),
        _tool(
            "memory_catalog",
            "Issue a 5-second in-process detail ticket for non-permanent fields. "
            "Redeem with memory_open_details in this same server process.",
            {
                "query": str_prop,
                "memory_id": str_prop,
                "version": int_prop,
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 10},
            },
            ["query", "memory_id", "version"],
            read_only=True,
        ),
        _tool(
            "memory_open_details",
            "Redeem a catalog ticket issued by this server process.",
            {
                "token": str_prop,
                "field_keys": {"type": "array", "items": str_prop},
            },
            ["token", "field_keys"],
            read_only=True,
        ),
        _tool(
            "memory_append",
            "Append new fields. Fails at started+75d even if search still finds the summary.",
            {
                "memory_id": str_prop,
                "version": int_prop,
                "fields": fields_prop,
            },
            ["memory_id", "version", "fields"],
            read_only=False,
        ),
        _tool(
            "memory_correct_summary",
            "Rewrite a summary. Omitting observed_at preserves the existing observed timestamp.",
            {
                "memory_id": str_prop,
                "version": int_prop,
                "summary": str_prop,
                "observed_at": num_prop,
            },
            ["memory_id", "version", "summary"],
            read_only=False,
        ),
        _tool(
            "memory_correct_detail",
            "Correct one field value.",
            {
                "memory_id": str_prop,
                "version": int_prop,
                "key": str_prop,
                "value": str_prop,
            },
            ["memory_id", "version", "key", "value"],
            read_only=False,
        ),
        _tool(
            "memory_attest",
            "Attach evidence to the current summary_revision. Requires memory:evidence and memory:attest.",
            {
                "memory_id": str_prop,
                "version": int_prop,
                "evidence_key": str_prop,
                "observed_at": num_prop,
            },
            ["memory_id", "version", "evidence_key", "observed_at"],
            read_only=False,
        ),
        _tool(
            "memory_decay",
            "Run staged retention for the bound owner (owner-global by default). "
            "Optional only_project / only_session filters match the public API.",
            {
                "only_project": str_prop,
                "only_session": str_prop,
            },
            [],
            read_only=False,
            destructive=True,
        ),
        _tool(
            "memory_decay_preview",
            "Preview decay actions through MemoryService.preview_decay. Does not mutate the live file.",
            {
                "only_project": str_prop,
                "only_session": str_prop,
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_stats",
            "Return the server-bound Access, read-only flag, and protocol metadata. No database dump.",
            {},
            [],
            read_only=True,
        ),
        _tool(
            "memory_link",
            "Create or update a typed link between two memories visible to the bound Access. "
            "Requires memory:write. Access and now are server-bound.",
            {
                "src_id": str_prop,
                "dst_id": str_prop,
                "relation": {
                    "type": "string",
                    "enum": ["supports", "contradicts", "supersedes", "relates_to", "derived_from"],
                },
                "weight": num_prop,
                "note": str_prop,
            },
            ["src_id", "dst_id", "relation"],
            read_only=False,
        ),
        _tool(
            "memory_unlink",
            "Remove owner-scoped memory links. Requires memory:write.",
            {
                "src_id": str_prop,
                "dst_id": str_prop,
                "relation": {
                    "type": "string",
                    "enum": ["supports", "contradicts", "supersedes", "relates_to", "derived_from"],
                },
            },
            ["src_id", "dst_id"],
            read_only=False,
            destructive=True,
        ),
        _tool(
            "memory_neighbors",
            "List currently visible neighbors of a visible memory. Never returns field values.",
            {
                "memory_id": str_prop,
                "direction": {"type": "string", "enum": ["out", "in", "both"]},
                "relation": {
                    "type": "string",
                    "enum": ["supports", "contradicts", "supersedes", "relates_to", "derived_from"],
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            ["memory_id"],
            read_only=True,
        ),
        _tool(
            "memory_graph_recall",
            "Search visible memories, then expand up to two visible graph hops with decayed scores. "
            "L1 seed hits keep summary null.",
            {
                "query": str_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                "hops": {"type": "integer", "minimum": 0, "maximum": 2},
                "max_neighbors_per_seed": {"type": "integer", "minimum": 1, "maximum": 20},
                "decay_factor": num_prop,
                "relation": {
                    "type": "string",
                    "enum": ["supports", "contradicts", "supersedes", "relates_to", "derived_from"],
                },
            },
            ["query"],
            read_only=True,
        ),
        _tool(
            "memory_consolidate_plan",
            "Read-only duplicate clustering and conflict detection for the bound Access. "
            "Returns ids, scores, reason codes, and counts only.",
            {
                "threshold": num_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_consolidate_apply",
            "Preview or apply guarded consolidation. Defaults to dry_run=true. "
            "Blocked when the server is read-only. Access and now are server-bound.",
            {
                "dry_run": bool_prop,
                "link_supersedes": bool_prop,
                "forget_duplicates": bool_prop,
                "threshold": num_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
            [],
            read_only=False,
            destructive=True,
        ),
        _tool(
            "memory_ingest_text",
            "Parse inline Markdown or JSONL and preview or admit memories. "
            "Defaults to dry_run=true. Accepts content only; filesystem paths "
            "are rejected. Access and now are server-bound.",
            {
                "content": str_prop,
                "format": {"type": "string", "enum": ["markdown", "jsonl"]},
                "scope": {"type": "string", "enum": ["user", "project", "session"]},
                "dry_run": bool_prop,
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 1048576},
            },
            ["content"],
            read_only=False,
        ),
        _tool(
            "memory_export_markdown",
            "Export Access-visible L1 summaries as deterministic Markdown. "
            "Read-only; never returns field values. Access and now are server-bound.",
            {
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_timeline",
            "Group Access-visible memories into deterministic UTC day or ISO week "
            "buckets. Read-only; never returns field values. Access and now are "
            "server-bound.",
            {
                "since": num_prop,
                "until": num_prop,
                "bucket": {"type": "string", "enum": ["day", "week"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_digest",
            "Build a deterministic Access-scoped session digest and decay forecast. "
            "Read-only; never returns field values. Access and now are server-bound.",
            {
                "since": num_prop,
                "until": num_prop,
                "expiring_within_seconds": num_prop,
                "top_terms": {"type": "integer", "minimum": 1, "maximum": 50},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_policy_check",
            "Evaluate a declarative retention and hygiene policy over Access-visible "
            "memories. Read-only; never returns field values or raw secrets. "
            "Access and now are server-bound.",
            {
                "policy": {"type": "object"},
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_handoff_export",
            "Export a verified Access-scoped L1 handoff packet. Read-only; "
            "never returns field values. Secrets are redacted by default. "
            "Access and now are server-bound.",
            {
                "query": str_prop,
                "scopes": {"type": "array", "items": {"type": "string"}},
                "budget_tokens": {"type": "integer", "minimum": 32, "maximum": 1000000},
                "title": str_prop,
                "redact_secrets": bool_prop,
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_handoff_verify",
            "Verify an inline handoff packet. Read-only; rejects tampering, "
            "NaN/Inf, NUL bytes, and oversized payloads.",
            {
                "packet": {"type": "object"},
            },
            ["packet"],
            read_only=True,
        ),
        _tool(
            "memory_handoff_import",
            "Verify and preview or import an inline handoff packet. Defaults to "
            "dry_run=true. Accepts packet only; filesystem paths are rejected. "
            "Access and now are server-bound.",
            {
                "packet": {"type": "object"},
                "scope": {"type": "string", "enum": ["user", "project", "session"]},
                "dry_run": bool_prop,
                "redact_on_import": bool_prop,
                "recreate_links": bool_prop,
            },
            ["packet"],
            read_only=False,
        ),
        _tool(
            "memory_export_sync_bundle",
            "Export an Access-scoped offline sync bundle of live L1 memories. "
            "Read-only; never returns field values. Access and now are server-bound.",
            {
                "since": num_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_preview_sync_import",
            "Preview a sync bundle against local Access-scoped memories. "
            "Read-only; classifies identical, new, and conflict items. "
            "Accepts an inline bundle only.",
            {
                "bundle": {"type": "object"},
            },
            ["bundle"],
            read_only=True,
        ),
        _tool(
            "memory_policy_scan",
            "Scan inline text for leaked secret patterns and return findings plus "
            "redacted_text. Read-only; findings never echo raw secret values.",
            {
                "text": str_prop,
                "custom_rules": {"type": "object"},
            },
            ["text"],
            read_only=True,
        ),
        _tool(
            "memory_pack_context",
            "Pack visible summaries into a token-budgeted prompt. Read-only; "
            "never returns field values. Access and now are server-bound.",
            {
                "query": str_prop,
                "budget_tokens": {"type": "integer", "minimum": 32, "maximum": 1000000},
                "format": {"type": "string", "enum": ["markdown", "xml", "json"]},
                "include_graph": bool_prop,
                "max_hops": {"type": "integer", "minimum": 0, "maximum": 2},
                "suppress_superseded": bool_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                "allow_truncate": bool_prop,
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_explain_recall",
            "Explain Access-scoped recall ranking and score breakdown. Read-only; "
            "never returns field values. Access and now are server-bound.",
            {
                "query": str_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                "kinds": {"type": "array", "items": {"type": "string"}},
                "min_confidence": num_prop,
                "include_unconfirmed": bool_prop,
                "include_graph": bool_prop,
                "hops": {"type": "integer", "minimum": 0, "maximum": 2},
                "exclude_superseded": bool_prop,
                "max_excluded": {"type": "integer", "minimum": 0, "maximum": 50},
            },
            ["query"],
            read_only=True,
        ),
        _tool(
            "memory_why_not",
            "Explain why a memory id was or was not returned for a query. "
            "Read-only; inaccessible ids return not_found_or_inaccessible. "
            "Access and now are server-bound.",
            {
                "memory_id": str_prop,
                "query": str_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                "kinds": {"type": "array", "items": {"type": "string"}},
                "min_confidence": num_prop,
                "include_unconfirmed": bool_prop,
                "include_graph": bool_prop,
                "hops": {"type": "integer", "minimum": 0, "maximum": 2},
                "exclude_superseded": bool_prop,
            },
            ["memory_id", "query"],
            read_only=True,
        ),
        _tool(
            "memory_list_proposals",
            "List or fetch Access-scoped staging proposals. Read-only; missing "
            "memory_proposals returns an empty list. Access and now are server-bound.",
            {
                "proposal_id": str_prop,
                "status": {"type": "string", "enum": ["pending", "approved", "rejected"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                "include_preview": bool_prop,
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_propose",
            "Stage a guarded change-set proposal. Does not mutate live memory. "
            "Secret scans record rule IDs and counts only. Access and now are server-bound.",
            {
                "action": {
                    "type": "string",
                    "enum": ["create", "correct_summary", "forget", "link"],
                },
                "payload": {"type": "object"},
                "proposer": str_prop,
                "source_ref": str_prop,
                "rationale": str_prop,
            },
            ["action", "payload"],
            read_only=False,
        ),
        _tool(
            "memory_review_proposal",
            "Approve or reject staged proposals. Defaults to dry_run=true. "
            "dry_run=false is blocked under --read-only. Access and now are server-bound.",
            {
                "proposal_id": str_prop,
                "proposal_ids": {"type": "array", "items": {"type": "string"}},
                "decision": {"type": "string", "enum": ["approve", "reject"]},
                "dry_run": bool_prop,
                "allow_secrets": bool_prop,
                "reviewer_note": str_prop,
            },
            ["decision"],
            read_only=False,
        ),
        _tool(
            "memory_federated_sources",
            "List pre-registered federated source aliases and weights. "
            "Read-only; never returns host filesystem paths. Access and now are server-bound.",
            {
                "include_primary": bool_prop,
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_federated_recall",
            "Recall L1 summaries across the bound DB and pre-registered federated "
            "sources. Read-only; aliases only, never raw paths. Access and now are server-bound.",
            {
                "query": str_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                "fusion": {"type": "string", "enum": ["rrf", "weighted"]},
                "dedup": bool_prop,
                "strict": bool_prop,
                "include_primary": bool_prop,
                "sources": {"type": "array", "items": {"type": "string"}},
            },
            ["query"],
            read_only=True,
        ),
        _tool(
            "memory_federated_pack",
            "Pack federated L1 summaries under a token budget with source attribution. "
            "Read-only; aliases only, never raw paths. Access and now are server-bound.",
            {
                "query": str_prop,
                "budget_tokens": {"type": "integer", "minimum": 32, "maximum": 1000000},
                "format": {"type": "string", "enum": ["markdown", "xml", "json"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                "fusion": {"type": "string", "enum": ["rrf", "weighted"]},
                "dedup": bool_prop,
                "strict": bool_prop,
                "include_primary": bool_prop,
                "sources": {"type": "array", "items": {"type": "string"}},
            },
            ["query"],
            read_only=True,
        ),
        _tool(
            "memory_list_watches",
            "List Access-scoped memory watches. Read-only; missing "
            "memory_watches returns an empty list. Access and now are server-bound.",
            {
                "enabled_only": bool_prop,
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_evaluate_watches",
            "Evaluate enabled Access-scoped watches and optional ad-hoc rules. "
            "Read-only; never echoes raw secrets. Access and now are server-bound.",
            {
                "only_triggered": bool_prop,
                "rules": {"type": "array", "items": {"type": "object"}},
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_add_watch",
            "Add or upsert a named watch in the bound Access scope. "
            "Re-adding the same name returns updated=true. Access and now are server-bound.",
            {
                "name": str_prop,
                "rule_type": {
                    "type": "string",
                    "enum": [
                        "query_match",
                        "expiring_soon",
                        "unconfirmed_ratio",
                        "pending_proposals",
                        "secret_hygiene",
                    ],
                },
                "params": {"type": "object"},
                "severity": {"type": "string", "enum": ["info", "warning", "critical"]},
                "enabled": bool_prop,
            },
            ["name", "rule_type"],
            read_only=False,
        ),
        _tool(
            "memory_remove_watch",
            "Remove a scoped watch by watch_id or name. Missing or other-scope "
            "ids return deleted=false with no metadata leakage. Access and now are server-bound.",
            {
                "watch_id": str_prop,
                "name": str_prop,
            },
            [],
            read_only=False,
            destructive=True,
        ),
        _tool(
            "memory_ground_claim",
            "Ground a claim, claim list, or multi-sentence text against Access-scoped "
            "L1 memories. Read-only; never returns field values. Access and now are server-bound.",
            {
                "claim": str_prop,
                "claims": {"type": "array", "items": {"type": "string"}},
                "text": str_prop,
                "include_unconfirmed": bool_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            [],
            read_only=True,
        ),
        _tool(
            "memory_provenance",
            "Return L1-safe provenance for one memory id. Read-only; inaccessible ids "
            "return found=false with no metadata leakage. Access and now are server-bound.",
            {
                "memory_id": str_prop,
            },
            ["memory_id"],
            read_only=True,
        ),
        _tool(
            "memory_audit_events",
            "List owner-scoped tamper-evident audit events for the bound Access. "
            "Never returns memory text and cannot override owner.",
            {
                "action": str_prop,
                "surface": str_prop,
                "outcome": str_prop,
                "since": num_prop,
                "until": num_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
            },
            [],
            read_only=True,
        ),
    ]


TOOL_INDEX = {item["name"]: item for item in tool_definitions()}

RESOURCE_ITEM_PREFIX = "memory://item/"
RECENT_RESOURCE_LIMIT = 20


def prompt_definitions() -> list[JsonDict]:
    return [
        {
            "name": "memory_recall",
            "description": (
                "Guide a recall pass over layered-memory: search first, honor L1 "
                "summary redaction, then fetch a visible id. Never invent hidden text."
            ),
            "arguments": [
                {
                    "name": "query",
                    "description": "Recall query or topic to search for.",
                    "required": True,
                }
            ],
        },
        {
            "name": "memory_capture",
            "description": (
                "Guide a capture pass: record a conversation point and optional "
                "summary without escalating Access or bypassing --read-only."
            ),
            "arguments": [
                {
                    "name": "topic",
                    "description": "Short topic or source key for the new memory.",
                    "required": False,
                }
            ],
        },
    ]


PROMPT_INDEX = {item["name"]: item for item in prompt_definitions()}


@dataclass(frozen=True)
class ServerConfig:
    db: str
    access: Access
    read_only: bool
    max_message_bytes: int
    now: float | None = None
    enable_study: bool = False
    course: str | None = None
    federated_sources: tuple[FederatedSource, ...] = ()


class StdioFramer:
    """Read/write MCP messages using NDJSON or Content-Length framing."""

    def __init__(self, stdin: BinaryIO, stdout: BinaryIO, max_message_bytes: int) -> None:
        self.stdin = stdin
        self.stdout = stdout
        self.max_message_bytes = max_message_bytes
        self.mode: str | None = None

    def read_message(self) -> bytes | None:
        first = self._read_first_line()
        if first is None:
            return None
        stripped = first.lstrip()
        if stripped.lower().startswith(b"content-length:"):
            self.mode = self.mode or "content-length"
            if self.mode != "content-length":
                raise FramingError("mixed stdio framing is not supported")
            return self._read_content_length_body(first)
        self.mode = self.mode or "ndjson"
        if self.mode != "ndjson":
            raise FramingError("mixed stdio framing is not supported")
        if len(first) > self.max_message_bytes:
            self._drain_ndjson_line(first)
            raise ProtocolError(INVALID_REQUEST, "message exceeds max_message_bytes")
        line = first.rstrip(b"\r\n")
        if line.startswith(b"\xef\xbb\xbf"):
            line = line[3:]
        if not line.strip():
            return self.read_message()
        return line

    def write_message(self, payload: Any) -> None:
        body = _dumps(payload)
        if self.mode == "content-length":
            header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            self.stdout.write(header + body)
        else:
            self.stdout.write(body + b"\n")
        self.stdout.flush()

    def _read_first_line(self) -> bytes | None:
        buf = bytearray()
        limit = max(self.max_message_bytes, MAX_HEADER_BYTES) + 1
        while True:
            chunk = self.stdin.read(1)
            if not chunk:
                return bytes(buf) if buf else None
            buf.extend(chunk)
            if chunk == b"\n":
                return bytes(buf)
            if len(buf) >= limit:
                # Oversized first line: keep draining through newline if NDJSON-like.
                if not bytes(buf).lstrip().lower().startswith(b"content-length:"):
                    self._drain_until_newline()
                    raise ProtocolError(INVALID_REQUEST, "message exceeds max_message_bytes")
                raise FramingError("header line exceeds limit")

    def _drain_until_newline(self) -> None:
        while True:
            chunk = self.stdin.read(1)
            if not chunk or chunk == b"\n":
                return

    def _drain_ndjson_line(self, already: bytes) -> None:
        if already.endswith(b"\n"):
            return
        self._drain_until_newline()

    def _read_content_length_body(self, first_header: bytes) -> bytes:
        headers = [self._parse_header_line(first_header)]
        header_bytes = len(first_header)
        while True:
            line = self._read_header_line()
            if line is None:
                raise FramingError("EOF inside Content-Length headers")
            header_bytes += len(line)
            if header_bytes > MAX_HEADER_BYTES:
                raise FramingError("Content-Length headers exceed limit")
            if line in (b"\n", b"\r\n"):
                break
            headers.append(self._parse_header_line(line))
        length_values = [value for key, value in headers if key == "content-length"]
        if len(length_values) != 1:
            raise ProtocolError(INVALID_REQUEST, "Content-Length must appear exactly once")
        raw_len = length_values[0]
        if not raw_len.isdigit():
            raise ProtocolError(INVALID_REQUEST, "Content-Length must be a non-negative integer")
        length = int(raw_len)
        if length > self.max_message_bytes:
            # Drain a bounded oversized body so a later message cannot be smuggled
            # through leftover bytes; refuse unbounded lengths without reading.
            if length <= MAX_MAX_MESSAGE_BYTES:
                drained = self._read_exact(length)
                if drained is None:
                    raise FramingError("EOF inside oversized Content-Length body")
                raise ProtocolError(INVALID_REQUEST, "message exceeds max_message_bytes")
            raise FramingError("Content-Length exceeds drain limit")
        body = self._read_exact(length)
        if body is None:
            raise FramingError("EOF inside Content-Length body")
        return body

    def _read_header_line(self) -> bytes | None:
        buf = bytearray()
        while True:
            chunk = self.stdin.read(1)
            if not chunk:
                return bytes(buf) if buf else None
            buf.extend(chunk)
            if chunk == b"\n":
                return bytes(buf)
            if len(buf) > MAX_HEADER_BYTES:
                raise FramingError("header line exceeds limit")

    def _read_exact(self, length: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < length:
            chunk = self.stdin.read(length - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    @staticmethod
    def _parse_header_line(line: bytes) -> tuple[str, str]:
        text = line.decode("ascii", "replace").strip()
        if ":" not in text:
            raise ProtocolError(INVALID_REQUEST, "malformed Content-Length header")
        key, value = text.split(":", 1)
        return key.strip().lower(), value.strip()


class McpMemoryServer:
    """JSON-RPC MCP server bound to one MemoryService and one Access."""

    def __init__(self, config: ServerConfig, service: MemoryService | None = None) -> None:
        self.config = config
        self.service = service if service is not None else MemoryService(config.db)
        self.graph = MemoryGraph(self.service)
        self.audit = AuditLog(self.service)
        self.consolidate = ConsolidationAdvisor(self.service)
        self.initialized = False
        self.handshake_complete = False
        self.protocol_version = LATEST_PROTOCOL_VERSION
        self.study_bridge: StudyMcpBridge | None = None
        if config.enable_study:
            self.study_bridge = StudyMcpBridge(
                self.service,
                config.access,
                now=config.now,
                course=config.course,
            )
        self._handlers: dict[str, ToolHandler] = {
            "memory_record": McpMemoryServer._tool_record,
            "memory_search": McpMemoryServer._tool_search,
            "memory_get": McpMemoryServer._tool_get,
            "memory_read_point": McpMemoryServer._tool_read_point,
            "memory_confirm": McpMemoryServer._tool_confirm,
            "memory_forget": McpMemoryServer._tool_forget,
            "memory_erase_point": McpMemoryServer._tool_erase_point,
            "memory_read_fields": McpMemoryServer._tool_read_fields,
            "memory_catalog": McpMemoryServer._tool_catalog,
            "memory_open_details": McpMemoryServer._tool_open_details,
            "memory_append": McpMemoryServer._tool_append,
            "memory_correct_summary": McpMemoryServer._tool_correct_summary,
            "memory_correct_detail": McpMemoryServer._tool_correct_detail,
            "memory_attest": McpMemoryServer._tool_attest,
            "memory_decay": McpMemoryServer._tool_decay,
            "memory_decay_preview": McpMemoryServer._tool_decay_preview,
            "memory_stats": McpMemoryServer._tool_stats,
            "memory_link": McpMemoryServer._tool_link,
            "memory_unlink": McpMemoryServer._tool_unlink,
            "memory_neighbors": McpMemoryServer._tool_neighbors,
            "memory_graph_recall": McpMemoryServer._tool_graph_recall,
            "memory_audit_events": McpMemoryServer._tool_audit_events,
            "memory_consolidate_plan": McpMemoryServer._tool_consolidate_plan,
            "memory_consolidate_apply": McpMemoryServer._tool_consolidate_apply,
            "memory_pack_context": McpMemoryServer._tool_pack_context,
            "memory_ingest_text": McpMemoryServer._tool_ingest_text,
            "memory_export_markdown": McpMemoryServer._tool_export_markdown,
            "memory_timeline": McpMemoryServer._tool_timeline,
            "memory_digest": McpMemoryServer._tool_digest,
            "memory_policy_check": McpMemoryServer._tool_policy_check,
            "memory_policy_scan": McpMemoryServer._tool_policy_scan,
            "memory_handoff_export": McpMemoryServer._tool_handoff_export,
            "memory_handoff_verify": McpMemoryServer._tool_handoff_verify,
            "memory_handoff_import": McpMemoryServer._tool_handoff_import,
            "memory_export_sync_bundle": McpMemoryServer._tool_export_sync_bundle,
            "memory_preview_sync_import": McpMemoryServer._tool_preview_sync_import,
            "memory_explain_recall": McpMemoryServer._tool_explain_recall,
            "memory_why_not": McpMemoryServer._tool_why_not,
            "memory_ground_claim": McpMemoryServer._tool_ground_claim,
            "memory_provenance": McpMemoryServer._tool_provenance,
            "memory_list_proposals": McpMemoryServer._tool_list_proposals,
            "memory_propose": McpMemoryServer._tool_propose,
            "memory_review_proposal": McpMemoryServer._tool_review_proposal,
            "memory_federated_sources": McpMemoryServer._tool_federated_sources,
            "memory_federated_recall": McpMemoryServer._tool_federated_recall,
            "memory_federated_pack": McpMemoryServer._tool_federated_pack,
            "memory_list_watches": McpMemoryServer._tool_list_watches,
            "memory_evaluate_watches": McpMemoryServer._tool_evaluate_watches,
            "memory_add_watch": McpMemoryServer._tool_add_watch,
            "memory_remove_watch": McpMemoryServer._tool_remove_watch,
        }
        if self.study_bridge is not None:
            for name, handler in self.study_bridge.handlers().items():
                self._handlers[name] = _bind_study_handler(handler)

    @property
    def access(self) -> Access:
        return self.config.access

    def serve(self, stdin: BinaryIO, stdout: BinaryIO) -> int:
        framer = StdioFramer(stdin, stdout, self.config.max_message_bytes)
        while True:
            try:
                raw = framer.read_message()
            except ProtocolError as exc:
                framer.write_message(self._error(None, exc.code, exc.message, exc.data))
                if "exceeds max_message_bytes" in exc.message:
                    continue
                return 1
            except FramingError as exc:
                self._log(f"framing error: {exc}")
                return 1
            if raw is None:
                return 0
            try:
                outgoing = self.handle_raw(raw)
            except Exception:
                self._log("internal error while handling message")
                outgoing = [self._error(None, INTERNAL_ERROR, "internal error")]
            for message in outgoing:
                framer.write_message(message)

    def handle_raw(self, raw: bytes) -> list[JsonDict]:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return [self._error(None, PARSE_ERROR, "message is not valid UTF-8")]
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return [self._error(None, PARSE_ERROR, "parse error")]
        if _json_depth(payload) > MAX_JSON_DEPTH:
            return [self._error(None, INVALID_REQUEST, "JSON nesting exceeds limit")]
        if isinstance(payload, list):
            return self._handle_batch(payload)
        response = self._handle_one(payload)
        return [] if response is None else [response]

    def _handle_batch(self, payload: list[Any]) -> list[JsonDict]:
        if not payload:
            return [self._error(None, INVALID_REQUEST, "batch must not be empty")]
        if len(payload) > MAX_BATCH_ITEMS:
            return [self._error(None, INVALID_REQUEST, "batch exceeds item limit")]
        if any(isinstance(item, dict) and item.get("method") == "initialize" for item in payload):
            return [self._error(None, INVALID_REQUEST, "initialize must not be batched")]
        responses: list[JsonDict] = []
        for item in payload:
            response = self._handle_one(item)
            if response is not None:
                responses.append(response)
        return responses

    def _handle_one(self, payload: Any) -> JsonDict | None:
        if not isinstance(payload, dict):
            return self._error(None, INVALID_REQUEST, "request must be an object")
        if payload.get("jsonrpc") != "2.0":
            return self._error(payload.get("id"), INVALID_REQUEST, "jsonrpc must be \"2.0\"")
        method = payload.get("method")
        msg_id = payload.get("id", _MISSING)
        is_notification = msg_id is _MISSING
        if not is_notification and not _valid_id(msg_id):
            return self._error(None, INVALID_REQUEST, "id must be a string or number")
        if not isinstance(method, str) or not method:
            if is_notification:
                return None
            return self._error(msg_id, INVALID_REQUEST, "method is required")
        params = payload.get("params", {})
        if params is None:
            params = {}
        try:
            result = self._dispatch(method, params, is_notification=is_notification)
        except ProtocolError as exc:
            if is_notification:
                return None
            return self._error(msg_id, exc.code, exc.message, exc.data)
        except Exception:
            self._log("internal error in dispatch")
            if is_notification:
                return None
            return self._error(msg_id, INTERNAL_ERROR, "internal error")
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _dispatch(self, method: str, params: Any, *, is_notification: bool) -> Any:
        if method == "initialize":
            if is_notification:
                raise ProtocolError(INVALID_REQUEST, "initialize must be a request")
            return self._initialize(params)
        if method == "notifications/initialized":
            self.handshake_complete = True
            return None
        if method == "notifications/cancelled":
            return None
        if method == "ping":
            return {}
        if not self.initialized:
            raise ProtocolError(SERVER_NOT_INITIALIZED, "server not initialized")
        if method == "tools/list":
            if params not in ({}, None) and not isinstance(params, dict):
                raise ProtocolError(INVALID_PARAMS, "params must be an object")
            return {"tools": self._tool_list()}
        if method == "tools/call":
            return self._tools_call(params)
        if method == "resources/list":
            if params not in ({}, None) and not isinstance(params, dict):
                raise ProtocolError(INVALID_PARAMS, "params must be an object")
            return {"resources": self._resource_list()}
        if method == "resources/templates/list":
            return {
                "resourceTemplates": [
                    {
                        "uriTemplate": "memory://item/{id}",
                        "name": "memory_item",
                        "description": (
                            "Read one summary-live memory by id. Hidden, expired, "
                            "out-of-scope, or permission-locked memories are omitted."
                        ),
                        "mimeType": "application/json",
                    }
                ]
            }
        if method == "resources/read":
            return self._resources_read(params)
        if method == "prompts/list":
            if params not in ({}, None) and not isinstance(params, dict):
                raise ProtocolError(INVALID_PARAMS, "params must be an object")
            return {"prompts": prompt_definitions()}
        if method == "prompts/get":
            return self._prompts_get(params)
        raise ProtocolError(METHOD_NOT_FOUND, f"method not found: {method}")

    def _initialize(self, params: Any) -> JsonDict:
        mapping = params if isinstance(params, dict) else {}
        requested = mapping.get("protocolVersion")
        if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS:
            self.protocol_version = requested
        else:
            self.protocol_version = LATEST_PROTOCOL_VERSION
        self.initialized = True
        return {
            "protocolVersion": self.protocol_version,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
                "prompts": {"listChanged": False},
            },
            "serverInfo": {"name": SERVER_NAME, "version": __version__},
            "instructions": (
                "layered-memory MCP server. Access is bound at process start; "
                "tool arguments cannot change owner, session, project, or permissions. "
                "Search L1 hits redact summary text. Default forget leaves point text. "
                "memory://health is a privacy-safe read-only diagnostics report."
            ),
        }

    def _tools_call(self, params: Any) -> JsonDict:
        mapping = _require_mapping_protocol(params, "params")
        name = mapping.get("name")
        if not isinstance(name, str) or not name:
            raise ProtocolError(INVALID_PARAMS, "tools/call requires a tool name")
        arguments = mapping.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise ProtocolError(INVALID_PARAMS, "arguments must be an object")
        handler = self._handlers.get(name)
        if handler is None:
            raise ProtocolError(INVALID_PARAMS, f"unknown tool: {name}")
        ingest_execute = (
            name == "memory_ingest_text"
            and arguments.get("dry_run", True) is False
        )
        handoff_execute = (
            name == "memory_handoff_import"
            and arguments.get("dry_run", True) is False
        )
        review_execute = (
            name == "memory_review_proposal"
            and arguments.get("dry_run", True) is False
        )
        mutating = (
            name in WRITE_TOOLS
            or name in STUDY_WRITE_TOOLS
            or ingest_execute
            or handoff_execute
            or review_execute
        )
        dry_apply = (
            name == "memory_consolidate_apply"
            and arguments.get("dry_run", True) is not False
        )
        if self.config.read_only and mutating:
            self._audit_mcp_event(
                name,
                arguments,
                outcome="denied",
                detail={"reason_code": "read_only", "denied": True},
            )
            return _tool_error("PermissionError", "server is read-only")
        try:
            _reject_forbidden(arguments)
            result = handler(self, arguments)
            if self.study_bridge is not None and name.startswith("study_"):
                result = sanitize_study_payload(result)
        except PermissionError as exc:
            if (mutating and not dry_apply) or any(key in FORBIDDEN_ARG_KEYS for key in arguments):
                reason = (
                    "privilege_escalation"
                    if any(key in FORBIDDEN_ARG_KEYS for key in arguments)
                    else "permission"
                )
                self._audit_mcp_event(
                    name,
                    arguments,
                    outcome="denied",
                    detail={"reason_code": reason, "denied": True, "error_type": "PermissionError"},
                )
            return _tool_error("PermissionError", str(exc))
        except LookupError as exc:
            if mutating and not dry_apply:
                self._audit_mcp_event(
                    name, arguments, outcome="error",
                    detail={"reason_code": "not_visible", "error_type": "LookupError"},
                )
            return _tool_error("LookupError", str(exc))
        except KeyError as exc:
            if mutating and not dry_apply:
                self._audit_mcp_event(
                    name, arguments, outcome="error",
                    detail={"reason_code": "missing_key", "error_type": "KeyError"},
                )
            return _tool_error("KeyError", str(exc))
        except (ValueError, TypeError) as exc:
            if mutating and not dry_apply:
                self._audit_mcp_event(
                    name, arguments, outcome="error",
                    detail={"reason_code": "invalid", "error_type": type(exc).__name__},
                )
            return _tool_error(type(exc).__name__, str(exc))
        except sqlite3.Error:
            if mutating and not dry_apply:
                self._audit_mcp_event(
                    name, arguments, outcome="error",
                    detail={"reason_code": "database", "error_type": "sqlite3.Error"},
                )
            return _tool_error("sqlite3.Error", "database error")
        except Exception:
            self._log(f"tool {name} failed")
            if mutating and not dry_apply:
                self._audit_mcp_event(
                    name, arguments, outcome="error",
                    detail={"reason_code": "internal", "error_type": "InternalError"},
                )
            return _tool_error("InternalError", "internal error")
        if mutating:
            skip_dry_apply = (
                name == "memory_consolidate_apply"
                and isinstance(result, dict)
                and bool(result.get("dry_run", True))
            )
            skip_ingest = name == "memory_ingest_text"
            skip_handoff = name == "memory_handoff_import"
            if not skip_dry_apply and not skip_ingest and not skip_handoff:
                # apply_consolidation already records a single privacy-safe
                # consolidate event on execute; skip the generic surface event.
                if name != "memory_consolidate_apply":
                    self._audit_mcp_event(name, arguments, outcome="ok", result=result)
        return {
            "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
            "isError": False,
            "structuredContent": result if isinstance(result, dict) else {"result": result},
        }

    def _now(self) -> float | None:
        return self.config.now

    def _tool_record(self, args: Mapping[str, Any]) -> JsonDict:
        allowed = frozenset({
            "question", "answer", "source_key", "summary", "fact_key", "scope", "kind",
            "canonical_key", "summary_permission", "expires_at", "valid_from", "valid_to",
            "observed_at", "admission_score", "fields",
        })
        _reject_unknown(args, allowed)
        question = _as_str(args, "question", required=True, max_bytes=8192)
        answer = _as_str(args, "answer", required=True, max_bytes=16384)
        source_key = _as_str(args, "source_key", required=True, max_bytes=4096)
        assert question is not None and answer is not None and source_key is not None
        point_id = self.service.record_point(
            self.access, question, answer, source_key=source_key, now=self._now()
        )
        result: JsonDict = {"point_id": point_id}
        summary = _as_str(args, "summary", required=False, max_bytes=4096)
        if summary is None:
            return result
        fact_key = _as_str(args, "fact_key", required=False, max_bytes=256) or source_key
        scope = _as_str(args, "scope", required=False, max_bytes=32) or "user"
        if scope not in {"user", "project", "session"}:
            raise ValueError("scope must be user, project, or session")
        kind = _as_str(args, "kind", required=False, max_bytes=64) or "fact"
        canonical = _as_str(args, "canonical_key", required=False, max_bytes=256)
        permission = _as_str(args, "summary_permission", required=False, max_bytes=256)
        score = _as_float(args, "admission_score", required=False)
        admission = self.service.consolidate(
            self.access,
            point_id,
            Draft(
                summary,
                fact_key,
                scope=scope,
                kind=kind,
                canonical_key=canonical,
                permission=permission,
                expires_at=_as_float(args, "expires_at", required=False),
                valid_from=_as_float(args, "valid_from", required=False),
                valid_to=_as_float(args, "valid_to", required=False),
                details=_details_from_args(args.get("fields")),
                observed_at=_as_float(args, "observed_at", required=False),
            ),
            admission_score=1.0 if score is None else score,
            now=self._now(),
        )
        result["admission"] = {
            "status": admission.status,
            "memory_id": admission.memory_id,
            "version": admission.version,
            "pending_details": list(admission.pending_details),
        }
        return result

    def _tool_search(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"query", "limit"}))
        query = _as_raw_str(args, "query", required=True, max_bytes=4096)
        assert query is not None
        limit = _as_int(args, "limit", required=False, lower=1, upper=50)
        search = self.service.search(
            self.access, query, limit=10 if limit is None else limit, now=self._now()
        )
        return _search_dict(search)

    def _tool_get(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        assert memory_id is not None
        hit = self.service.get_memory(self.access, memory_id, now=self._now())
        if hit is None:
            return {"found": False, "hit": None}
        return {"found": True, "hit": _hit_dict(hit)}

    def _tool_read_point(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"point_id"}))
        point_id = _as_int(args, "point_id", required=True, lower=1, upper=MAX_ID)
        assert point_id is not None
        row = self.service.read_point(self.access, point_id, now=self._now())
        if row is None:
            return {"found": False, "question": None, "answer": None}
        return {"found": True, "question": row[0], "answer": row[1]}

    def _tool_confirm(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id", "version", "include_summary", "field_keys"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        version = _as_int(args, "version", required=True, lower=1, upper=MAX_ID)
        include_summary = _as_bool(args, "include_summary", default=True)
        field_keys = _as_str_list(args, "field_keys", required=False) or []
        assert memory_id is not None and version is not None
        new_version = self.service.confirm_memory(
            self.access,
            memory_id,
            version,
            include_summary=include_summary,
            field_keys=tuple(field_keys),
            now=self._now(),
        )
        return {"version": new_version}

    def _tool_forget(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id", "erase_text"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        erase_text = _as_bool(args, "erase_text", default=False)
        assert memory_id is not None
        forgotten = self.service.forget_memory(
            self.access, memory_id, now=self._now(), erase_text=erase_text
        )
        return {"forgotten": forgotten, "erase_text": erase_text}

    def _tool_erase_point(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"point_id"}))
        point_id = _as_int(args, "point_id", required=True, lower=1, upper=MAX_ID)
        assert point_id is not None
        erased = self.service.erase_point_text(self.access, point_id, now=self._now())
        return {"erased": erased}

    def _tool_read_fields(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id", "version", "field_keys", "max_depth"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        version = _as_int(args, "version", required=True, lower=1, upper=MAX_ID)
        keys = _as_str_list(args, "field_keys", required=True)
        max_depth = _as_int(args, "max_depth", required=False, lower=1, upper=10)
        assert memory_id is not None and version is not None and keys is not None
        values = self.service.read_permanent_details(
            self.access,
            memory_id,
            version,
            keys,
            max_depth=1 if max_depth is None else max_depth,
            now=self._now(),
        )
        return {"values": values}

    def _tool_catalog(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"query", "memory_id", "version", "max_depth"}))
        query = _as_raw_str(args, "query", required=True, max_bytes=4096)
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        version = _as_int(args, "version", required=True, lower=1, upper=MAX_ID)
        max_depth = _as_int(args, "max_depth", required=False, lower=1, upper=10)
        assert query is not None and memory_id is not None and version is not None
        catalog = self.service.field_catalog(
            self.access,
            query,
            memory_id,
            version,
            max_depth=1 if max_depth is None else max_depth,
            now=self._now(),
        )
        if catalog is None:
            return {"token": None, "search": None}
        search, token = catalog
        return {"token": token, "search": _search_dict(search)}

    def _tool_open_details(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"token", "field_keys"}))
        token = _as_str(args, "token", required=True, max_bytes=256)
        keys = _as_str_list(args, "field_keys", required=True)
        assert token is not None and keys is not None
        values = self.service.open_details(self.access, token, keys, now=self._now())
        return {"values": values}

    def _tool_append(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id", "version", "fields"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        version = _as_int(args, "version", required=True, lower=1, upper=MAX_ID)
        details = _details_from_args(args.get("fields"))
        if not details:
            raise ValueError("fields must not be empty")
        assert memory_id is not None and version is not None
        new_version = self.service.append_details(
            self.access, memory_id, version, details, now=self._now()
        )
        return {"version": new_version}

    def _tool_correct_summary(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id", "version", "summary", "observed_at"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        version = _as_int(args, "version", required=True, lower=1, upper=MAX_ID)
        summary = _as_str(args, "summary", required=True, max_bytes=4096)
        observed_at = _as_float(args, "observed_at", required=False)
        assert memory_id is not None and version is not None and summary is not None
        new_version = self.service.correct_summary(
            self.access,
            memory_id,
            version,
            summary,
            observed_at=observed_at,
            now=self._now(),
        )
        return {"version": new_version}

    def _tool_correct_detail(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id", "version", "key", "value"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        version = _as_int(args, "version", required=True, lower=1, upper=MAX_ID)
        key = _as_str(args, "key", required=True, max_bytes=128)
        value = _as_str(args, "value", required=True, max_bytes=8192)
        assert memory_id is not None and version is not None and key is not None and value is not None
        new_version = self.service.correct_detail(
            self.access, memory_id, version, key, value, now=self._now()
        )
        return {"version": new_version}

    def _tool_attest(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id", "version", "evidence_key", "observed_at"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        version = _as_int(args, "version", required=True, lower=1, upper=MAX_ID)
        evidence_key = _as_str(args, "evidence_key", required=True, max_bytes=512)
        observed_at = _as_float(args, "observed_at", required=True)
        assert (
            memory_id is not None
            and version is not None
            and evidence_key is not None
            and observed_at is not None
        )
        attested = self.service.attest(
            self.access,
            memory_id,
            version,
            evidence_key=evidence_key,
            observed_at=observed_at,
            now=self._now(),
        )
        return {"attested": attested}

    def _decay_filters(self, args: Mapping[str, Any]) -> tuple[str | None, str | None]:
        _reject_unknown(args, frozenset({"only_project", "only_session"}))
        project = _as_str(args, "only_project", required=False, max_bytes=256)
        session = _as_str(args, "only_session", required=False, max_bytes=256)
        return project, session

    def _format_decay(self, actions: Any) -> JsonDict:
        return {
            "actions": [
                {
                    "memory_id": memory_id,
                    "action": action,
                    "target": target,
                    "key": key,
                }
                for memory_id, action, target, key in actions
            ]
        }

    def _tool_decay(self, args: Mapping[str, Any]) -> JsonDict:
        project, session = self._decay_filters(args)
        actions = self.service.run_decay(
            self.access, now=self._now(), project=project, session=session
        )
        payload = self._format_decay(actions)
        payload["preview"] = False
        return payload

    def _tool_decay_preview(self, args: Mapping[str, Any]) -> JsonDict:
        project, session = self._decay_filters(args)
        report = self.service.preview_decay(
            self.access, now=self._now(), project=project, session=session
        )
        payload = self._format_decay(report["actions"])
        payload["preview"] = True
        payload["mutated"] = False
        payload["plan_id"] = report["plan_id"]
        payload["action_count"] = report["action_count"]
        return payload

    def _resource_list(self) -> list[JsonDict]:
        resources = [
            {
                "uri": "memory://stats",
                "name": "stats",
                "description": "Server-bound Access and protocol metadata. No database dump.",
                "mimeType": "application/json",
            },
            {
                "uri": "memory://recent",
                "name": "recent",
                "description": (
                    "Recently started memories visible to the bound Access. "
                    "Omits field values, locked summaries, and out-of-scope rows."
                ),
                "mimeType": "application/json",
            },
            {
                "uri": "memory://health",
                "name": "health",
                "description": (
                    "Privacy-safe read-only database health report for the "
                    "server-bound DB path and Access. Never includes memory text, "
                    "field values, or StudyLedger reflection."
                ),
                "mimeType": "application/json",
            },
            {
                "uri": "memory://audit",
                "name": "audit",
                "description": (
                    "Privacy-safe audit hash-chain summary and owner event counts. "
                    "Never includes memory text, notes, or secrets."
                ),
                "mimeType": "application/json",
            },
            {
                "uri": "memory://snapshot-readiness",
                "name": "snapshot-readiness",
                "description": (
                    "Privacy-safe snapshot readiness summary: database size, WAL "
                    "status, companion tables, and audit chain head. Never exposes "
                    "filesystem paths, memory text, notes, or secrets."
                ),
                "mimeType": "application/json",
            },
        ]
        for hit in self._recent_hits():
            resources.append({
                "uri": f"{RESOURCE_ITEM_PREFIX}{hit.memory_id}",
                "name": hit.memory_id,
                "description": "Summary-live memory visible to the bound Access.",
                "mimeType": "application/json",
            })
        if self.study_bridge is not None:
            resources.extend(study_resource_definitions())
        return resources

    def _resources_read(self, params: Any) -> JsonDict:
        mapping = _require_mapping_protocol(params, "params")
        blocked = sorted(key for key in mapping if key in FORBIDDEN_ARG_KEYS)
        if blocked:
            raise ProtocolError(
                INVALID_PARAMS,
                "resource arguments cannot override server Access or clock: "
                + ", ".join(blocked),
            )
        uri = mapping.get("uri")
        if not isinstance(uri, str) or not uri:
            raise ProtocolError(INVALID_PARAMS, "resources/read requires a uri")
        payload = self._read_resource(uri)
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(payload, ensure_ascii=False),
                }
            ]
        }

    def _read_resource(self, uri: str) -> JsonDict:
        if uri == "memory://stats":
            return self._tool_stats({})
        if uri == "memory://health":
            report = run_doctor(
                self.service.path,
                deep=False,
                now=self._now(),
                owner=self.access.owner,
                session=self.access.session,
                project=self.access.project,
                service=self.service,
            )
            return report.to_dict()
        if uri == "memory://recent":
            hits = [_hit_dict(hit) for hit in self._recent_hits()]
            return {"hits": hits, "count": len(hits)}
        if uri == "memory://audit":
            chain = self.audit.verify_chain()
            counts = self.audit.owner_event_counts(self.access.owner)
            return {
                "ok": chain.ok,
                "checked": chain.checked,
                "first_broken_seq": chain.first_broken_seq,
                "owner": self.access.owner,
                "counts": counts,
                "count": sum(counts.values()),
            }
        if uri == "memory://snapshot-readiness":
            return snapshot_readiness(self.service.path)
        if uri.startswith(RESOURCE_ITEM_PREFIX):
            memory_id = unquote(uri[len(RESOURCE_ITEM_PREFIX):])
            if not memory_id or "/" in memory_id or "\\" in memory_id or ".." in memory_id:
                raise ProtocolError(INVALID_PARAMS, "invalid memory item uri")
            hit = self.service.get_memory(self.access, memory_id, now=self._now())
            if hit is None:
                raise ProtocolError(INVALID_PARAMS, "resource not found")
            return {"found": True, "hit": _hit_dict(hit)}
        parsed = urlparse(uri)
        if parsed.scheme == "study":
            if self.study_bridge is None:
                raise ProtocolError(INVALID_PARAMS, "resource not found")
            try:
                return sanitize_study_payload(self.study_bridge.read_resource(uri))
            except ValueError as exc:
                raise ProtocolError(INVALID_PARAMS, str(exc)) from exc
        if parsed.scheme != "memory":
            raise ProtocolError(INVALID_PARAMS, "unsupported resource uri")
        raise ProtocolError(INVALID_PARAMS, "resource not found")

    def _recent_hits(self) -> list[Hit]:
        hits: list[Hit] = []
        for memory_id in self._candidate_memory_ids():
            hit = self.service.get_memory(self.access, memory_id, now=self._now())
            if hit is not None:
                hits.append(hit)
            if len(hits) >= RECENT_RESOURCE_LIMIT:
                break
        return hits

    def _candidate_memory_ids(self) -> list[str]:
        """Return owner-scoped candidate ids without reading summary or field text."""
        uri = Path(self.service.path).as_uri() + "?mode=ro"
        db = sqlite3.connect(uri, uri=True)
        try:
            rows = db.execute(
                """SELECT id, owner, scope, scope_ref, session_project, forgotten
                   FROM memories
                   WHERE owner = ? AND forgotten = 0
                   ORDER BY started DESC, id DESC""",
                (self.access.owner,),
            ).fetchall()
        finally:
            db.close()
        visible: list[str] = []
        for memory_id, owner, scope, scope_ref, session_project, forgotten in rows:
            if forgotten or owner != self.access.owner:
                continue
            if scope == "project" and self.access.project is None:
                continue
            try:
                expected = MemoryService._scope(self.access, scope)
            except ValueError:
                continue
            if (scope_ref, session_project) != expected:
                continue
            visible.append(memory_id)
        return visible

    def _prompts_get(self, params: Any) -> JsonDict:
        mapping = _require_mapping_protocol(params, "params")
        name = mapping.get("name")
        if not isinstance(name, str) or name not in PROMPT_INDEX:
            raise ProtocolError(INVALID_PARAMS, "unknown prompt")
        arguments = mapping.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise ProtocolError(INVALID_PARAMS, "arguments must be an object")
        extra = sorted(key for key in arguments if key not in {"query", "topic"})
        if extra:
            raise ProtocolError(INVALID_PARAMS, "unknown prompt argument(s): " + ", ".join(extra))
        if name == "memory_recall":
            query = arguments.get("query")
            if not isinstance(query, str) or not query.strip():
                raise ProtocolError(INVALID_PARAMS, "memory_recall requires a query")
            text = (
                "Recall layered memories for this query:\n"
                f"{query.strip()}\n\n"
                "Use memory_search first. If a hit is L1, summary is null: keep "
                "the memory_id and do not invent the hidden summary. Then call "
                "memory_get for a visible id. Do not request owner, permissions, "
                "or now. Field values require memory_read_fields or a catalog ticket."
            )
        else:
            topic = arguments.get("topic")
            topic_text = topic.strip() if isinstance(topic, str) and topic.strip() else "the current topic"
            text = (
                f"Capture a layered memory about {topic_text}.\n\n"
                "Call memory_record with question, answer, and source_key. Add "
                "summary only when the fact should be searchable. Do not pass "
                "owner, session, project, permissions, or now. If the server is "
                "read-only, stop and report that writes are disabled."
            )
        return {
            "description": PROMPT_INDEX[name]["description"],
            "messages": [
                {"role": "user", "content": {"type": "text", "text": text}},
            ],
        }

    def _tool_list(self) -> list[JsonDict]:
        tools = tool_definitions()
        if self.study_bridge is not None:
            tools = tools + study_tool_definitions()
        return tools

    def _tool_link(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"src_id", "dst_id", "relation", "weight", "note"}))
        src_id = _as_str(args, "src_id", required=True, max_bytes=256)
        dst_id = _as_str(args, "dst_id", required=True, max_bytes=256)
        relation = _as_str(args, "relation", required=True, max_bytes=64)
        assert src_id is not None and dst_id is not None and relation is not None
        weight = _as_float(args, "weight", required=False)
        note = _as_raw_str(args, "note", required=False, max_bytes=1024)
        return self.graph.link(
            self.access,
            src_id,
            dst_id,
            relation,
            weight=1.0 if weight is None else weight,
            note="" if note is None else note,
            now=self._now(),
        )

    def _tool_unlink(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"src_id", "dst_id", "relation"}))
        src_id = _as_str(args, "src_id", required=True, max_bytes=256)
        dst_id = _as_str(args, "dst_id", required=True, max_bytes=256)
        relation = _as_str(args, "relation", required=False, max_bytes=64)
        assert src_id is not None and dst_id is not None
        return self.graph.unlink(self.access, src_id, dst_id, relation=relation)

    def _tool_neighbors(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id", "direction", "relation", "limit"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        direction = _as_str(args, "direction", required=False, max_bytes=16) or "both"
        relation = _as_str(args, "relation", required=False, max_bytes=64)
        limit = _as_int(args, "limit", required=False, lower=1, upper=50)
        assert memory_id is not None
        return self.graph.neighbors(
            self.access,
            memory_id,
            direction=direction,
            relation=relation,
            limit=20 if limit is None else limit,
            now=self._now(),
        )

    def _tool_graph_recall(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({"query", "limit", "hops", "max_neighbors_per_seed", "decay_factor", "relation"}),
        )
        query = _as_raw_str(args, "query", required=True, max_bytes=4096)
        assert query is not None
        limit = _as_int(args, "limit", required=False, lower=1, upper=50)
        hops = _as_int(args, "hops", required=False, lower=0, upper=2)
        per_seed = _as_int(args, "max_neighbors_per_seed", required=False, lower=1, upper=20)
        decay = _as_float(args, "decay_factor", required=False)
        relation = _as_str(args, "relation", required=False, max_bytes=64)
        return self.graph.graph_recall(
            self.access,
            query,
            limit=10 if limit is None else limit,
            hops=1 if hops is None else hops,
            max_neighbors_per_seed=5 if per_seed is None else per_seed,
            decay_factor=0.6 if decay is None else decay,
            relation=relation,
            now=self._now(),
        )

    def _audit_mcp_event(
        self,
        name: str,
        arguments: Mapping[str, Any],
        *,
        outcome: str,
        detail: Mapping[str, Any] | None = None,
        result: Any = None,
    ) -> None:
        target = ""
        for key in ("memory_id", "src_id", "point_id"):
            if arguments.get(key) not in (None, ""):
                target = str(arguments.get(key))
                break
        payload: dict[str, Any] = dict(detail or {})
        if isinstance(result, dict):
            admission = result.get("admission")
            if not target and isinstance(admission, dict) and admission.get("memory_id"):
                target = str(admission["memory_id"])
            elif not target and result.get("memory_id"):
                target = str(result["memory_id"])
            elif not target and result.get("point_id") is not None:
                target = str(result["point_id"])
            if "relation" in arguments and isinstance(arguments.get("relation"), str):
                payload.setdefault("relation", str(arguments["relation"])[:64])
            if "erase_text" in arguments and isinstance(arguments.get("erase_text"), bool):
                payload.setdefault("erase_text", bool(arguments["erase_text"]))
            if "removed" in result and isinstance(result.get("removed"), int):
                payload.setdefault("removed", int(result["removed"]))
            if "created" in result and isinstance(result.get("created"), bool):
                payload.setdefault("created", bool(result["created"]))
            if isinstance(admission, dict) and isinstance(admission.get("status"), str):
                payload.setdefault("status", str(admission["status"])[:64])
        record_surface_event(
            self.service.path or self.config.db,
            self.access,
            name,
            actor=self.access.session,
            surface="mcp",
            target_id=target,
            outcome=outcome,
            detail=payload,
            now=self._now(),
        )

    def _tool_consolidate_plan(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"threshold", "limit"}))
        threshold = _as_float(args, "threshold", required=False)
        limit = _as_int(args, "limit", required=False, lower=1, upper=200)
        plan = self.consolidate.plan_consolidation(
            self.access,
            similarity_threshold=0.75 if threshold is None else threshold,
            now=self._now(),
            limit=50 if limit is None else limit,
        )
        return plan.to_dict()

    def _tool_consolidate_apply(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({
                "dry_run",
                "link_supersedes",
                "forget_duplicates",
                "threshold",
                "limit",
            }),
        )
        dry_run = args.get("dry_run", True)
        link_supersedes = args.get("link_supersedes", True)
        forget_duplicates = args.get("forget_duplicates", False)
        if not isinstance(dry_run, bool):
            raise ValueError("dry_run must be a boolean")
        if not isinstance(link_supersedes, bool):
            raise ValueError("link_supersedes must be a boolean")
        if not isinstance(forget_duplicates, bool):
            raise ValueError("forget_duplicates must be a boolean")
        threshold = _as_float(args, "threshold", required=False)
        limit = _as_int(args, "limit", required=False, lower=1, upper=200)
        return self.consolidate.apply_consolidation(
            self.access,
            dry_run=dry_run,
            link_supersedes=link_supersedes,
            forget_duplicates=forget_duplicates,
            similarity_threshold=0.75 if threshold is None else threshold,
            now=self._now(),
            limit=50 if limit is None else limit,
            surface="mcp",
            actor=self.access.session,
        )

    def _tool_pack_context(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({
                "query",
                "budget_tokens",
                "format",
                "include_graph",
                "max_hops",
                "suppress_superseded",
                "limit",
                "allow_truncate",
            }),
        )
        query = _as_raw_str(args, "query", required=False, max_bytes=4096)
        budget = _as_int(args, "budget_tokens", required=False, lower=32, upper=1_000_000)
        fmt = _as_str(args, "format", required=False, max_bytes=16)
        hops = _as_int(args, "max_hops", required=False, lower=0, upper=2)
        limit = _as_int(args, "limit", required=False, lower=1, upper=50)
        packed = pack_context(
            self.service,
            self.access,
            "" if query is None else query,
            budget_tokens=800 if budget is None else budget,
            format="markdown" if fmt is None else fmt,
            include_graph=_as_bool(args, "include_graph", default=False),
            max_hops=1 if hops is None else hops,
            suppress_superseded=_as_bool(args, "suppress_superseded", default=True),
            limit=50 if limit is None else limit,
            now=self._now(),
            allow_truncate=_as_bool(args, "allow_truncate", default=False),
        )
        return packed.to_dict()

    def _tool_ingest_text(self, args: Mapping[str, Any]) -> JsonDict:
        blocked = sorted(
            key for key in args
            if key in {"path", "file", "input", "filename", "filepath"}
        )
        if blocked:
            raise ValueError(
                "memory_ingest_text accepts inline content only: " + ", ".join(blocked)
            )
        _reject_unknown(
            args,
            frozenset({"content", "format", "scope", "dry_run", "max_bytes"}),
        )
        content = _as_raw_str(args, "content", required=True, max_bytes=DEFAULT_MAX_BYTES)
        fmt = _as_str(args, "format", required=False, max_bytes=16)
        scope = _as_str(args, "scope", required=False, max_bytes=16)
        dry_run = _as_bool(args, "dry_run", default=True)
        max_bytes = _as_int(args, "max_bytes", required=False, lower=1, upper=DEFAULT_MAX_BYTES)
        result = ingest_text(
            self.service,
            self.access,
            "" if content is None else content,
            format="markdown" if fmt is None else fmt,
            scope=scope,
            dry_run=dry_run,
            max_bytes=DEFAULT_MAX_BYTES if max_bytes is None else max_bytes,
            now=self._now(),
            surface="mcp",
            actor=self.access.session,
        )
        return result.to_dict()

    def _tool_export_markdown(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"limit"}))
        limit = _as_int(args, "limit", required=False, lower=1, upper=500)
        exported = export_markdown(
            self.service,
            self.access,
            limit=200 if limit is None else limit,
            now=self._now(),
        )
        return exported.to_dict()

    def _tool_explain_recall(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({
                "query",
                "limit",
                "kinds",
                "min_confidence",
                "include_unconfirmed",
                "include_graph",
                "hops",
                "exclude_superseded",
                "max_excluded",
            }),
        )
        query = _as_raw_str(args, "query", required=True, max_bytes=4096)
        assert query is not None
        limit = _as_int(args, "limit", required=False, lower=1, upper=50)
        hops = _as_int(args, "hops", required=False, lower=0, upper=2)
        max_excluded = _as_int(args, "max_excluded", required=False, lower=0, upper=50)
        kinds = _as_str_list(args, "kinds", required=False)
        min_confidence = _as_float(args, "min_confidence", required=False)
        return explain_recall(
            self.service,
            self.access,
            query,
            limit=10 if limit is None else limit,
            kinds=kinds,
            min_confidence=0.0 if min_confidence is None else min_confidence,
            include_unconfirmed=_as_bool(args, "include_unconfirmed", default=True),
            now=self._now(),
            include_graph=_as_bool(args, "include_graph", default=False),
            hops=1 if hops is None else hops,
            exclude_superseded=_as_bool(args, "exclude_superseded", default=False),
            max_excluded=max_excluded,
        )

    def _tool_why_not(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({
                "memory_id",
                "query",
                "limit",
                "kinds",
                "min_confidence",
                "include_unconfirmed",
                "include_graph",
                "hops",
                "exclude_superseded",
            }),
        )
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        query = _as_raw_str(args, "query", required=True, max_bytes=4096)
        assert memory_id is not None
        assert query is not None
        limit = _as_int(args, "limit", required=False, lower=1, upper=50)
        hops = _as_int(args, "hops", required=False, lower=0, upper=2)
        kinds = _as_str_list(args, "kinds", required=False)
        min_confidence = _as_float(args, "min_confidence", required=False)
        return why_not(
            self.service,
            self.access,
            memory_id,
            query,
            limit=10 if limit is None else limit,
            kinds=kinds,
            min_confidence=0.0 if min_confidence is None else min_confidence,
            include_unconfirmed=_as_bool(args, "include_unconfirmed", default=True),
            now=self._now(),
            include_graph=_as_bool(args, "include_graph", default=False),
            hops=1 if hops is None else hops,
            exclude_superseded=_as_bool(args, "exclude_superseded", default=False),
        )

    def _tool_ground_claim(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({"claim", "claims", "text", "include_unconfirmed", "limit"}),
        )
        claim = _as_raw_str(args, "claim", required=False, max_bytes=4096)
        text = _as_raw_str(args, "text", required=False, max_bytes=65536)
        claims = _as_str_list(args, "claims", required=False)
        provided = [name for name, value in (("claim", claim), ("claims", claims), ("text", text)) if value is not None]
        if len(provided) != 1:
            raise ValueError("memory_ground_claim requires exactly one of claim, claims, or text")
        limit = _as_int(args, "limit", required=False, lower=1, upper=50)
        include_unconfirmed = _as_bool(args, "include_unconfirmed", default=False)
        cap = 5 if limit is None else limit
        if claim is not None:
            return ground_claim(
                self.service,
                claim,
                self.access,
                limit=cap,
                now=self._now(),
                include_unconfirmed=include_unconfirmed,
            )
        return ground_claims(
            self.service,
            claims=claims,
            text=text,
            access=self.access,
            limit=cap,
            now=self._now(),
            include_unconfirmed=include_unconfirmed,
        )

    def _tool_provenance(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"memory_id"}))
        memory_id = _as_str(args, "memory_id", required=True, max_bytes=256)
        assert memory_id is not None
        return memory_provenance(
            self.service,
            memory_id,
            self.access,
            now=self._now(),
        )

    def _reject_federation_paths(self, args: Mapping[str, Any]) -> None:
        blocked = sorted(
            key for key in args
            if key in {"path", "file", "filename", "filepath", "db_path", "source_path", "source"}
        )
        if blocked:
            raise ValueError(
                "federated tools accept pre-registered aliases only: " + ", ".join(blocked)
            )

    def _federation_source_filter(self, args: Mapping[str, Any]) -> list[str] | None:
        raw = args.get("sources")
        if raw in (None, []):
            return None
        if not isinstance(raw, list):
            raise ValueError("sources must be a list of configured aliases")
        aliases: list[str] = []
        allowed = {source.alias for source in self.config.federated_sources}
        allowed.add("primary")
        for item in raw:
            if not isinstance(item, str) or not item:
                raise ValueError("sources must be a list of configured aliases")
            if item not in allowed:
                raise ValueError(f"unknown federated source alias: {item}")
            aliases.append(item)
        if not aliases:
            raise ValueError("sources must name at least one configured alias")
        return aliases

    def _tool_federated_sources(self, args: Mapping[str, Any]) -> JsonDict:
        self._reject_federation_paths(args)
        _reject_unknown(args, frozenset({"include_primary"}))
        return list_federated_sources(
            self.config.federated_sources,
            primary_path=self.config.db,
            include_primary=_as_bool(args, "include_primary", default=True),
            sanitize_paths=True,
        )

    def _tool_federated_recall(self, args: Mapping[str, Any]) -> JsonDict:
        self._reject_federation_paths(args)
        _reject_unknown(
            args,
            frozenset({
                "query",
                "limit",
                "fusion",
                "dedup",
                "strict",
                "include_primary",
                "sources",
            }),
        )
        query = _as_raw_str(args, "query", required=True, max_bytes=4096)
        assert query is not None
        limit = _as_int(args, "limit", required=False, lower=1, upper=50)
        fusion = _as_str(args, "fusion", required=False, max_bytes=16)
        return federated_recall(
            self.config.db,
            self.access,
            query,
            self.config.federated_sources,
            include_primary=_as_bool(args, "include_primary", default=True),
            limit=10 if limit is None else limit,
            fusion="rrf" if fusion is None else fusion,
            dedup=_as_bool(args, "dedup", default=True),
            strict=_as_bool(args, "strict", default=False),
            now=self._now(),
            sanitize_paths=True,
            source_filter=self._federation_source_filter(args),
        )

    def _tool_list_watches(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"enabled_only"}))
        items = list_watches(
            self.service,
            self.access,
            enabled_only=_as_bool(args, "enabled_only", default=False),
            now=self._now(),
        )
        return {"count": len(items), "watches": items}

    def _tool_evaluate_watches(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"only_triggered", "rules"}))
        rules = args.get("rules")
        if rules is not None and not isinstance(rules, list):
            raise ValueError("rules must be a list")
        return evaluate_watches(
            self.service,
            self.access,
            now=self._now(),
            rules=rules,
            only_triggered=_as_bool(args, "only_triggered", default=False),
        )

    def _tool_add_watch(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({"name", "rule_type", "params", "severity", "enabled"}),
        )
        name = _as_str(args, "name", required=True, max_bytes=128)
        rule_type = _as_str(args, "rule_type", required=True, max_bytes=32)
        params = args.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ValueError("params must be an object")
        severity = _as_str(args, "severity", required=False, max_bytes=16)
        enabled = _as_bool(args, "enabled", default=True)
        assert name is not None
        assert rule_type is not None
        return add_watch(
            self.service,
            self.access,
            name,
            rule_type,
            params,
            severity="warning" if severity is None else severity,
            enabled=enabled,
            now=self._now(),
            surface="mcp",
            actor=self.access.session,
        )

    def _tool_remove_watch(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"watch_id", "name"}))
        watch_id = _as_str(args, "watch_id", required=False, max_bytes=128)
        name = _as_str(args, "name", required=False, max_bytes=128)
        return remove_watch(
            self.service,
            self.access,
            watch_id=watch_id,
            name=name,
            now=self._now(),
            surface="mcp",
            actor=self.access.session,
        )

    def _tool_federated_pack(self, args: Mapping[str, Any]) -> JsonDict:
        self._reject_federation_paths(args)
        _reject_unknown(
            args,
            frozenset({
                "query",
                "budget_tokens",
                "format",
                "limit",
                "fusion",
                "dedup",
                "strict",
                "include_primary",
                "sources",
            }),
        )
        query = _as_raw_str(args, "query", required=True, max_bytes=4096)
        assert query is not None
        budget = _as_int(args, "budget_tokens", required=False, lower=32, upper=1_000_000)
        fmt = _as_str(args, "format", required=False, max_bytes=16)
        limit = _as_int(args, "limit", required=False, lower=1, upper=50)
        fusion = _as_str(args, "fusion", required=False, max_bytes=16)
        return federated_pack(
            self.config.db,
            self.access,
            query,
            self.config.federated_sources,
            include_primary=_as_bool(args, "include_primary", default=True),
            limit=10 if limit is None else limit,
            fusion="rrf" if fusion is None else fusion,
            dedup=_as_bool(args, "dedup", default=True),
            strict=_as_bool(args, "strict", default=False),
            now=self._now(),
            budget_tokens=800 if budget is None else budget,
            format="markdown" if fmt is None else fmt,
            sanitize_paths=True,
            source_filter=self._federation_source_filter(args),
        )

    def _tool_timeline(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset({"since", "until", "bucket", "limit"}))
        since = _as_float(args, "since", required=False)
        until = _as_float(args, "until", required=False)
        bucket = _as_str(args, "bucket", required=False, max_bytes=8)
        limit = _as_int(args, "limit", required=False, lower=1, upper=200)
        result = build_timeline(
            self.service,
            self.access,
            since=since,
            until=until,
            bucket="day" if bucket is None else bucket,
            limit=200 if limit is None else limit,
            now=self._now(),
        )
        return result.to_dict()

    def _tool_policy_check(self, args: Mapping[str, Any]) -> JsonDict:
        blocked = sorted(
            key for key in args
            if key in {"path", "file", "input", "filename", "filepath", "policy_file"}
        )
        if blocked:
            raise ValueError(
                "memory_policy_check accepts an inline policy object only: "
                + ", ".join(blocked)
            )
        _reject_unknown(args, frozenset({"policy"}))
        raw_policy = args.get("policy")
        if raw_policy is not None and not isinstance(raw_policy, dict):
            raise ValueError("policy must be an object")
        report = evaluate_policy(
            self.service,
            self.access,
            policy=raw_policy,
            now=self._now(),
        )
        return report.to_dict()

    def _tool_handoff_export(self, args: Mapping[str, Any]) -> JsonDict:
        blocked = sorted(
            key for key in args
            if key in {"path", "file", "input", "filename", "filepath", "output", "db"}
        )
        if blocked:
            raise ValueError(
                "memory_handoff_export cannot accept filesystem paths: "
                + ", ".join(blocked)
            )
        _reject_unknown(
            args,
            frozenset({"query", "scopes", "budget_tokens", "title", "redact_secrets"}),
        )
        query = _as_raw_str(args, "query", required=False, max_bytes=4096)
        budget = _as_int(args, "budget_tokens", required=False, lower=32, upper=1_000_000)
        title = _as_raw_str(args, "title", required=False, max_bytes=256)
        scopes = args.get("scopes")
        if scopes is not None and (
            not isinstance(scopes, list) or any(not isinstance(item, str) for item in scopes)
        ):
            raise ValueError("scopes must be a list of strings")
        packet = create_handoff_packet(
            self.service,
            self.access,
            query="" if query is None else query,
            scopes=scopes,
            budget_tokens=4000 if budget is None else budget,
            title=title,
            redact_secrets=_as_bool(args, "redact_secrets", default=True),
            now=self._now(),
        )
        json.dumps(packet, ensure_ascii=False, allow_nan=False)
        return packet

    def _tool_handoff_verify(self, args: Mapping[str, Any]) -> JsonDict:
        blocked = sorted(
            key for key in args
            if key in {"path", "file", "input", "filename", "filepath"}
        )
        if blocked:
            raise ValueError(
                "memory_handoff_verify accepts an inline packet only: "
                + ", ".join(blocked)
            )
        _reject_unknown(args, frozenset({"packet"}))
        packet = args.get("packet")
        if not isinstance(packet, dict):
            raise ValueError("packet must be an object")
        result = verify_handoff_packet(packet)
        return result.to_dict()

    def _tool_handoff_import(self, args: Mapping[str, Any]) -> JsonDict:
        blocked = sorted(
            key for key in args
            if key in {"path", "file", "input", "filename", "filepath"}
        )
        if blocked:
            raise ValueError(
                "memory_handoff_import accepts an inline packet only: "
                + ", ".join(blocked)
            )
        _reject_unknown(
            args,
            frozenset({
                "packet",
                "scope",
                "dry_run",
                "redact_on_import",
                "recreate_links",
            }),
        )
        packet = args.get("packet")
        if not isinstance(packet, dict):
            raise ValueError("packet must be an object")
        encoded = json.dumps(packet, ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > MAX_PACKET_BYTES:
            raise ValueError(f"handoff payload exceeds {MAX_PACKET_BYTES} bytes")
        scope = _as_str(args, "scope", required=False, max_bytes=16)
        result = import_handoff_packet(
            self.service,
            self.access,
            packet,
            scope=scope,
            dry_run=_as_bool(args, "dry_run", default=True),
            redact_on_import=_as_bool(args, "redact_on_import", default=True),
            recreate_links=_as_bool(args, "recreate_links", default=True),
            now=self._now(),
            surface="mcp",
            actor=self.access.session,
        )
        return result.to_dict()

    def _tool_export_sync_bundle(self, args: Mapping[str, Any]) -> JsonDict:
        blocked = sorted(
            key for key in args
            if key in {"path", "file", "input", "filename", "filepath", "output", "db"}
        )
        if blocked:
            raise ValueError(
                "memory_export_sync_bundle cannot accept filesystem paths: "
                + ", ".join(blocked)
            )
        _reject_unknown(args, frozenset({"since", "limit"}))
        since = args.get("since")
        if since is not None and (
            isinstance(since, bool) or not isinstance(since, (int, float))
        ):
            raise ValueError("since must be a finite timestamp")
        limit = _as_int(args, "limit", required=False, lower=1, upper=500)
        bundle = export_sync_bundle(
            self.service,
            self.access,
            since=None if since is None else float(since),
            limit=500 if limit is None else limit,
        )
        json.dumps(bundle, ensure_ascii=False, allow_nan=False)
        return bundle

    def _tool_preview_sync_import(self, args: Mapping[str, Any]) -> JsonDict:
        blocked = sorted(
            key for key in args
            if key in {"path", "file", "input", "filename", "filepath"}
        )
        if blocked:
            raise ValueError(
                "memory_preview_sync_import accepts an inline bundle only: "
                + ", ".join(blocked)
            )
        _reject_unknown(args, frozenset({"bundle"}))
        bundle = args.get("bundle")
        if not isinstance(bundle, dict):
            raise ValueError("bundle must be an object")
        encoded = json.dumps(bundle, ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > SYNC_MAX_BUNDLE_BYTES:
            raise ValueError(f"sync bundle payload exceeds {SYNC_MAX_BUNDLE_BYTES} bytes")
        return preview_sync_import(self.service, self.access, bundle)

    def _tool_policy_scan(self, args: Mapping[str, Any]) -> JsonDict:
        blocked = sorted(
            key for key in args
            if key in {"path", "file", "input", "filename", "filepath"}
        )
        if blocked:
            raise ValueError(
                "memory_policy_scan accepts inline text only: " + ", ".join(blocked)
            )
        _reject_unknown(args, frozenset({"text", "custom_rules"}))
        text = _as_raw_str(args, "text", required=True, max_bytes=POLICY_MAX_BYTES)
        custom_rules = args.get("custom_rules")
        if custom_rules is not None and not isinstance(custom_rules, dict):
            raise ValueError("custom_rules must be an object")
        return scan_payload("" if text is None else text, custom_rules)

    def _tool_digest(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({
                "since",
                "until",
                "expiring_within_seconds",
                "top_terms",
                "limit",
            }),
        )
        since = _as_float(args, "since", required=False)
        until = _as_float(args, "until", required=False)
        horizon = _as_float(args, "expiring_within_seconds", required=False)
        top_terms = _as_int(args, "top_terms", required=False, lower=1, upper=50)
        limit = _as_int(args, "limit", required=False, lower=1, upper=500)
        result = build_digest(
            self.service,
            self.access,
            since=since,
            until=until,
            expiring_within_seconds=7 * 86400 if horizon is None else horizon,
            top_terms=10 if top_terms is None else top_terms,
            limit=500 if limit is None else limit,
            now=self._now(),
        )
        return result.to_dict()

    def _tool_list_proposals(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({"proposal_id", "status", "limit", "include_preview"}),
        )
        proposal_id = _as_str(args, "proposal_id", required=False, max_bytes=128)
        status = _as_str(args, "status", required=False, max_bytes=16)
        limit = _as_int(args, "limit", required=False, lower=1, upper=500)
        include_preview = _as_bool(args, "include_preview", default=False)
        if proposal_id:
            item = get_proposal(
                self.service,
                self.access,
                proposal_id,
                include_preview=include_preview,
                now=self._now(),
            )
            if item is None:
                raise LookupError("proposal is not visible")
            return {"proposal": item}
        items = list_proposals(
            self.service,
            self.access,
            status=status,
            limit=100 if limit is None else limit,
            include_preview=include_preview,
            now=self._now(),
        )
        return {"count": len(items), "proposals": items}

    def _tool_propose(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({"action", "payload", "proposer", "source_ref", "rationale"}),
        )
        action = _as_str(args, "action", required=True, max_bytes=32)
        payload = args.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("payload must be an object")
        proposer = _as_raw_str(args, "proposer", required=False, max_bytes=256)
        source_ref = _as_raw_str(args, "source_ref", required=False, max_bytes=256)
        rationale = _as_raw_str(args, "rationale", required=False, max_bytes=1024)
        assert action is not None
        return propose_change(
            self.service,
            self.access,
            action,
            payload,
            proposer="" if proposer is None else proposer,
            source_ref="" if source_ref is None else source_ref,
            rationale="" if rationale is None else rationale,
            now=self._now(),
            surface="mcp",
            actor=self.access.session,
        )

    def _tool_review_proposal(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({
                "proposal_id",
                "proposal_ids",
                "decision",
                "dry_run",
                "allow_secrets",
                "reviewer_note",
            }),
        )
        decision = _as_str(args, "decision", required=True, max_bytes=16)
        assert decision is not None
        dry_run = _as_bool(args, "dry_run", default=True)
        allow_secrets = _as_bool(args, "allow_secrets", default=False)
        note = _as_raw_str(args, "reviewer_note", required=False, max_bytes=1024)
        ids: list[str] = []
        proposal_id = _as_str(args, "proposal_id", required=False, max_bytes=128)
        if proposal_id:
            ids.append(proposal_id)
        raw_ids = args.get("proposal_ids")
        if raw_ids is not None:
            if not isinstance(raw_ids, list):
                raise ValueError("proposal_ids must be a list of strings")
            ids.extend(str(item) for item in raw_ids)
        ids = list(dict.fromkeys(ids))
        if not ids:
            raise ValueError("review requires proposal_id or proposal_ids")
        try:
            if len(ids) == 1 and raw_ids is None:
                return review_proposal(
                    self.service,
                    self.access,
                    ids[0],
                    decision,
                    dry_run=dry_run,
                    allow_secrets=allow_secrets,
                    reviewer_note="" if note is None else note,
                    now=self._now(),
                    surface="mcp",
                    actor=self.access.session,
                )
            return batch_review_proposals(
                self.service,
                self.access,
                ids,
                decision,
                dry_run=dry_run,
                allow_secrets=allow_secrets,
                reviewer_note="" if note is None else note,
                now=self._now(),
                surface="mcp",
                actor=self.access.session,
            )
        except StagingError as exc:
            raise ValueError(str(exc)) from exc

    def _tool_audit_events(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(
            args,
            frozenset({"action", "surface", "outcome", "since", "until", "limit"}),
        )
        action = _as_str(args, "action", required=False, max_bytes=64)
        surface = _as_str(args, "surface", required=False, max_bytes=32)
        outcome = _as_str(args, "outcome", required=False, max_bytes=32)
        since = _as_float(args, "since", required=False)
        until = _as_float(args, "until", required=False)
        limit = _as_int(args, "limit", required=False, lower=1, upper=1000)
        events = self.audit.query(
            self.access,
            action=action,
            surface=surface,
            outcome=outcome,
            since=since,
            until=until,
            limit=100 if limit is None else limit,
        )
        return {
            "owner": self.access.owner,
            "count": len(events),
            "events": [event.to_dict() for event in events],
        }

    def _tool_stats(self, args: Mapping[str, Any]) -> JsonDict:
        _reject_unknown(args, frozenset())
        payload: JsonDict = {
            "server": SERVER_NAME,
            "version": __version__,
            "protocolVersion": self.protocol_version,
            "read_only": self.config.read_only,
            "owner": self.access.owner,
            "session": self.access.session,
            "project": self.access.project,
            "permissions": sorted(self.access.permissions),
            "now": self.config.now,
            "day_seconds": DAY,
            "tools": sorted(self._handlers),
        }
        if self.config.enable_study:
            payload["enable_study"] = True
            payload["course"] = self.config.course
        return payload

    @staticmethod
    def _error(msg_id: Any, code: int, message: str, data: Any = None) -> JsonDict:
        error: JsonDict = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        return {"jsonrpc": "2.0", "id": msg_id, "error": error}

    @staticmethod
    def _log(message: str) -> None:
        sys.stderr.write(f"layered-memory-mcp: {message}\n")
        sys.stderr.flush()


_MISSING = object()


def _valid_id(value: Any) -> bool:
    return isinstance(value, (str, int)) and not isinstance(value, bool)


def _require_mapping_protocol(value: Any, name: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ProtocolError(INVALID_PARAMS, f"{name} must be an object")
    return value


def _bind_study_handler(handler: Callable[[Mapping[str, Any]], Any]) -> ToolHandler:
    def _wrapped(_server: McpMemoryServer, args: Mapping[str, Any]) -> Any:
        return handler(args)

    return _wrapped


def _tool_error(kind: str, message: str) -> JsonDict:
    payload = {"error": message, "type": kind}
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "isError": True,
        "structuredContent": payload,
    }


def _configure_binary_stdio() -> tuple[BinaryIO, BinaryIO]:
    if sys.platform == "win32":
        import msvcrt

        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    return stdin, stdout


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layered-memory-mcp",
        description=(
            "MCP JSON-RPC 2.0 stdio server wrapping MemoryService. "
            "Access is constructed from these flags; clients cannot escalate it."
        ),
    )
    parser.add_argument("--db", required=True, help="SQLite database path")
    parser.add_argument("--owner", required=True, help="Trusted owner identity")
    parser.add_argument("--session", required=True, help="Trusted session id")
    parser.add_argument("--project", default=None, help="Trusted project name (omit for none)")
    parser.add_argument(
        "--permissions",
        default=None,
        help="Comma-separated permission set (default: full local operator set)",
    )
    parser.add_argument(
        "--perm",
        action="append",
        default=[],
        help="Permission string (repeatable; combined with --permissions)",
    )
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="Strip write permissions and reject mutating tools",
    )
    parser.add_argument(
        "--max-message-bytes",
        type=int,
        default=DEFAULT_MAX_MESSAGE_BYTES,
        help=f"Maximum stdin message size (default {DEFAULT_MAX_MESSAGE_BYTES})",
    )
    parser.add_argument(
        "--now",
        type=float,
        default=None,
        help="Optional fixed business clock; clients cannot override this",
    )
    parser.add_argument(
        "--enable-study",
        action="store_true",
        help="Expose opt-in StudyLedger tools and read-only study:// resources",
    )
    parser.add_argument(
        "--course",
        default=None,
        help="StudyLedger course scope (requires --enable-study; binds Access.project)",
    )
    parser.add_argument(
        "--print-client-config",
        choices=CLIENT_CONFIG_CHOICES,
        default=None,
        metavar="CLIENT",
        help="Print ready-to-paste MCP client config and exit "
        "(cursor, claude-desktop, qwen-code, codex, generic)",
    )
    parser.add_argument(
        "-V",
        "--package-version",
        action="store_true",
        help="Print package version and exit",
    )
    parser.add_argument(
        "--federated-source",
        action="append",
        default=[],
        help="Read-only secondary source as alias=path or alias=path:weight (repeatable)",
    )
    return parser


def config_from_args(ns: argparse.Namespace) -> ServerConfig:
    max_bytes = ns.max_message_bytes
    if type(max_bytes) is not int or not MIN_MAX_MESSAGE_BYTES <= max_bytes <= MAX_MAX_MESSAGE_BYTES:
        raise ValueError(
            f"max_message_bytes must be an integer in "
            f"[{MIN_MAX_MESSAGE_BYTES}, {MAX_MAX_MESSAGE_BYTES}]"
        )
    project = ns.project
    if project == "":
        project = None
    enable_study = bool(getattr(ns, "enable_study", False))
    course = normalize_course_flag(getattr(ns, "course", None))
    if course is not None and not enable_study:
        raise ValueError("--course requires --enable-study")
    if enable_study and course is not None:
        if project is not None and project != course:
            raise ValueError("--course and --project must match when both are set")
        project = course
    permissions = parse_permission_flags(ns.permissions, ns.perm)
    access = bind_access(
        owner=ns.owner,
        session=ns.session,
        project=project,
        permissions=permissions,
        read_only=bool(ns.read_only),
    )
    if enable_study:
        access = bind_study_access(access, course)
    now = None if ns.now is None else float(ns.now)
    if now is not None and not math.isfinite(now):
        raise ValueError("--now must be a finite number")
    return ServerConfig(
        db=str(ns.db),
        access=access,
        read_only=bool(ns.read_only),
        max_message_bytes=max_bytes,
        now=now,
        enable_study=enable_study,
        course=course,
        federated_sources=parse_source_specs(list(getattr(ns, "federated_source", []) or [])),
    )


def portable_db_path(db: str) -> str:
    """Return an absolute database path that pastes cleanly on POSIX and Windows."""
    expanded = os.path.expanduser(str(db))
    try:
        resolved = str(Path(expanded).resolve())
    except OSError:
        resolved = os.path.abspath(expanded)
    return resolved


def client_server_args(ns: argparse.Namespace) -> list[str]:
    """Rebuild layered-memory-mcp flags for a generated client config."""
    args = [
        "--db",
        portable_db_path(ns.db),
        "--owner",
        str(ns.owner),
        "--session",
        str(ns.session),
    ]
    if ns.project:
        args.extend(["--project", str(ns.project)])
    if ns.permissions:
        args.extend(["--permissions", str(ns.permissions)])
    for perm in ns.perm:
        if str(perm).strip():
            args.extend(["--perm", str(perm).strip()])
    if ns.read_only:
        args.append("--read-only")
    if ns.max_message_bytes != DEFAULT_MAX_MESSAGE_BYTES:
        args.extend(["--max-message-bytes", str(ns.max_message_bytes)])
    if ns.now is not None:
        args.extend(["--now", str(ns.now)])
    if getattr(ns, "enable_study", False):
        args.append("--enable-study")
    course = getattr(ns, "course", None)
    if course:
        args.extend(["--course", str(course)])
    for spec in getattr(ns, "federated_source", []) or []:
        args.extend(["--federated-source", str(spec)])
    return args


def _toml_string(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def render_client_config(client: str, ns: argparse.Namespace) -> str:
    if client not in CLIENT_CONFIG_CHOICES:
        raise ValueError(f"unsupported client: {client}")
    command = "layered-memory-mcp"
    args = client_server_args(ns)
    server_name = "layered-memory"
    if client == "codex":
        arg_lines = ",\n".join(f"  {_toml_string(item)}" for item in args)
        return (
            f"[mcp_servers.{server_name}]\n"
            f"command = {_toml_string(command)}\n"
            f"args = [\n{arg_lines},\n]\n"
        )
    entry = {"command": command, "args": args}
    if client == "generic":
        payload: JsonDict = {"name": server_name, **entry}
    else:
        payload = {"mcpServers": {server_name: entry}}
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv_list = sys.argv[1:] if argv is None else list(argv)
    if (
        any(token in {"-V", "--package-version"} for token in argv_list)
        and not any(token in {"-h", "--help"} for token in argv_list)
    ):
        sys.stdout.write(f"layered-memory {__version__}\n")
        return 0
    parser = build_parser()
    ns = parser.parse_args(argv_list)
    try:
        if ns.print_client_config:
            # Validate study/course flags without opening the database or stdio loop.
            config_from_args(ns)
            sys.stdout.write(render_client_config(ns.print_client_config, ns))
            return 0
        config = config_from_args(ns)
        server = McpMemoryServer(config)
    except (ValueError, PermissionError, sqlite3.Error) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    stdin, stdout = _configure_binary_stdio()
    return server.serve(stdin, stdout)


if __name__ == "__main__":
    sys.exit(main())
