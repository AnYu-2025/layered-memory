"""Small local CLI for the layered memory service.

This is a maintenance tool for a trusted operator. Access and permissions
are taken from flags, not from an untrusted client payload.

Tickets live only inside a ``MemoryService`` instance. One-shot shells
should prefer ``read-fields`` or the interactive ``session`` command when
walking catalog → open-details.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import json
import re
import shlex
import sqlite3
import sys
import tempfile
from contextlib import ExitStack, closing
from pathlib import Path
from typing import Any

from layered_memory import __version__
from layered_memory.service import (
    Access,
    Detail,
    Draft,
    MemoryService,
    stamp,
)
from layered_memory.audit import AuditLog, record_surface_event
from layered_memory.batch import _audit_connect, export_memories, import_jsonl, import_report, write_jsonl
from layered_memory.consolidate import ConsolidationAdvisor
from layered_memory.doctor import doctor_exit_code, format_doctor_text, report_json, run_doctor
from layered_memory.graph import MemoryGraph
from layered_memory.handoff import (
    DEFAULT_BUDGET_TOKENS,
    MAX_PACKET_BYTES,
    create_handoff_packet,
    dump_handoff_packet,
    import_handoff_packet,
    load_handoff_bytes,
    verify_handoff_packet,
)
from layered_memory.ingest import (
    DEFAULT_MAX_BYTES,
    decode_ingest_bytes,
    export_markdown,
    ingest_file,
    ingest_text,
)
from layered_memory.packer import pack_context
from layered_memory.snapshots import (
    SnapshotError,
    create_snapshot,
    diff_snapshots,
    restore_snapshot,
    verify_snapshot,
)
from layered_memory.policy import (
    evaluate_policy,
    load_policy_file,
    scan_payload,
)
from layered_memory.explain import explain_recall, render_explain_markdown, why_not
from layered_memory.grounding import ground_claim, ground_claims, memory_provenance
from layered_memory.federation import (
    federated_pack,
    federated_recall,
    parse_source_specs,
    render_federated_markdown,
)
from layered_memory.staging import (
    StagingError,
    batch_review_proposals,
    get_proposal,
    list_proposals,
    propose_change,
    review_proposal,
)
from layered_memory.sync_bundle import (
    DEFAULT_LIMIT as SYNC_DEFAULT_LIMIT,
    MAX_BUNDLE_BYTES,
    apply_sync_import,
    dump_sync_bundle,
    export_sync_bundle,
    load_sync_bundle_bytes,
    preview_sync_import,
)
from layered_memory.timeline import build_digest, build_timeline
from layered_memory.watch import (
    add_watch,
    evaluate_watches,
    list_watches,
    remove_watch,
    render_watch_report_markdown,
)


DEFAULT_PERMS = (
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
)


def _parse_field(item: str) -> tuple[str, str]:
    if "=" not in item:
        raise ValueError(f"field must be key=value, got {item!r}")
    key, value = item.split("=", 1)
    if not key:
        raise ValueError(f"field key is empty in {item!r}")
    return key, value


def _details_from_items(items: list[str]) -> tuple[Detail, ...]:
    return tuple(Detail(key, key, value) for key, value in (_parse_field(i) for i in items))


def _access(ns: argparse.Namespace) -> Access:
    perms = tuple(ns.perm) if ns.perm else DEFAULT_PERMS
    return Access(ns.owner, ns.session, ns.project, frozenset(perms))


def _service(ns: argparse.Namespace) -> MemoryService:
    return MemoryService(ns.db)


def _write_stdout(text: str) -> None:
    """Write text safely even on non-UTF-8 Windows consoles without breaking StringIO mocks."""
    stream = sys.stdout
    try:
        stream.write(text)
    except UnicodeEncodeError:
        buf = getattr(stream, "buffer", None)
        if buf is not None:
            buf.write(text.encode("utf-8", errors="replace"))
            buf.flush()
        else:
            stream.write(text.encode("ascii", errors="replace").decode("ascii"))


def _print(data: Any) -> None:
    _write_stdout(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n")


def _print_package_version() -> None:
    print(f"layered-memory {__version__}")


# Parent flags that take a value. Used to find the subcommand token
# even when the operator passed unused --db/--owner/--session before `version`.
_PARENT_VALUE_FLAGS = frozenset({
    "--db", "--owner", "--session", "--project", "--perm", "--now",
})
_PARENT_SWITCHES = frozenset({
    "-h", "--help", "-V", "--package-version", "--read-only",
})


# argparse's optional-or-negative-number rule (argparse._negative_number_matcher).
_NEGATIVE_NUMBER = re.compile(r"^-\d+$|^-\d*\.\d+$")


def _looks_like_option(token: str) -> bool:
    """True for a flag, not a negative number such as -1 or -0.5.

    Matches argparse: only ``-N``, ``-.N``, or ``-N.N`` literals are values.
    Tokens such as ``-1x`` or ``-1e5`` are treated as options.
    """
    if token == "--":
        return True
    if not token.startswith("-") or token == "-":
        return False
    name = token.partition("=")[0]
    if name in _PARENT_VALUE_FLAGS or name in _PARENT_SWITCHES:
        return True
    if token.startswith("--"):
        return True
    return _NEGATIVE_NUMBER.fullmatch(token) is None


def _is_now_value(token: str) -> bool:
    """True if token is accepted by argparse's ``--now`` ``type=float``."""
    try:
        float(token)
        return True
    except ValueError:
        return False


def _scan_parent_argv(argv: list[str]) -> tuple[str | None, bool, bool, list[str]]:
    """Split a parent-options prefix.

    Returns (subcommand, version_flag_in_prefix, malformed_prefix, rest).
    `rest` is any tokens after the first positional (or after `--` plus
    the following token). A trailing bare `--` is left in `rest` (not
    treated as an empty remainder) so `-V --` falls through. A prefix
    is malformed on an unknown flag, a
    store_true flag with `--flag=value`, a value flag whose next token is
    missing or itself an option, or a `--now` value that `float()` rejects.
    Negative numbers matching argparse (e.g. `--now -1`, `--now -0.5`)
    are values; `-1x` / `-1e5` are not.
    """
    i = 0
    n = len(argv)
    saw_version_flag = False
    while i < n:
        a = argv[i]
        if a == "--":
            if i + 1 < n:
                return (argv[i + 1], saw_version_flag, False, argv[i + 2 :])
            # Trailing bare "--" is leftover input. Keep it in rest so
            # "-V --" does not short-circuit; argparse exits 2.
            return (None, saw_version_flag, False, ["--"])
        if a.startswith("-"):
            name, eq, val = a.partition("=")
            if name in {"-V", "--package-version"}:
                if eq:
                    return (None, False, True, [])
                saw_version_flag = True
                i += 1
                continue
            if name in _PARENT_SWITCHES:
                if eq:
                    return (None, False, True, [])
                i += 1
                continue
            if name in _PARENT_VALUE_FLAGS:
                if eq:
                    if val == "" or (name == "--now" and not _is_now_value(val)):
                        return (None, False, True, [])
                    i += 1
                    continue
                if i + 1 >= n or _looks_like_option(argv[i + 1]):
                    return (None, False, True, [])
                if name == "--now" and not _is_now_value(argv[i + 1]):
                    return (None, False, True, [])
                i += 2
                continue
            return (None, False, True, [])
        return (a, saw_version_flag, False, argv[i + 1 :])
    return (None, saw_version_flag, False, [])


def _first_subcommand(argv: list[str]) -> str | None:
    """First positional token after a well-formed parent-options prefix."""
    sub, _flag, malformed, _rest = _scan_parent_argv(argv)
    return None if malformed else sub


def _argv_requests_package_version(argv: list[str]) -> bool:
    """True for -V/--package-version or a `version` subcommand.

    `--help`/`-h` wins so `layered-memory version --help` still shows usage.
    Parent --db/--owner/--session are not required. Passing a subset of them
    before `version` still prints the package version (they are unused).

    Only exact `-V` / `--package-version` in the parent prefix short-circuit
    (not `--package-version=...`, and not after another subcommand). Unknown
    or malformed parent flags fall through to argparse.

    Trailing tokens after `version` (e.g. `version --oops`) or a version
    flag followed by a non-version positional (`-V extra`) also fall
    through, matching argparse. A trailing bare `--` after a version
    flag (`-V --`) or after the subcommand (`version --`) is leftover
    input and falls through; argparse then exits 2 (required parent
    flags are absent, or the extra token is rejected).
    """
    if any(a == "-h" or a == "--help" or a.startswith("--help=") for a in argv):
        return False
    sub, saw_version_flag, malformed, rest = _scan_parent_argv(argv)
    if malformed or rest:
        return False
    if saw_version_flag:
        return sub is None or sub == "version"
    return sub == "version"


def _correct_summary_payload(
    version: int | None,
    requested_version: int,
    observed_at: float | None,
) -> dict[str, Any]:
    """JSON body for correct-summary. Note observed preservation.

    Omitting observed_at preserves any existing observation. Pass
    --observed-at explicitly to replace it. A no-op (returned version
    equals the requested version) also leaves observed unchanged.
    """
    payload: dict[str, Any] = {
        "version": version,
        "observed_at_omitted": observed_at is None,
    }
    if observed_at is None:
        if version is not None and version != requested_version:
            payload["warning"] = (
                "observed_at omitted: service preserves existing observed "
                "(pass --observed-at to replace it)"
            )
        else:
            payload["warning"] = (
                "observed_at omitted: call is a no-op; service leaves observed unchanged"
            )
    return payload


def _hit_dict(hit) -> dict[str, Any]:
    return {
        "memory_id": hit.memory_id,
        "version": hit.version,
        "level": getattr(hit, "level", None),
        "score": getattr(hit, "score", None),
        "summary": hit.summary,
        "permanent": hit.permanent,
    }


def _search_dict(search) -> dict[str, Any]:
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


def cmd_record(ns: argparse.Namespace) -> int:
    svc = _service(ns)
    access = _access(ns)
    with svc.atomic() as tx:
        point_id = tx.record_point(
            access, ns.question, ns.answer, source_key=ns.source_key, now=ns.now
        )
        result: dict[str, Any] = {"point_id": point_id}
        if ns.summary:
            admission = tx.consolidate(
                access,
                point_id,
                Draft(
                    ns.summary,
                    ns.fact_key or ns.source_key,
                    scope=ns.scope,
                    kind=ns.kind,
                    canonical_key=ns.canonical_key,
                    details=_details_from_items(ns.field),
                ),
                admission_score=ns.admission_score,
                now=ns.now,
            )
            result["admission"] = {
                "status": admission.status,
                "memory_id": admission.memory_id,
                "version": admission.version,
                "pending_details": list(admission.pending_details),
            }
    _print(result)
    return 0


def cmd_search(ns: argparse.Namespace) -> int:
    result = _service(ns).search(
        _access(ns), ns.query, limit=ns.limit, now=ns.now
    )
    _print(_search_dict(result))
    return 0


def _graph(ns: argparse.Namespace) -> MemoryGraph:
    return MemoryGraph(_service(ns))


def cmd_link(ns: argparse.Namespace) -> int:
    result = _graph(ns).link(
        _access(ns),
        ns.src_id,
        ns.dst_id,
        ns.relation,
        weight=ns.weight,
        note=ns.note,
        now=ns.now,
    )
    _print(result)
    return 0


def cmd_unlink(ns: argparse.Namespace) -> int:
    result = _graph(ns).unlink(
        _access(ns),
        ns.src_id,
        ns.dst_id,
        relation=ns.relation,
    )
    _print(result)
    return 0 if result["removed"] else 1


def cmd_neighbors(ns: argparse.Namespace) -> int:
    result = _graph(ns).neighbors(
        _access(ns),
        ns.memory_id,
        direction=ns.direction,
        relation=ns.relation,
        limit=ns.limit,
        now=ns.now,
    )
    _print(result)
    return 0


def cmd_graph_recall(ns: argparse.Namespace) -> int:
    result = _graph(ns).graph_recall(
        _access(ns),
        ns.query,
        limit=ns.limit,
        hops=ns.hops,
        max_neighbors_per_seed=ns.max_neighbors_per_seed,
        decay_factor=ns.decay_factor,
        relation=ns.relation,
        now=ns.now,
    )
    _print(result)
    return 0


def _federation_now(ns: argparse.Namespace) -> float | None:
    sub_now = getattr(ns, "federation_now", None)
    if sub_now is not None:
        return stamp(sub_now)
    if ns.now is not None:
        return stamp(ns.now)
    return None


def _federation_sources(ns: argparse.Namespace) -> tuple[Any, ...]:
    specs = list(getattr(ns, "source", None) or [])
    return parse_source_specs(specs)


def cmd_federated_recall(ns: argparse.Namespace) -> int:
    report = federated_recall(
        Path(ns.db),
        _access(ns),
        ns.query,
        _federation_sources(ns),
        include_primary=bool(ns.include_primary),
        limit=ns.limit,
        fusion=ns.fusion,
        dedup=not bool(ns.no_dedup),
        strict=bool(ns.strict),
        now=_federation_now(ns),
        sanitize_paths=True,
    )
    if bool(getattr(ns, "markdown", False)) and not bool(getattr(ns, "json", False)):
        markdown = render_federated_markdown(report)
        _write_stdout(markdown + ("" if not markdown or markdown.endswith("\n") else "\n"))
        return 0
    _print(report)
    return 0


def cmd_federated_pack(ns: argparse.Namespace) -> int:
    packed = federated_pack(
        Path(ns.db),
        _access(ns),
        ns.query,
        _federation_sources(ns),
        include_primary=bool(getattr(ns, "include_primary", True)),
        limit=getattr(ns, "limit", 10),
        fusion=ns.fusion,
        dedup=not bool(ns.no_dedup),
        strict=bool(ns.strict),
        now=_federation_now(ns),
        budget_tokens=ns.budget_tokens,
        format=ns.format,
        sanitize_paths=True,
    )
    if ns.json:
        _print(packed)
    else:
        rendered = packed["rendered"]
        _write_stdout(rendered + ("" if not rendered or rendered.endswith("\n") else "\n"))
    return 0


def cmd_pack(ns: argparse.Namespace) -> int:
    packed = pack_context(
        _service(ns),
        _access(ns),
        ns.query,
        budget_tokens=ns.budget_tokens,
        format=ns.format,
        include_graph=bool(ns.include_graph),
        max_hops=ns.max_hops,
        suppress_superseded=not bool(ns.no_suppress_superseded),
        limit=ns.limit,
        now=ns.now,
    )
    if ns.json:
        _print(packed.to_dict())
    else:
        rendered = packed.rendered
        _write_stdout(rendered + ("" if not rendered or rendered.endswith("\n") else "\n"))
    return 0


def _advisor(ns: argparse.Namespace) -> ConsolidationAdvisor:
    return ConsolidationAdvisor(_service(ns))


def cmd_consolidate_plan(ns: argparse.Namespace) -> int:
    plan = _advisor(ns).plan_consolidation(
        _access(ns),
        similarity_threshold=ns.threshold,
        now=ns.now,
        limit=ns.limit,
    )
    _print(plan.to_dict())
    return 0


def cmd_consolidate_apply(ns: argparse.Namespace) -> int:
    result = _advisor(ns).apply_consolidation(
        _access(ns),
        dry_run=not bool(getattr(ns, "execute", False)),
        link_supersedes=not bool(getattr(ns, "no_link", False)),
        forget_duplicates=bool(getattr(ns, "forget_duplicates", False)),
        similarity_threshold=ns.threshold,
        now=ns.now,
        limit=getattr(ns, "limit", 50),
        surface="cli",
        actor=str(ns.session),
    )
    _print(result)
    return 0


def cmd_consolidate_dispatch(ns: argparse.Namespace) -> int:
    command = getattr(ns, "consolidate_cmd", None)
    if command == "plan":
        return cmd_consolidate_plan(ns)
    if command == "apply":
        return cmd_consolidate_apply(ns)
    raise ValueError("consolidate requires a subcommand: plan or apply")


def _ingest_access(ns: argparse.Namespace) -> Access:
    session = getattr(ns, "ingest_session", None) or ns.session
    project = ns.project
    if getattr(ns, "ingest_project", None) is not None:
        project = ns.ingest_project or None
    perms = tuple(ns.perm) if ns.perm else DEFAULT_PERMS
    return Access(ns.owner, session, project, frozenset(perms))


def _ingest_now(ns: argparse.Namespace) -> float | None:
    sub_now = getattr(ns, "ingest_now", None)
    if sub_now is not None:
        return stamp(sub_now)
    return ns.now


def _read_ingest_input(raw_input: str) -> str:
    if raw_input == "-":
        payload = sys.stdin.buffer.read(DEFAULT_MAX_BYTES + 1)
        return decode_ingest_bytes(payload, max_bytes=DEFAULT_MAX_BYTES)
    return ""


def cmd_ingest(ns: argparse.Namespace) -> int:
    access = _ingest_access(ns)
    dry_run = not bool(getattr(ns, "execute", False))
    now = _ingest_now(ns)
    fmt = ns.format
    scope = getattr(ns, "scope", None)
    if ns.input == "-":
        result = ingest_text(
            _service(ns),
            access,
            _read_ingest_input(ns.input),
            format=fmt,
            scope=scope,
            dry_run=dry_run,
            now=now,
            surface="cli",
            actor=str(access.session),
        )
    else:
        result = ingest_file(
            _service(ns),
            access,
            ns.input,
            format=fmt,
            scope=scope,
            dry_run=dry_run,
            now=now,
            surface="cli",
            actor=str(access.session),
        )
    payload = result.to_dict()
    if ns.json:
        _print(payload)
    else:
        _print(payload)
    return 0


def _timeline_now(ns: argparse.Namespace) -> float | None:
    sub_now = getattr(ns, "timeline_now", None)
    if sub_now is not None:
        return stamp(sub_now)
    return ns.now


def cmd_timeline(ns: argparse.Namespace) -> int:
    result = build_timeline(
        _service(ns),
        _access(ns),
        since=getattr(ns, "since", None),
        until=getattr(ns, "until", None),
        bucket=ns.bucket,
        limit=ns.limit,
        now=_timeline_now(ns),
    )
    if ns.json:
        _print(result.to_dict())
    else:
        markdown = result.render_markdown()
        _write_stdout(markdown + ("" if not markdown or markdown.endswith("\n") else "\n"))
    return 0


def _policy_now(ns: argparse.Namespace) -> float | None:
    sub_now = getattr(ns, "policy_now", None)
    if sub_now is not None:
        return stamp(sub_now)
    return ns.now


def cmd_policy_check(ns: argparse.Namespace) -> int:
    db_path = Path(ns.db)
    if not db_path.is_file():
        raise ValueError("database does not exist")
    policy = None
    policy_file = getattr(ns, "policy_file", None)
    if policy_file:
        policy = load_policy_file(policy_file)
    fail_on = getattr(ns, "fail_on", "error") or "error"
    if fail_on not in {"error", "warning"}:
        raise ValueError("fail_on must be error or warning")
    report = evaluate_policy(
        MemoryService(db_path, read_only=True),
        _access(ns),
        policy=policy,
        now=_policy_now(ns),
    )
    payload = report.to_dict()
    if ns.json:
        _print(payload)
    else:
        sys.stdout.write(report.summary + "\n")
        sys.stdout.write(f"passed: {str(report.passed).lower()}\n")
        for item in report.violations:
            target = item.memory_id or "-"
            scope = item.scope or "-"
            sys.stdout.write(
                f"{item.severity} {item.rule} memory={target} scope={scope}: {item.message}\n"
            )
    if fail_on == "warning":
        return 0 if report.error_count == 0 and report.warning_count == 0 else 1
    return 0 if report.error_count == 0 else 1


def _read_policy_scan_input(ns: argparse.Namespace) -> str:
    text = getattr(ns, "text", None)
    raw_input = getattr(ns, "input", None)
    if text is not None and raw_input is not None:
        raise ValueError("pass --text or --input, not both")
    if text is not None:
        if not isinstance(text, str):
            raise ValueError("text must be a string")
        return text
    if raw_input is None:
        raise ValueError("policy scan requires --text or --input")
    if raw_input == "-":
        payload = sys.stdin.buffer.read(1_048_576 + 1)
    else:
        payload = Path(raw_input).read_bytes()
    if len(payload) > 1_048_576:
        raise ValueError("scan input exceeds 1048576 UTF-8 bytes")
    if b"\x00" in payload:
        raise ValueError("scan input contains NUL bytes")
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("scan input is not valid UTF-8") from exc


def cmd_policy_scan(ns: argparse.Namespace) -> int:
    payload = scan_payload(_read_policy_scan_input(ns))
    if ns.json:
        _print(payload)
    elif getattr(ns, "redact", False):
        redacted = str(payload["redacted_text"])
        _write_stdout(redacted + ("" if not redacted or redacted.endswith("\n") else "\n"))
    else:
        _print({"findings": payload["findings"], "match_count": payload["match_count"]})
    return 0


def cmd_policy_dispatch(ns: argparse.Namespace) -> int:
    command = getattr(ns, "policy_cmd", None)
    if command == "check":
        return cmd_policy_check(ns)
    if command == "scan":
        return cmd_policy_scan(ns)
    raise ValueError("policy requires a subcommand: check or scan")


def _handoff_now(ns: argparse.Namespace) -> float | None:
    sub_now = getattr(ns, "handoff_now", None)
    if sub_now is not None:
        return stamp(sub_now)
    return getattr(ns, "now", None)


def _handoff_access(ns: argparse.Namespace) -> Access:
    session = getattr(ns, "handoff_session", None) or getattr(ns, "session", None)
    if not session:
        raise ValueError("handoff export/import requires --session")
    project = getattr(ns, "project", None)
    if getattr(ns, "handoff_project", None) is not None:
        project = ns.handoff_project or None
    owner = getattr(ns, "owner", None)
    if not owner:
        raise ValueError("handoff export/import requires --owner")
    perms = tuple(ns.perm) if getattr(ns, "perm", None) else DEFAULT_PERMS
    return Access(owner, session, project, frozenset(perms))


def _read_handoff_input(raw_input: str) -> dict[str, Any]:
    if raw_input == "-":
        payload = sys.stdin.buffer.read(MAX_PACKET_BYTES + 1)
    else:
        path = Path(raw_input)
        if not path.is_file():
            raise ValueError(f"input file not found: {path}")
        if path.stat().st_size > MAX_PACKET_BYTES:
            raise ValueError(f"handoff payload exceeds {MAX_PACKET_BYTES} bytes")
        payload = path.read_bytes()
    return load_handoff_bytes(payload, max_bytes=MAX_PACKET_BYTES)


def _write_handoff_output(packet: dict[str, Any], output: str | None) -> None:
    text = dump_handoff_packet(packet)
    if output in (None, "", "-"):
        _write_stdout(text)
        return
    target = Path(output)
    target.write_text(text, encoding="utf-8")


def cmd_handoff_export(ns: argparse.Namespace) -> int:
    db_path = Path(ns.db)
    if not db_path.is_file():
        raise ValueError("database does not exist")
    scopes = getattr(ns, "scopes", None)
    packet = create_handoff_packet(
        MemoryService(db_path, read_only=True),
        _handoff_access(ns),
        query=getattr(ns, "query", "") or "",
        scopes=scopes,
        budget_tokens=int(ns.budget_tokens),
        title=getattr(ns, "title", None),
        now=_handoff_now(ns),
    )
    output = getattr(ns, "output", None)
    if output not in (None, "", "-"):
        _write_handoff_output(packet, output)
    if ns.json or output in (None, "", "-"):
        _print(packet)
    return 0


def cmd_handoff_verify(ns: argparse.Namespace) -> int:
    packet = _read_handoff_input(ns.input)
    result = verify_handoff_packet(packet)
    payload = result.to_dict()
    if ns.json:
        _print(payload)
    else:
        sys.stdout.write(f"valid: {str(result.valid).lower()}\n")
        sys.stdout.write(f"item_count: {result.item_count}\n")
        sys.stdout.write(f"link_count: {result.link_count}\n")
        for error in result.errors:
            sys.stdout.write(f"error: {error}\n")
    return 0 if result.valid else 1


def cmd_handoff_import(ns: argparse.Namespace) -> int:
    db_path = Path(ns.db)
    dry_run = not bool(getattr(ns, "execute", False))
    if dry_run and not db_path.is_file():
        raise ValueError("database does not exist")
    packet = _read_handoff_input(ns.input)
    result = import_handoff_packet(
        db_path if dry_run else _service_from_handoff(ns),
        _handoff_access(ns),
        packet,
        scope=getattr(ns, "scope", None),
        dry_run=dry_run,
        now=_handoff_now(ns),
        surface="cli",
        actor=str(getattr(ns, "session", "") or ""),
    )
    payload = result.to_dict()
    _print(payload)
    return 0


def _service_from_handoff(ns: argparse.Namespace) -> MemoryService:
    return MemoryService(ns.db)


def cmd_handoff_dispatch(ns: argparse.Namespace) -> int:
    command = getattr(ns, "handoff_cmd", None)
    if command == "export":
        return cmd_handoff_export(ns)
    if command == "verify":
        return cmd_handoff_verify(ns)
    if command == "import":
        return cmd_handoff_import(ns)
    raise ValueError("handoff requires a subcommand: export, verify, or import")


def _read_sync_input(raw_input: str) -> dict[str, Any]:
    if raw_input == "-":
        payload = sys.stdin.buffer.read(MAX_BUNDLE_BYTES + 1)
    else:
        payload = Path(raw_input).read_bytes()
    return load_sync_bundle_bytes(payload, max_bytes=MAX_BUNDLE_BYTES)


def cmd_export_sync(ns: argparse.Namespace) -> int:
    db_path = Path(ns.db)
    if not db_path.is_file():
        raise ValueError("database does not exist")
    bundle = export_sync_bundle(
        MemoryService(db_path, read_only=True),
        _access(ns),
        since=getattr(ns, "since", None),
        limit=int(getattr(ns, "limit", SYNC_DEFAULT_LIMIT)),
    )
    text = dump_sync_bundle(bundle)
    output = getattr(ns, "out", None)
    if output not in (None, "", "-"):
        Path(output).write_text(text, encoding="utf-8")
    else:
        _write_stdout(text)
    return 0


def cmd_import_sync(ns: argparse.Namespace) -> int:
    db_path = Path(ns.db)
    apply = bool(getattr(ns, "apply", False))
    if not apply and not db_path.is_file():
        raise ValueError("database does not exist")
    bundle = _read_sync_input(ns.input)
    if apply:
        result = apply_sync_import(
            MemoryService(db_path),
            _access(ns),
            bundle,
            conflict_policy=str(getattr(ns, "conflict_policy", "skip")),
        )
    else:
        result = preview_sync_import(
            MemoryService(db_path, read_only=True),
            _access(ns),
            bundle,
        )
    _print(result)
    return 0


def _explain_now(ns: argparse.Namespace) -> float | None:
    sub_now = getattr(ns, "explain_now", None)
    if sub_now is not None:
        return stamp(sub_now)
    return ns.now


def _explain_service(ns: argparse.Namespace) -> MemoryService:
    db_path = Path(ns.db)
    if not db_path.is_file():
        raise ValueError("database does not exist")
    return MemoryService(db_path, read_only=True)


def _print_explain(payload: dict[str, Any], ns: argparse.Namespace) -> None:
    if bool(getattr(ns, "markdown", False)) and not bool(getattr(ns, "json", False)):
        markdown = render_explain_markdown(payload)
        _write_stdout(markdown + ("" if not markdown or markdown.endswith("\n") else "\n"))
        return
    _print(payload)


def cmd_explain_recall(ns: argparse.Namespace) -> int:
    kinds = list(ns.kind) if getattr(ns, "kind", None) else None
    report = explain_recall(
        _explain_service(ns),
        _access(ns),
        ns.query,
        limit=ns.limit,
        kinds=kinds,
        min_confidence=ns.min_confidence,
        include_unconfirmed=bool(ns.include_unconfirmed),
        now=_explain_now(ns),
        include_graph=bool(ns.include_graph),
        hops=ns.hops,
        exclude_superseded=bool(ns.exclude_superseded),
    )
    _print_explain(report, ns)
    return 0


def cmd_why_not(ns: argparse.Namespace) -> int:
    kinds = list(ns.kind) if getattr(ns, "kind", None) else None
    report = why_not(
        _explain_service(ns),
        _access(ns),
        ns.memory_id,
        ns.query,
        limit=ns.limit,
        kinds=kinds,
        min_confidence=ns.min_confidence,
        include_unconfirmed=bool(ns.include_unconfirmed),
        now=_explain_now(ns),
        include_graph=bool(ns.include_graph),
        hops=ns.hops,
        exclude_superseded=bool(ns.exclude_superseded),
    )
    _print_explain(report, ns)
    return 0


def _grounding_now(ns: argparse.Namespace) -> float | None:
    sub_now = getattr(ns, "grounding_now", None)
    if sub_now is not None:
        return stamp(sub_now)
    return ns.now


def _grounding_service(ns: argparse.Namespace) -> MemoryService:
    db_path = Path(ns.db)
    if not db_path.is_file():
        raise ValueError("database does not exist")
    return MemoryService(db_path, read_only=True)


def cmd_ground_claim(ns: argparse.Namespace) -> int:
    claim = getattr(ns, "claim", None)
    text = getattr(ns, "text", None)
    if (claim in (None, "")) == (text in (None, "")):
        raise ValueError("ground-claim requires exactly one of --claim or --text")
    service = _grounding_service(ns)
    access = _access(ns)
    limit = ns.limit
    now = _grounding_now(ns)
    include_unconfirmed = bool(ns.include_unconfirmed)
    if text not in (None, ""):
        report = ground_claims(
            service,
            text=text,
            access=access,
            limit=limit,
            now=now,
            include_unconfirmed=include_unconfirmed,
        )
    else:
        report = ground_claim(
            service,
            str(claim),
            access,
            limit=limit,
            now=now,
            include_unconfirmed=include_unconfirmed,
        )
    _print(report)
    return 0


def cmd_provenance(ns: argparse.Namespace) -> int:
    memory_id = getattr(ns, "memory_id_flag", None) or getattr(ns, "memory_id", None)
    if not memory_id:
        raise ValueError("provenance requires --id or a memory_id argument")
    report = memory_provenance(
        _grounding_service(ns),
        str(memory_id),
        _access(ns),
        now=_grounding_now(ns),
    )
    _print(report)
    return 0 if report.get("found") else 1


def _staging_now(ns: argparse.Namespace) -> float | None:
    sub_now = getattr(ns, "staging_now", None)
    if sub_now is not None:
        return stamp(sub_now)
    if ns.now is not None:
        return stamp(ns.now)
    return None


def _staging_read_only(ns: argparse.Namespace) -> bool:
    return bool(getattr(ns, "read_only", False) or getattr(ns, "staging_read_only", False))


def _staging_service(ns: argparse.Namespace, *, write: bool) -> MemoryService:
    db_path = Path(ns.db)
    if not write:
        if not db_path.is_file():
            raise ValueError("database does not exist")
        return MemoryService(db_path, read_only=True)
    if _staging_read_only(ns):
        raise PermissionError("server is read-only")
    return MemoryService(db_path)


def _staging_payload_from_ns(ns: argparse.Namespace) -> dict[str, Any]:
    raw = getattr(ns, "payload", None)
    payload: dict[str, Any] = {}
    if raw:
        loaded = json.loads(raw)
        if not isinstance(loaded, dict):
            raise ValueError("payload must be a JSON object")
        payload.update(loaded)
    for key in (
        "kind",
        "summary",
        "scope",
        "memory_id",
        "new_summary",
        "source_id",
        "target_id",
        "relation",
        "note",
        "fact_key",
    ):
        value = getattr(ns, key, None)
        if value not in (None, ""):
            payload[key] = value
    if getattr(ns, "confidence", None) is not None:
        payload["confidence"] = ns.confidence
    if getattr(ns, "ttl", None) is not None:
        payload["ttl"] = ns.ttl
    if getattr(ns, "expires_at", None) is not None:
        payload["expires_at"] = ns.expires_at
    if getattr(ns, "confirmed", False):
        payload["confirmed"] = True
    if getattr(ns, "weight", None) is not None:
        payload["weight"] = ns.weight
    return payload


def cmd_propose(ns: argparse.Namespace) -> int:
    if _staging_read_only(ns):
        raise PermissionError("server is read-only")
    result = propose_change(
        _staging_service(ns, write=True),
        _access(ns),
        ns.action,
        _staging_payload_from_ns(ns),
        proposer=getattr(ns, "proposer", "") or "",
        source_ref=getattr(ns, "source_ref", "") or "",
        rationale=getattr(ns, "rationale", "") or "",
        now=_staging_now(ns),
        surface="cli",
        actor=str(ns.session),
    )
    _print(result)
    return 0


def cmd_proposals(ns: argparse.Namespace) -> int:
    service = _staging_service(ns, write=False)
    access = _access(ns)
    proposal_id = getattr(ns, "proposal_id", None)
    include_preview = bool(getattr(ns, "preview", False))
    now = _staging_now(ns)
    if proposal_id:
        item = get_proposal(
            service,
            access,
            proposal_id,
            include_preview=include_preview,
            now=now,
        )
        if item is None:
            _print({"ok": False, "error": "proposal is not visible"})
            return 1
        _print(item)
        return 0
    items = list_proposals(
        service,
        access,
        status=getattr(ns, "status", None),
        limit=int(getattr(ns, "limit", 100) or 100),
        include_preview=include_preview,
        now=now,
    )
    _print({"count": len(items), "proposals": items})
    return 0


def _review_ids(ns: argparse.Namespace) -> list[str]:
    ids: list[str] = []
    single = getattr(ns, "proposal_id", None)
    if single:
        ids.append(str(single))
    raw_many = getattr(ns, "proposal_ids", None)
    if raw_many:
        ids.extend(part.strip() for part in str(raw_many).split(",") if part.strip())
    # Preserve order while dropping duplicates.
    return list(dict.fromkeys(ids))


def cmd_review_proposal(ns: argparse.Namespace) -> int:
    execute = bool(getattr(ns, "execute", False))
    if execute and _staging_read_only(ns):
        raise PermissionError("server is read-only")
    ids = _review_ids(ns)
    if not ids:
        raise ValueError("review-proposal requires --proposal-id or --proposal-ids")
    service = _staging_service(ns, write=execute)
    access = _access(ns)
    dry_run = not execute
    allow_secrets = bool(getattr(ns, "allow_secrets", False))
    reviewer_note = getattr(ns, "note", "") or ""
    now = _staging_now(ns)
    try:
        if len(ids) == 1 and not getattr(ns, "proposal_ids", None):
            result = review_proposal(
                service,
                access,
                ids[0],
                ns.decision,
                dry_run=dry_run,
                allow_secrets=allow_secrets,
                reviewer_note=reviewer_note,
                now=now,
                surface="cli",
                actor=str(ns.session),
            )
        else:
            result = batch_review_proposals(
                service,
                access,
                ids,
                ns.decision,
                dry_run=dry_run,
                allow_secrets=allow_secrets,
                reviewer_note=reviewer_note,
                now=now,
                surface="cli",
                actor=str(ns.session),
            )
    except StagingError as exc:
        _print(exc.to_dict())
        return 2
    _print(result)
    return 0


def _watch_now(ns: argparse.Namespace) -> float | None:
    sub_now = getattr(ns, "watch_now", None)
    if sub_now is not None:
        return stamp(sub_now)
    if ns.now is not None:
        return stamp(ns.now)
    return None


def _watch_read_only(ns: argparse.Namespace) -> bool:
    return bool(getattr(ns, "read_only", False) or getattr(ns, "watch_read_only", False))


def _watch_service(ns: argparse.Namespace, *, write: bool) -> MemoryService:
    db_path = Path(ns.db)
    if not write:
        if not db_path.is_file():
            raise ValueError("database does not exist")
        return MemoryService(db_path, read_only=True)
    if _watch_read_only(ns):
        raise PermissionError("server is read-only")
    return MemoryService(db_path)


def _watch_params_from_ns(ns: argparse.Namespace) -> dict[str, Any]:
    raw = getattr(ns, "params", None)
    payload: dict[str, Any] = {}
    if raw:
        loaded = json.loads(raw)
        if not isinstance(loaded, dict):
            raise ValueError("params must be a JSON object")
        payload.update(loaded)
    for key in ("query", "kind"):
        value = getattr(ns, key, None)
        if value not in (None, ""):
            payload[key] = value
    if getattr(ns, "min_hits", None) is not None:
        payload["min_hits"] = ns.min_hits
    if getattr(ns, "min_confidence", None) is not None:
        payload["min_confidence"] = ns.min_confidence
    if getattr(ns, "within_seconds", None) is not None:
        payload["within_seconds"] = ns.within_seconds
    if getattr(ns, "min_count", None) is not None:
        payload["min_count"] = ns.min_count
    if getattr(ns, "max_ratio", None) is not None:
        payload["max_ratio"] = ns.max_ratio
    return payload


def cmd_watch_add(ns: argparse.Namespace) -> int:
    if _watch_read_only(ns):
        raise PermissionError("server is read-only")
    result = add_watch(
        _watch_service(ns, write=True),
        _access(ns),
        ns.name,
        ns.rule_type,
        _watch_params_from_ns(ns),
        severity=getattr(ns, "severity", "warning") or "warning",
        enabled=not bool(getattr(ns, "disabled", False)),
        now=_watch_now(ns),
        surface="cli",
        actor=str(ns.session),
    )
    _print(result)
    return 0


def cmd_watch_list(ns: argparse.Namespace) -> int:
    items = list_watches(
        _watch_service(ns, write=False),
        _access(ns),
        enabled_only=bool(getattr(ns, "enabled_only", False)),
        now=_watch_now(ns),
    )
    _print({"count": len(items), "watches": items})
    return 0


def cmd_watch_remove(ns: argparse.Namespace) -> int:
    if _watch_read_only(ns):
        raise PermissionError("server is read-only")
    watch_id = getattr(ns, "watch_id", None)
    name = getattr(ns, "name", None)
    if not watch_id and not name:
        raise ValueError("watch-remove requires --watch-id or --name")
    result = remove_watch(
        _watch_service(ns, write=True),
        _access(ns),
        watch_id=watch_id,
        name=name,
        now=_watch_now(ns),
        surface="cli",
        actor=str(ns.session),
    )
    _print(result)
    return 0 if result.get("deleted") else 1


def cmd_watch_check(ns: argparse.Namespace) -> int:
    rules = None
    raw_rules = getattr(ns, "rules", None)
    if raw_rules:
        loaded = json.loads(raw_rules)
        if not isinstance(loaded, list):
            raise ValueError("rules must be a JSON array")
        rules = loaded
    report = evaluate_watches(
        _watch_service(ns, write=False),
        _access(ns),
        now=_watch_now(ns),
        rules=rules,
        only_triggered=bool(getattr(ns, "only_triggered", False)),
    )
    if bool(getattr(ns, "markdown", False)) and not bool(getattr(ns, "json", False)):
        print(render_watch_report_markdown(report), end="")
        return 0
    _print(report)
    return 0


def cmd_digest(ns: argparse.Namespace) -> int:
    days = getattr(ns, "expiring_days", 7)
    if isinstance(days, bool) or not isinstance(days, int) or days < 0:
        raise ValueError("expiring_days must be an integer >= 0")
    result = build_digest(
        _service(ns),
        _access(ns),
        since=getattr(ns, "since", None),
        until=getattr(ns, "until", None),
        expiring_within_seconds=float(days) * 86400.0,
        now=_timeline_now(ns),
    )
    if ns.json:
        _print(result.to_dict())
    else:
        markdown = result.render_markdown()
        _write_stdout(markdown + ("" if not markdown or markdown.endswith("\n") else "\n"))
    return 0


def cmd_export_md(ns: argparse.Namespace) -> int:
    access = _ingest_access(ns)
    exported = export_markdown(
        _service(ns),
        access,
        limit=ns.limit,
        now=_ingest_now(ns),
    )
    output = getattr(ns, "output", None)
    if output:
        Path(output).write_text(exported.markdown, encoding="utf-8")
    else:
        markdown = exported.markdown
        _write_stdout(markdown + ("" if not markdown or markdown.endswith("\n") else "\n"))
    return 0


def cmd_confirm(ns: argparse.Namespace) -> int:
    version = _service(ns).confirm_memory(
        _access(ns),
        ns.memory_id,
        ns.version,
        include_summary=not ns.fields_only,
        field_keys=tuple(ns.field),
        now=ns.now,
    )
    _print({"version": version})
    return 0 if version is not None else 1


def cmd_permanent_read(ns: argparse.Namespace) -> int:
    values = _service(ns).read_permanent_details(
        _access(ns),
        ns.memory_id,
        ns.version,
        list(ns.field),
        now=ns.now,
    )
    _print({"values": values})
    return 0 if values is not None else 1


def cmd_forget(ns: argparse.Namespace) -> int:
    erase_text = bool(getattr(ns, "erase_text", False))
    ok = _service(ns).forget_memory(
        _access(ns), ns.memory_id, now=ns.now, erase_text=erase_text
    )
    _print({"forgotten": ok, "erase_text": erase_text})
    return 0 if ok else 1


def cmd_decay(ns: argparse.Namespace) -> int:
    if ns.expect_plan is not None and ns.now is None:
        raise ValueError("--expect-plan requires the preview time (--now before decay)")
    access = _access(ns)
    if ns.dry_run or ns.expect_plan is not None:
        # Guarded operations must never initialize or migrate an unrelated path.
        reader = MemoryService(ns.db, read_only=True)
    if ns.dry_run:
        result = reader.preview_decay(
            access, now=ns.now, project=ns.only_project, session=ns.only_session,
        )
        result["dry_run"] = True
    else:
        actions = _service(ns).run_decay(
            access, now=ns.now, project=ns.only_project, session=ns.only_session,
            expected_plan_id=ns.expect_plan,
        )
        result = {"actions": actions}
    result["actions"] = [
        {"memory_id": mid, "action": action, "target": target, "key": key}
        for mid, action, target, key in result["actions"]
    ]
    _print(result)
    return 0


def cmd_catalog(ns: argparse.Namespace) -> int:
    result = _service(ns).field_catalog(
        _access(ns),
        ns.query,
        ns.memory_id,
        ns.version,
        max_depth=ns.max_depth,
        now=ns.now,
    )
    if result is None:
        _print({"token": None, "search": None})
        return 1
    search, token = result
    _print({"token": token, "search": _search_dict(search)})
    return 0


def cmd_open_details(ns: argparse.Namespace) -> int:
    values = _service(ns).open_details(
        _access(ns), ns.token, list(ns.field), now=ns.now
    )
    _print({"values": values})
    return 0 if values is not None else 1


def cmd_read_fields(ns: argparse.Namespace) -> int:
    """Catalog and open non-permanent fields in one process."""
    svc = _service(ns)
    access = _access(ns)
    result = svc.field_catalog(
        access,
        ns.query,
        ns.memory_id,
        ns.version,
        max_depth=ns.max_depth,
        now=ns.now,
    )
    if result is None:
        _print({"token": None, "values": None})
        return 1
    _search, token = result
    values = svc.open_details(access, token, list(ns.field), now=ns.now)
    _print({"token": token, "values": values})
    return 0 if values is not None else 1


def cmd_attest(ns: argparse.Namespace) -> int:
    ok = _service(ns).attest(
        _access(ns),
        ns.memory_id,
        ns.version,
        evidence_key=ns.evidence_key,
        observed_at=ns.observed_at,
        now=ns.now,
    )
    _print({"attested": ok})
    return 0 if ok else 1


def cmd_adopt(ns: argparse.Namespace) -> int:
    ok = _service(ns).record_adoption(
        _access(ns),
        ns.memory_id,
        ns.version,
        ns.point_id,
        now=ns.now,
    )
    _print({"adopted": ok})
    return 0 if ok else 1


def cmd_erase_point(ns: argparse.Namespace) -> int:
    ok = _service(ns).erase_point_text(
        _access(ns), ns.point_id, now=ns.now
    )
    _print({"erased": ok})
    return 0 if ok else 1


def cmd_correct_detail(ns: argparse.Namespace) -> int:
    """Rewrite one live field value.

    Needs memory:write + memory:manage_fields. Permanent fields also need
    memory:confirm (and memory:read_pinned if the summary is no longer live).
    """
    version = _service(ns).correct_detail(
        _access(ns),
        ns.memory_id,
        ns.version,
        ns.key,
        ns.value,
        now=ns.now,
    )
    _print({"version": version})
    return 0 if version is not None else 1


def cmd_correct_summary(ns: argparse.Namespace) -> int:
    """Rewrite a memory summary.

    Semantics:
    - Requires memory:write **and** holding the summary's permission string
      when one is set (permanent summaries also need memory:confirm).
    - Omitting --observed-at preserves any existing observed value. Pass
      --observed-at explicitly to replace it. Unchanged text is a no-op
      (no version bump, observed untouched).
    - Constraints reject --observed-at.
    """
    observed_at = ns.observed_at
    version = _service(ns).correct_summary(
        _access(ns),
        ns.memory_id,
        ns.version,
        ns.summary,
        observed_at=observed_at,
        now=ns.now,
    )
    _print(_correct_summary_payload(version, ns.version, observed_at))
    return 0 if version is not None else 1



def cmd_export(ns: argparse.Namespace) -> int:
    """Export memories via public APIs (optional raw-audit id discovery)."""
    output = None
    if ns.output:
        # Check before constructing the service: opening SQLite can create
        # or recover its database, WAL and rollback journal.
        try:
            db = Path(ns.db).resolve()
            dest = Path(ns.output)
            output = dest.parent.resolve() / dest.name
            for suffix in ("", "-wal", "-shm", "-journal"):
                protected = Path(f"{db}{suffix}")
                if output == protected or (
                    output.exists() and protected.exists() and output.samefile(protected)
                ):
                    raise ValueError("export output must not overwrite SQLite files")
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"cannot check export output: {exc}") from exc
    svc = _service(ns)
    access = _access(ns)
    rows = export_memories(
        svc,
        access,
        memory_ids=ns.memory_id or None,
        query=ns.query,
        all_owner=ns.all_owner,
        now=ns.now,
        include_details=not ns.summaries_only,
        field_keys=ns.field or (),
    )
    if output is not None:
        try:
            count = write_jsonl(output, rows)
        except OSError as exc:
            raise ValueError(f"cannot write export: {exc}") from exc
        _print({"written": count, "path": str(ns.output)})
    else:
        for row in rows:
            print(json.dumps(row, ensure_ascii=False))
    return 0


def cmd_import(ns: argparse.Namespace) -> int:
    """Replay JSONL ops through MemoryService. Stops on first bad row by default."""
    access = _access(ns)
    with ExitStack() as stack:
        handle = stack.enter_context(ns.file.open("r", encoding="utf-8"))
        if ns.dry_run:
            # Initializing a service can create or migrate its file. Preview a
            # SQLite snapshot (including uncheckpointed WAL changes) instead.
            tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="lm-preview-"))
            snapshot = Path(tmp) / "preview.db"
            if ns.db.exists():
                with closing(_audit_connect(ns.db)) as source, closing(sqlite3.connect(snapshot)) as dest:
                    source.backup(dest)
            svc = MemoryService(snapshot)
        else:
            svc = _service(ns)
        results = import_jsonl(
            svc, access, handle, now=ns.now, stop_on_error=not ns.continue_on_error,
            atomic=ns.atomic, dry_run=ns.dry_run,
        )
    report = import_report(results, atomic=ns.atomic, dry_run=ns.dry_run)
    _print({**report, "ok": len(results) - report["errors"]})
    return 1 if report["errors"] else 0


def cmd_classify(ns: argparse.Namespace) -> int:
    result = _service(ns).classify_details(
        _access(ns),
        ns.memory_id,
        ns.version,
        _details_from_items(ns.field),
        now=ns.now,
    )
    _print({"classification": result})
    return 0 if result is not None else 1


def cmd_append(ns: argparse.Namespace) -> int:
    version = _service(ns).append_details(
        _access(ns),
        ns.memory_id,
        ns.version,
        _details_from_items(ns.field),
        now=ns.now,
    )
    _print({"version": version})
    return 0 if version is not None else 1


def _audit_memory(db: sqlite3.Connection, access: Access, memory_id: str) -> dict[str, Any] | None:
    memory = db.execute(
        "SELECT * FROM memories WHERE id = ?", (memory_id,)
    ).fetchone()
    if memory is None or memory["owner"] != access.owner:
        return None
    fields = [
        {
            "key": row["key"],
            "label": row["label"],
            "value": row["value"],
            "depth": row["depth"],
            "permission": row["permission"],
            "expires": row["expires"],
            "permanent": bool(row["permanent"]),
            "deleted": row["deleted"],
        }
        for row in db.execute(
            "SELECT * FROM fields WHERE memory_id = ? ORDER BY depth, key",
            (memory_id,),
        )
    ]
    attestations = [
        {
            "revision": row["revision"],
            "evidence_hash": row["evidence_hash"],
            "observed": row["observed"],
            "recorded": row["recorded"],
        }
        for row in db.execute(
            """SELECT * FROM attestations
               WHERE memory_id = ?
               ORDER BY revision, recorded, evidence_hash""",
            (memory_id,),
        )
    ]
    membership = [
        int(row["point_id"])
        for row in db.execute(
            "SELECT point_id FROM membership WHERE memory_id = ? ORDER BY point_id",
            (memory_id,),
        )
    ]
    adopted = [
        {
            "point_id": int(row["point_id"]),
            "revision": row["revision"],
            "recorded": row["recorded"],
        }
        for row in db.execute(
            "SELECT * FROM adopted WHERE memory_id = ? ORDER BY point_id, revision",
            (memory_id,),
        )
    ]
    retention = [
        {"stage": row["stage"], "executed": row["executed"]}
        for row in db.execute(
            "SELECT stage, executed FROM retention_jobs WHERE memory_id = ? ORDER BY stage",
            (memory_id,),
        )
    ]
    return {
        "memory": {
            "id": memory["id"],
            "owner": memory["owner"],
            "scope": memory["scope"],
            "scope_ref": memory["scope_ref"],
            "session_project": memory["session_project"],
            "kind": memory["kind"],
            "summary": memory["summary"],
            "permission": memory["permission"],
            "fact_key": memory["fact_key"],
            "canonical_key": memory["canonical_key"],
            "expires": memory["expires"],
            "valid_from": memory["valid_from"],
            "valid_to": memory["valid_to"],
            "started": memory["started"],
            "observed": memory["observed"],
            "permanent": bool(memory["permanent"]),
            "forgotten": bool(memory["forgotten"]),
            "version": memory["version"],
            "revision": memory["revision"],
            "summary_revision": memory["summary_revision"],
            "confirmed_at": memory["confirmed_at"],
            "confirmed_seq": memory["confirmed_seq"],
        },
        "fields": fields,
        "attestations": attestations,
        "membership_point_ids": membership,
        "adopted": adopted,
        "retention_jobs": retention,
    }


def _audit_point(db: sqlite3.Connection, access: Access, point_id: int) -> dict[str, Any] | None:
    point = db.execute("SELECT * FROM points WHERE id = ?", (point_id,)).fetchone()
    if point is None or point["owner"] != access.owner:
        return None
    if (
        point["session"] != access.session
        or point["project"] != (access.project or "")
    ):
        # Still show owner-owned points, but mark location mismatch.
        location_match = False
    else:
        location_match = True
    tombstone = db.execute(
        "SELECT forgotten_at FROM tombstones WHERE source_hash = ?",
        (point["source_hash"],),
    ).fetchone()
    membership = db.execute(
        "SELECT memory_id FROM membership WHERE point_id = ?",
        (point_id,),
    ).fetchone()
    adopted_by = [
        {
            "memory_id": row["memory_id"],
            "revision": row["revision"],
            "recorded": row["recorded"],
        }
        for row in db.execute(
            "SELECT memory_id, revision, recorded FROM adopted WHERE point_id = ?",
            (point_id,),
        )
    ]
    return {
        "point": {
            "id": int(point["id"]),
            "owner": point["owner"],
            "session": point["session"],
            "project": point["project"],
            "source_hash": point["source_hash"],
            "question": point["question"],
            "answer": point["answer"],
            "created": point["created"],
            "hidden": bool(point["hidden"]),
            "location_match": location_match,
        },
        "tombstone": None
        if tombstone is None
        else {"forgotten_at": tombstone["forgotten_at"]},
        "membership_memory_id": None if membership is None else membership["memory_id"],
        "adopted_by": adopted_by,
    }


_CLI_MUTATING_ACTIONS = {
    "record": "record",
    "link": "link",
    "unlink": "unlink",
    "confirm": "confirm",
    "forget": "forget",
    "decay": "decay",
    "attest": "attest",
    "adopt": "adopt",
    "erase-point": "erase_point",
    "append": "append",
    "correct-detail": "correct_detail",
    "correct-summary": "correct_summary",
    "import": "import",
}


def _cli_target_id(ns: argparse.Namespace) -> str:
    for name in ("memory_id", "src_id", "point_id"):
        value = getattr(ns, name, None)
        if value not in (None, ""):
            return str(value)
    return ""


def _cli_audit_detail(ns: argparse.Namespace) -> dict[str, Any]:
    detail: dict[str, Any] = {}
    if getattr(ns, "command", None) == "forget":
        detail["erase_text"] = bool(getattr(ns, "erase_text", False))
    if getattr(ns, "command", None) == "decay":
        detail["dry_run"] = bool(getattr(ns, "dry_run", False))
    if getattr(ns, "command", None) == "import":
        detail["dry_run"] = bool(getattr(ns, "dry_run", False))
    if getattr(ns, "command", None) == "link":
        relation = getattr(ns, "relation", None)
        if isinstance(relation, str) and relation:
            detail["relation"] = relation
    if getattr(ns, "command", None) == "unlink":
        relation = getattr(ns, "relation", None)
        if isinstance(relation, str) and relation:
            detail["relation"] = relation
    if getattr(ns, "command", None) == "confirm":
        detail["fields_only"] = bool(getattr(ns, "fields_only", False))
        detail["include_summary"] = not bool(getattr(ns, "fields_only", False))
    return detail


def _record_cli_audit(ns: argparse.Namespace, code: int) -> None:
    command = getattr(ns, "command", None)
    action = _CLI_MUTATING_ACTIONS.get(str(command) if command is not None else "")
    if action is None:
        return
    db_path = Path(ns.db)
    if not db_path.is_file():
        return
    if getattr(ns, "dry_run", False):
        return
    outcome = "ok" if code == 0 else ("miss" if code == 1 else "error")
    record_surface_event(
        ns.db,
        _access(ns),
        action,
        actor=str(ns.session),
        surface="cli",
        target_id=_cli_target_id(ns),
        outcome=outcome,
        detail=_cli_audit_detail(ns),
        now=ns.now,
    )


def _audit_log(ns: argparse.Namespace) -> AuditLog:
    return AuditLog(ns.db)


def _finite_cli_bound(value: float | None, name: str) -> float | None:
    if value is None:
        return None
    return stamp(value)


def cmd_audit_list(ns: argparse.Namespace) -> int:
    access = _access(ns)
    events = _audit_log(ns).query(
        access,
        action=ns.action,
        surface=ns.surface,
        outcome=ns.outcome,
        since=_finite_cli_bound(ns.since, "since"),
        until=_finite_cli_bound(ns.until, "until"),
        limit=ns.limit,
    )
    _print({
        "owner": access.owner,
        "count": len(events),
        "events": [event.to_dict() for event in events],
    })
    return 0


def cmd_audit_verify(ns: argparse.Namespace) -> int:
    report = _audit_log(ns).verify_chain()
    _print(report.to_dict())
    return 0 if report.ok else 1


def cmd_audit_export(ns: argparse.Namespace) -> int:
    access = _access(ns)
    log = _audit_log(ns)
    since = _finite_cli_bound(ns.since, "since")
    until = _finite_cli_bound(ns.until, "until")
    if ns.json:
        bundle = log.export_bundle(
            access, since=since, until=until, include_verification=True, now=ns.now
        )
        text = json.dumps(bundle, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    else:
        text = log.export_jsonl(
            access, since=since, until=until, include_verification=True, now=ns.now
        )
    if ns.out is None:
        _write_stdout(text)
        return 0
    out_path = Path(ns.out)
    out_path.write_text(text, encoding="utf-8")
    _print({"ok": True, "path": str(out_path), "owner": access.owner})
    return 0


def cmd_audit_dispatch(ns: argparse.Namespace) -> int:
    command = getattr(ns, "audit_cmd", None)
    if command == "list":
        return cmd_audit_list(ns)
    if command == "verify":
        return cmd_audit_verify(ns)
    if command == "export":
        return cmd_audit_export(ns)
    return cmd_audit(ns)


def cmd_audit(ns: argparse.Namespace) -> int:
    """Read-only SQLite audit; does not construct tickets or write.

    This is an operator/raw view: it filters by Access.owner only and does
    not re-check permissions or scope. Hidden point text and forgotten
    rows remain visible here.
    """
    if not ns.memory_id and ns.point_id is None:
        raise ValueError("audit requires --memory-id and/or --point-id")
    access = _access(ns)
    try:
        db = _audit_connect(ns.db)
    except sqlite3.Error as exc:
        print(f"error: cannot open database read-only: {exc}", file=sys.stderr)
        return 2
    try:
        payload: dict[str, Any] = {
            "owner": access.owner,
            "raw_owner_audit": True,
        }
        if ns.memory_id:
            memory = _audit_memory(db, access, ns.memory_id)
            if memory is None:
                _print({"memory": None, "point": None})
                return 1
            payload["memory"] = memory
        if ns.point_id is not None:
            point = _audit_point(db, access, ns.point_id)
            if point is None:
                payload["point"] = None
                _print(payload)
                return 1
            payload["point"] = point
        _print(payload)
        return 0
    finally:
        db.close()


SESSION_HELP = """\
session commands (same MemoryService / ticket map):
  help
  search <query>   # L1 hits: summary may be null
  catalog <memory_id> --version N [--query Q] [--max-depth D]
  open <token> --field key [--field key...]
  read-fields <memory_id> --version N --field key... [--query Q]
  classify <memory_id> --version N --field key=value...
  correct-detail <memory_id> --version N --key K --value V
  correct-summary <memory_id> --version N --summary TEXT [--observed-at T]
      # requires summary permission when set; omit observed_at => preserves observed
  append <memory_id> --version N --field key=value...  # fails at started+75d
  attest <memory_id> --version N --evidence-key K --observed-at T
      # requires summary permission when set
  adopt <memory_id> --version N --point-id N
  audit --memory-id ID | --point-id N   # owner-level RAW read; bypasses --perm/scope
  # one-shot import/export/decay are separate subcommands (not inside session)
  #   decay supports opt-in --only-project / --only-session on the outer CLI
  confirm <memory_id> --version N [--field key] [--fields-only]
      # expired fields are rejected (null version); still-live fields may be pinned
  forget <memory_id> [--erase-text]  # default leaves text; --erase-text needs conversation:erase
  quit / exit
Global flags from the outer invocation (--db/--owner/--session/--project/--perm/--now) apply.
"""


def cmd_session(ns: argparse.Namespace) -> int:
    """Interactive REPL that keeps one MemoryService (and its tickets) alive."""
    svc = _service(ns)
    access = _access(ns)
    last_token: str | None = None
    out = sys.stdout
    err = sys.stderr
    print("layered-memory session  (type 'help' or 'quit')", file=out)
    while True:
        try:
            line = input("lm> ").strip()
        except EOFError:
            print(file=out)
            break
        except KeyboardInterrupt:
            print(file=out)
            break
        if not line:
            continue
        if line in {"quit", "exit"}:
            break
        if line == "help":
            print(SESSION_HELP, end="", file=out)
            continue
        try:
            args = shlex.split(line)
        except ValueError as exc:
            print(f"error: {exc}", file=err)
            continue
        cmd = args[0]
        rest = args[1:]
        try:
            if cmd == "search":
                if not rest:
                    raise ValueError("usage: search <query>")
                result = svc.search(access, rest[0], now=ns.now)
                _print(_search_dict(result))
            elif cmd == "catalog":
                parser = argparse.ArgumentParser(prog="catalog", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--version", required=True, type=int)
                parser.add_argument("--query", default="")
                parser.add_argument("--max-depth", type=int, default=1)
                sub = parser.parse_args(rest)
                result = svc.field_catalog(
                    access, sub.query, sub.memory_id, sub.version,
                    max_depth=sub.max_depth, now=ns.now,
                )
                if result is None:
                    _print({"token": None, "search": None})
                else:
                    search, token = result
                    last_token = token
                    _print({"token": token, "search": _search_dict(search)})
            elif cmd == "open":
                parser = argparse.ArgumentParser(prog="open", add_help=False)
                parser.add_argument("token", nargs="?", default=None)
                parser.add_argument("--field", action="append", required=True)
                sub = parser.parse_args(rest)
                token = sub.token or last_token
                if not token:
                    raise ValueError("usage: open [token] --field key (token defaults to last catalog)")
                values = svc.open_details(access, token, list(sub.field), now=ns.now)
                _print({"values": values})
            elif cmd == "read-fields":
                parser = argparse.ArgumentParser(prog="read-fields", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--version", required=True, type=int)
                parser.add_argument("--field", action="append", required=True)
                parser.add_argument("--query", default="")
                parser.add_argument("--max-depth", type=int, default=1)
                sub = parser.parse_args(rest)
                result = svc.field_catalog(
                    access, sub.query, sub.memory_id, sub.version,
                    max_depth=sub.max_depth, now=ns.now,
                )
                if result is None:
                    _print({"token": None, "values": None})
                else:
                    _search, token = result
                    last_token = token
                    values = svc.open_details(access, token, list(sub.field), now=ns.now)
                    _print({"token": token, "values": values})

            elif cmd in {"correct-detail", "correct_detail"}:
                parser = argparse.ArgumentParser(prog="correct-detail", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--version", required=True, type=int)
                parser.add_argument("--key", required=True)
                parser.add_argument("--value", required=True)
                sub = parser.parse_args(rest)
                version = svc.correct_detail(
                    access, sub.memory_id, sub.version, sub.key, sub.value, now=ns.now
                )
                _print({"version": version})
            elif cmd in {"correct-summary", "correct_summary"}:
                parser = argparse.ArgumentParser(prog="correct-summary", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--version", required=True, type=int)
                parser.add_argument("--summary", required=True)
                parser.add_argument("--observed-at", type=float, default=None)
                sub = parser.parse_args(rest)
                version = svc.correct_summary(
                    access, sub.memory_id, sub.version, sub.summary,
                    observed_at=sub.observed_at, now=ns.now,
                )
                _print(_correct_summary_payload(version, sub.version, sub.observed_at))
            elif cmd == "classify":
                parser = argparse.ArgumentParser(prog="classify", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--version", required=True, type=int)
                parser.add_argument("--field", action="append", required=True)
                sub = parser.parse_args(rest)
                result = svc.classify_details(
                    access, sub.memory_id, sub.version,
                    _details_from_items(sub.field), now=ns.now,
                )
                _print({"classification": result})
            elif cmd == "append":
                parser = argparse.ArgumentParser(prog="append", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--version", required=True, type=int)
                parser.add_argument("--field", action="append", required=True)
                sub = parser.parse_args(rest)
                version = svc.append_details(
                    access, sub.memory_id, sub.version,
                    _details_from_items(sub.field), now=ns.now,
                )
                _print({"version": version})
            elif cmd == "attest":
                parser = argparse.ArgumentParser(prog="attest", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--version", required=True, type=int)
                parser.add_argument("--evidence-key", required=True)
                parser.add_argument("--observed-at", required=True, type=float)
                sub = parser.parse_args(rest)
                ok = svc.attest(
                    access, sub.memory_id, sub.version,
                    evidence_key=sub.evidence_key,
                    observed_at=sub.observed_at,
                    now=ns.now,
                )
                _print({"attested": ok})
            elif cmd == "adopt":
                parser = argparse.ArgumentParser(prog="adopt", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--version", required=True, type=int)
                parser.add_argument("--point-id", required=True, type=int)
                sub = parser.parse_args(rest)
                ok = svc.record_adoption(
                    access, sub.memory_id, sub.version, sub.point_id, now=ns.now
                )
                _print({"adopted": ok})
            elif cmd == "confirm":
                parser = argparse.ArgumentParser(prog="confirm", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--version", required=True, type=int)
                parser.add_argument("--field", action="append", default=[])
                parser.add_argument("--fields-only", action="store_true")
                sub = parser.parse_args(rest)
                version = svc.confirm_memory(
                    access, sub.memory_id, sub.version,
                    include_summary=not sub.fields_only,
                    field_keys=tuple(sub.field),
                    now=ns.now,
                )
                _print({"version": version})
            elif cmd == "forget":
                if not rest:
                    raise ValueError("usage: forget <memory_id> [--erase-text]")
                parser = argparse.ArgumentParser(prog="forget", add_help=False)
                parser.add_argument("memory_id")
                parser.add_argument("--erase-text", action="store_true")
                sub = parser.parse_args(rest)
                ok = svc.forget_memory(
                    access, sub.memory_id, now=ns.now, erase_text=sub.erase_text
                )
                _print({"forgotten": ok, "erase_text": sub.erase_text})
            elif cmd == "audit":
                parser = argparse.ArgumentParser(prog="audit", add_help=False)
                parser.add_argument("--memory-id", default=None)
                parser.add_argument("--point-id", type=int, default=None)
                sub = parser.parse_args(rest)
                # Reuse cmd_audit with a synthetic namespace.
                audit_ns = argparse.Namespace(
                    db=ns.db,
                    owner=ns.owner,
                    session=ns.session,
                    project=ns.project,
                    perm=ns.perm,
                    now=ns.now,
                    memory_id=sub.memory_id,
                    point_id=sub.point_id,
                )
                cmd_audit(audit_ns)
            else:
                print(f"error: unknown command {cmd!r} (try help)", file=err)
        except (ValueError, PermissionError, SystemExit, sqlite3.Error) as exc:
            # argparse uses SystemExit on error when not careful; show message.
            if isinstance(exc, SystemExit):
                print("error: bad session command arguments", file=err)
            else:
                print(f"error: {exc}", file=err)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layered-memory",
        description="Local CLI for the layered memory SQLite service.",
        epilog=(
            "Docs: README.md · docs/PRINCIPLES.md · DESIGN.md · PERMISSIONS.md. "
            "Tickets are process-local; prefer read-fields or session across processes. "
            "Reserved defaults: retention from started; forget leaves text; "
            "run_decay is owner-global; non-WAL; L1 summary may be null."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-V",
        "--package-version",
        action="store_true",
        help=(
            "Print package version (layered-memory.__version__) and exit. "
            "Does not require --db/--owner/--session."
        ),
    )
    parser.add_argument("--db", required=True, type=Path, help="SQLite file path")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--project", default=None)
    parser.add_argument(
        "--perm",
        action="append",
        default=[],
        help=(
            "Permission to grant (repeatable). If any --perm is set, it replaces "
            "the default full operator set."
        ),
    )
    parser.add_argument(
        "--now",
        type=float,
        default=None,
        help=(
            "Optional business timestamp (seconds since epoch). "
            "Must appear before the subcommand."
        ),
    )
    parser.add_argument(
        "--read-only",
        action="store_true",
        help=(
            "Reject mutating staging and watch commands "
            "(propose, executed reviews, watch-add, watch-remove). "
            "Must appear before the subcommand."
        ),
    )

    sub = parser.add_subparsers(dest="command", required=True)

    version_cmd = sub.add_parser(
        "version",
        help="Print package version and exit (does not require --db/--owner/--session).",
    )
    version_cmd.set_defaults(func=cmd_version)

    doctor_cmd = sub.add_parser(
        "doctor",
        help=(
            "Read-only database health report. Does not require --owner/--session. "
            "Never prints memory text, field values, or StudyLedger reflection."
        ),
    )
    doctor_cmd.add_argument("--deep", action="store_true", help="Run PRAGMA integrity_check instead of quick_check")
    doctor_cmd.add_argument("--json", action="store_true", help="Print the machine-readable report")
    doctor_cmd.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failure (non-zero exit)",
    )
    doctor_cmd.set_defaults(func=cmd_doctor)

    snapshot = sub.add_parser(
        "snapshot",
        help=(
            "Create, verify, restore, or diff portable verified snapshot bundles. "
            "Does not require --owner/--session. Manifests never include memory text."
        ),
    )
    snapshot.set_defaults(func=cmd_snapshot_dispatch)

    record = sub.add_parser("record", help="Record a point and optionally consolidate")
    record.add_argument("--question", required=True)
    record.add_argument("--answer", required=True)
    record.add_argument("--source-key", required=True)
    record.add_argument("--summary", default=None, help="If set, also consolidate a memory")
    record.add_argument("--fact-key", default=None)
    record.add_argument("--canonical-key", default=None)
    record.add_argument("--scope", default="user", choices=("user", "project", "session"))
    record.add_argument("--kind", default="fact")
    record.add_argument("--field", action="append", default=[], help="key=value detail")
    record.add_argument("--admission-score", type=float, default=1.0)
    record.set_defaults(func=cmd_record)

    search = sub.add_parser(
        "search",
        help=(
            "Search memories and short-term points. Hit JSON includes level/score; "
            "L1 hits set summary to null (id/score remain). See DESIGN.md."
        ),
    )
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=10)
    search.set_defaults(func=cmd_search)

    link = sub.add_parser(
        "link",
        help="Create or update a typed memory link between two visible memories",
    )
    link.add_argument("--src", dest="src_id", required=True)
    link.add_argument("--dst", dest="dst_id", required=True)
    link.add_argument(
        "--relation",
        required=True,
        choices=("supports", "contradicts", "supersedes", "relates_to", "derived_from"),
    )
    link.add_argument("--weight", type=float, default=1.0)
    link.add_argument("--note", default="")
    link.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    link.set_defaults(func=cmd_link)

    unlink = sub.add_parser("unlink", help="Remove owner-scoped memory links")
    unlink.add_argument("--src", dest="src_id", required=True)
    unlink.add_argument("--dst", dest="dst_id", required=True)
    unlink.add_argument(
        "--relation",
        default=None,
        choices=("supports", "contradicts", "supersedes", "relates_to", "derived_from"),
    )
    unlink.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    unlink.set_defaults(func=cmd_unlink)

    neighbors = sub.add_parser(
        "neighbors",
        help="List currently visible neighbors of a memory",
    )
    neighbors.add_argument("memory_id")
    neighbors.add_argument("--direction", default="both", choices=("out", "in", "both"))
    neighbors.add_argument(
        "--relation",
        default=None,
        choices=("supports", "contradicts", "supersedes", "relates_to", "derived_from"),
    )
    neighbors.add_argument("--limit", type=int, default=20)
    neighbors.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    neighbors.set_defaults(func=cmd_neighbors)

    graph_recall = sub.add_parser(
        "graph-recall",
        help="Search memories and expand a bounded number of visible graph hops",
    )
    graph_recall.add_argument("query")
    graph_recall.add_argument("--limit", type=int, default=10)
    graph_recall.add_argument("--hops", type=int, default=1)
    graph_recall.add_argument("--max-neighbors-per-seed", type=int, default=5)
    graph_recall.add_argument("--decay-factor", type=float, default=0.6)
    graph_recall.add_argument(
        "--relation",
        default=None,
        choices=("supports", "contradicts", "supersedes", "relates_to", "derived_from"),
    )
    graph_recall.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    graph_recall.set_defaults(func=cmd_graph_recall)

    def _add_explain_filters(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--limit", type=int, default=10)
        parser.add_argument("--kind", action="append", default=[], help="Restrict to this kind (repeatable)")
        parser.add_argument("--min-confidence", type=float, default=0.0)
        parser.add_argument(
            "--include-unconfirmed",
            action=argparse.BooleanOptionalAction,
            default=True,
            help="Include unconfirmed memories (default: true)",
        )
        parser.add_argument("--include-graph", action="store_true")
        parser.add_argument("--hops", type=int, default=1)
        parser.add_argument(
            "--exclude-superseded",
            action="store_true",
            help="Drop memories targeted by a visible supersedes edge",
        )
        parser.add_argument("--now", dest="explain_now", type=float, default=None)
        parser.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
        parser.add_argument("--markdown", action="store_true", help="Print Markdown instead of JSON")
        parser.add_argument(
            "--read-only",
            action="store_true",
            help="Accepted for operator scripts; explain commands always open the DB read-only",
        )

    explain_recall_cmd = sub.add_parser(
        "explain-recall",
        help=(
            "Explain Access-scoped recall ranking and score breakdown. "
            "Read-only; never returns field values."
        ),
    )
    explain_recall_cmd.add_argument("--query", required=True)
    _add_explain_filters(explain_recall_cmd)
    explain_recall_cmd.set_defaults(func=cmd_explain_recall)

    why_not_cmd = sub.add_parser(
        "why-not",
        help=(
            "Explain why a memory id was or was not returned for a query. "
            "Read-only; inaccessible ids return not_found_or_inaccessible."
        ),
    )
    why_not_cmd.add_argument("--memory-id", required=True)
    why_not_cmd.add_argument("--query", required=True)
    _add_explain_filters(why_not_cmd)
    why_not_cmd.set_defaults(func=cmd_why_not)

    ground_claim_cmd = sub.add_parser(
        "ground-claim",
        help=(
            "Ground a claim or multi-sentence text against Access-scoped L1 memories. "
            "Read-only; never returns field values."
        ),
    )
    ground_claim_cmd.add_argument("--claim", default=None, help="Single claim to ground")
    ground_claim_cmd.add_argument("--text", default=None, help="Multi-sentence text split into claims")
    ground_claim_cmd.add_argument("--include-unconfirmed", action="store_true")
    ground_claim_cmd.add_argument("--limit", type=int, default=5)
    ground_claim_cmd.add_argument("--now", dest="grounding_now", type=float, default=None)
    ground_claim_cmd.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    ground_claim_cmd.add_argument(
        "--read-only",
        action="store_true",
        help="Accepted for operator scripts; grounding always opens the DB read-only",
    )
    ground_claim_cmd.set_defaults(func=cmd_ground_claim)

    provenance_cmd = sub.add_parser(
        "provenance",
        help=(
            "Show L1-safe provenance for one memory id. "
            "Read-only; inaccessible ids return found=false."
        ),
    )
    provenance_cmd.add_argument("memory_id", nargs="?", default=None)
    provenance_cmd.add_argument("--id", dest="memory_id_flag", default=None)
    provenance_cmd.add_argument("--now", dest="grounding_now", type=float, default=None)
    provenance_cmd.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    provenance_cmd.add_argument(
        "--read-only",
        action="store_true",
        help="Accepted for operator scripts; provenance always opens the DB read-only",
    )
    provenance_cmd.set_defaults(func=cmd_provenance)

    pack = sub.add_parser(
        "pack",
        help=(
            "Pack visible L1 summaries into a token-budgeted prompt. "
            "Read-only; never returns field values. Without --json, prints rendered text."
        ),
    )
    pack.add_argument("--query", default="", help="Search query; empty packs recent visible memories")
    pack.add_argument("--budget-tokens", type=int, default=800)
    pack.add_argument("--format", default="markdown", choices=("markdown", "xml", "json"))
    pack.add_argument("--include-graph", action="store_true")
    pack.add_argument("--max-hops", type=int, default=1)
    pack.add_argument(
        "--no-suppress-superseded",
        action="store_true",
        help="Keep candidates even when a visible supersedes edge points at them",
    )
    pack.add_argument("--limit", type=int, default=50)
    pack.add_argument("--json", action="store_true", help="Print PackedContext.to_dict() JSON")
    pack.set_defaults(func=cmd_pack)

    def _add_federation_flags(parser: argparse.ArgumentParser, *, pack_mode: bool) -> None:
        parser.add_argument(
            "--source",
            action="append",
            default=[],
            help="Secondary source as alias=path or alias=path:weight (repeatable)",
        )
        parser.add_argument("--query", required=True)
        parser.add_argument(
            "--include-primary",
            action=argparse.BooleanOptionalAction,
            default=True,
            help="Include the bound --db as alias primary (default: true)",
        )
        parser.add_argument("--limit", type=int, default=10)
        parser.add_argument("--fusion", default="rrf", choices=("rrf", "weighted"))
        parser.add_argument("--no-dedup", action="store_true")
        parser.add_argument("--strict", action="store_true")
        parser.add_argument("--now", dest="federation_now", type=float, default=None)
        parser.add_argument(
            "--read-only",
            action="store_true",
            help="Accepted for operator scripts; federation always opens every DB read-only",
        )
        if pack_mode:
            parser.add_argument("--budget-tokens", type=int, default=800)
            parser.add_argument("--format", default="markdown", choices=("markdown", "xml", "json"))
            parser.add_argument("--json", action="store_true", help="Print federated pack JSON")
        else:
            parser.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
            parser.add_argument("--markdown", action="store_true", help="Print Markdown instead of JSON")

    federated_recall_cmd = sub.add_parser(
        "federated-recall",
        help=(
            "Recall L1 summaries across the primary DB and read-only secondary sources. "
            "Never returns field values or writes any database."
        ),
    )
    _add_federation_flags(federated_recall_cmd, pack_mode=False)
    federated_recall_cmd.set_defaults(func=cmd_federated_recall)

    federated_pack_cmd = sub.add_parser(
        "federated-pack",
        help=(
            "Pack federated L1 summaries under a token budget with source attribution. "
            "Read-only; never returns field values."
        ),
    )
    _add_federation_flags(federated_pack_cmd, pack_mode=True)
    federated_pack_cmd.set_defaults(func=cmd_federated_pack)

    consolidate = sub.add_parser(
        "consolidate",
        help=(
            "Plan or apply deterministic duplicate clustering and conflict detection. "
            "Apply defaults to dry-run unless --execute is passed."
        ),
    )
    consolidate_sub = consolidate.add_subparsers(dest="consolidate_cmd", required=True)
    consolidate_plan = consolidate_sub.add_parser(
        "plan",
        help="Read-only consolidation plan: duplicate clusters, conflicts, and recommended actions",
    )
    consolidate_plan.add_argument("--threshold", type=float, default=0.75)
    consolidate_plan.add_argument("--limit", type=int, default=50)
    consolidate_plan.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    consolidate_plan.set_defaults(func=cmd_consolidate_dispatch)

    consolidate_apply = consolidate_sub.add_parser(
        "apply",
        help="Preview consolidation actions, or apply them when --execute is set",
    )
    consolidate_apply.add_argument("--threshold", type=float, default=0.75)
    consolidate_apply.add_argument("--limit", type=int, default=50)
    consolidate_apply.add_argument(
        "--execute",
        action="store_true",
        help="Apply supersedes links (and optional forgets). Default is dry-run.",
    )
    consolidate_apply.add_argument(
        "--no-link",
        action="store_true",
        help="Do not create supersedes edges",
    )
    consolidate_apply.add_argument(
        "--forget-duplicates",
        action="store_true",
        help="Forget duplicate losers after optional supersedes links",
    )
    consolidate_apply.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    consolidate_apply.set_defaults(func=cmd_consolidate_dispatch)
    consolidate.set_defaults(func=cmd_consolidate_dispatch, consolidate_cmd=None)

    ingest = sub.add_parser(
        "ingest",
        help=(
            "Parse Markdown or JSONL into memories. Defaults to dry-run unless "
            "--execute is passed. Re-running the same input is idempotent."
        ),
    )
    ingest.add_argument("--input", required=True, help="Input file path, or - for stdin")
    ingest.add_argument("--format", default="markdown", choices=("markdown", "jsonl"))
    ingest.add_argument("--scope", default=None, choices=("user", "project", "session"))
    ingest.add_argument("--project", dest="ingest_project", default=None)
    ingest.add_argument("--session", dest="ingest_session", default=None)
    ingest.add_argument(
        "--execute",
        action="store_true",
        help="Write admitted memories. Default is dry-run with zero DB writes.",
    )
    ingest.add_argument("--now", dest="ingest_now", type=float, default=None)
    ingest.add_argument("--json", action="store_true", help="Print IngestResult JSON")
    ingest.set_defaults(func=cmd_ingest)

    export_md = sub.add_parser(
        "export-md",
        help=(
            "Export Access-visible L1 summaries as deterministic Markdown. "
            "Read-only; prints to stdout unless --output is set."
        ),
    )
    export_md.add_argument("--project", dest="ingest_project", default=None)
    export_md.add_argument("--session", dest="ingest_session", default=None)
    export_md.add_argument("--limit", type=int, default=200)
    export_md.add_argument("--now", dest="ingest_now", type=float, default=None)
    export_md.add_argument("--output", default=None, help="Write Markdown to this path")
    export_md.set_defaults(func=cmd_export_md)

    timeline = sub.add_parser(
        "timeline",
        help=(
            "Group Access-visible memories into deterministic UTC day or ISO week buckets. "
            "Read-only; never returns field values."
        ),
    )
    timeline.add_argument("--since", type=float, default=None)
    timeline.add_argument("--until", type=float, default=None)
    timeline.add_argument("--bucket", default="day", choices=("day", "week"))
    timeline.add_argument("--limit", type=int, default=200)
    timeline.add_argument("--now", dest="timeline_now", type=float, default=None)
    timeline.add_argument("--json", action="store_true", help="Print TimelineResult JSON (CLI default)")
    timeline.set_defaults(func=cmd_timeline)

    digest = sub.add_parser(
        "digest",
        help=(
            "Build a deterministic Access-scoped session digest and decay forecast. "
            "Read-only; without --json, prints Markdown."
        ),
    )
    digest.add_argument("--since", type=float, default=None)
    digest.add_argument("--until", type=float, default=None)
    digest.add_argument("--expiring-days", type=int, default=7)
    digest.add_argument("--now", dest="timeline_now", type=float, default=None)
    digest.add_argument("--json", action="store_true", help="Print DigestResult JSON")
    digest.set_defaults(func=cmd_digest)

    policy = sub.add_parser(
        "policy",
        help=(
            "Evaluate declarative retention quotas and scan text for leaked secrets. "
            "Read-only; findings never echo raw secret values."
        ),
    )
    policy_sub = policy.add_subparsers(dest="policy_cmd", required=True)
    policy_check = policy_sub.add_parser(
        "check",
        help=(
            "Evaluate Access-visible memories against a declarative policy. "
            "Read-only; never prints L2 field values or raw secrets."
        ),
    )
    policy_check.add_argument("--policy-file", default=None, help="JSON policy file path")
    policy_check.add_argument(
        "--fail-on",
        default="error",
        choices=("error", "warning"),
        help="Exit non-zero when violations match this severity (default: error)",
    )
    policy_check.add_argument("--now", dest="policy_now", type=float, default=None)
    policy_check.add_argument("--json", action="store_true", help="Print PolicyReport JSON")
    policy_check.set_defaults(func=cmd_policy_dispatch)

    policy_scan = policy_sub.add_parser(
        "scan",
        help="Pre-flight secret scanner and redactor. Findings never include raw secrets.",
    )
    policy_scan.add_argument("--text", default=None, help="Inline text to scan")
    policy_scan.add_argument("--input", default=None, help="Input file path, or - for stdin")
    policy_scan.add_argument("--redact", action="store_true", help="Print redacted text")
    policy_scan.add_argument("--json", action="store_true", help="Print findings and redacted_text JSON")
    policy_scan.set_defaults(func=cmd_policy_dispatch)
    policy.set_defaults(func=cmd_policy_dispatch, policy_cmd=None)

    handoff = sub.add_parser(
        "handoff",
        help=(
            "Export, verify, or import a verified Access-scoped L1 handoff packet. "
            "Import defaults to dry-run unless --execute is passed."
        ),
    )
    handoff_sub = handoff.add_subparsers(dest="handoff_cmd", required=True)
    handoff_export = handoff_sub.add_parser(
        "export",
        help="Export a read-only, secret-redacted L1 handoff packet.",
    )
    handoff_export.add_argument("--query", default="", help="Optional retrieval query")
    handoff_export.add_argument(
        "--scope",
        dest="scopes",
        action="append",
        default=None,
        choices=("user", "project", "session"),
        help="Restrict export to this scope (repeatable)",
    )
    handoff_export.add_argument(
        "--budget-tokens", type=int, default=DEFAULT_BUDGET_TOKENS
    )
    handoff_export.add_argument("--title", default=None)
    handoff_export.add_argument(
        "--output", default=None, help="Write packet JSON to this path, or - for stdout"
    )
    handoff_export.add_argument("--project", dest="handoff_project", default=None)
    handoff_export.add_argument("--session", dest="handoff_session", default=None)
    handoff_export.add_argument("--now", dest="handoff_now", type=float, default=None)
    handoff_export.add_argument("--json", action="store_true", help="Print packet JSON")
    handoff_export.set_defaults(func=cmd_handoff_dispatch)

    handoff_verify = handoff_sub.add_parser(
        "verify",
        help="Verify a handoff packet without importing. Non-zero exit if invalid.",
    )
    handoff_verify.add_argument("--input", required=True, help="Input file path, or - for stdin")
    handoff_verify.add_argument("--json", action="store_true", help="Print verification JSON")
    handoff_verify.set_defaults(func=cmd_handoff_dispatch)

    handoff_import = handoff_sub.add_parser(
        "import",
        help="Verify and preview or import a handoff packet. Default is dry-run.",
    )
    handoff_import.add_argument("--input", required=True, help="Input file path, or - for stdin")
    handoff_import.add_argument("--scope", default=None, choices=("user", "project", "session"))
    handoff_import.add_argument("--project", dest="handoff_project", default=None)
    handoff_import.add_argument("--session", dest="handoff_session", default=None)
    handoff_import.add_argument(
        "--execute",
        action="store_true",
        help="Write imported memories. Default is dry-run with zero DB writes.",
    )
    handoff_import.add_argument("--now", dest="handoff_now", type=float, default=None)
    handoff_import.add_argument("--json", action="store_true", help="Print import JSON")
    handoff_import.set_defaults(func=cmd_handoff_dispatch)
    handoff.set_defaults(func=cmd_handoff_dispatch, handoff_cmd=None)

    export_sync = sub.add_parser(
        "export-sync",
        help=(
            "Export an Access-scoped offline sync bundle of live L1 memories. "
            "Read-only; writes JSON to --out or stdout."
        ),
    )
    export_sync.add_argument(
        "--out",
        default=None,
        help="Write the JSON bundle to this path (default: stdout)",
    )
    export_sync.add_argument(
        "--since",
        type=float,
        default=None,
        help="Only export memories whose started timestamp is >= this value",
    )
    export_sync.add_argument(
        "--limit",
        type=int,
        default=SYNC_DEFAULT_LIMIT,
        help="Maximum number of memories to export (1-500)",
    )
    export_sync.set_defaults(func=cmd_export_sync)

    import_sync = sub.add_parser(
        "import-sync",
        help=(
            "Preview or apply an offline sync bundle. Default is dry-run preview; "
            "pass --apply to write. Never overwrites a confirmed local memory."
        ),
    )
    import_sync.add_argument(
        "--input",
        required=True,
        help="Input JSON bundle path, or - for stdin",
    )
    import_sync.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Preview the import without writing (default)",
    )
    import_sync.add_argument(
        "--apply",
        action="store_true",
        help="Apply the bundle after verification",
    )
    import_sync.add_argument(
        "--conflict-policy",
        default="skip",
        choices=("skip", "keep_local", "record_as_point"),
        help="How to handle key/topic conflicts (default: skip)",
    )
    import_sync.set_defaults(func=cmd_import_sync)

    propose = sub.add_parser(
        "propose",
        help=(
            "Stage a guarded memory change-set proposal. "
            "Does not mutate live memory until review --execute."
        ),
    )
    propose.add_argument(
        "--action",
        required=True,
        choices=("create", "correct_summary", "forget", "link"),
    )
    propose.add_argument("--payload", default=None, help="JSON object with action payload fields")
    propose.add_argument("--kind", default=None)
    propose.add_argument("--summary", default=None)
    propose.add_argument("--scope", default=None, choices=("user", "project", "session"))
    propose.add_argument("--confidence", type=float, default=None)
    propose.add_argument("--ttl", type=float, default=None)
    propose.add_argument("--expires-at", dest="expires_at", type=float, default=None)
    propose.add_argument("--confirmed", action="store_true")
    propose.add_argument("--fact-key", dest="fact_key", default=None)
    propose.add_argument("--memory-id", dest="memory_id", default=None)
    propose.add_argument("--new-summary", dest="new_summary", default=None)
    propose.add_argument("--source-id", dest="source_id", default=None)
    propose.add_argument("--target-id", dest="target_id", default=None)
    propose.add_argument("--relation", default=None)
    propose.add_argument("--note", default=None)
    propose.add_argument("--weight", type=float, default=None)
    propose.add_argument("--proposer", default="")
    propose.add_argument("--source-ref", dest="source_ref", default="")
    propose.add_argument("--rationale", default="")
    propose.add_argument("--now", dest="staging_now", type=float, default=None)
    propose.add_argument("--json", action="store_true", help="Print proposal JSON (CLI default)")
    propose.add_argument("--read-only", dest="staging_read_only", action="store_true")
    propose.set_defaults(func=cmd_propose)

    proposals = sub.add_parser(
        "proposals",
        help="List or show staged proposals. Read-only; missing table returns an empty list.",
    )
    proposals.add_argument("--proposal-id", dest="proposal_id", default=None)
    proposals.add_argument(
        "--status",
        default=None,
        choices=("pending", "approved", "rejected"),
    )
    proposals.add_argument("--limit", type=int, default=100)
    proposals.add_argument("--preview", action="store_true")
    proposals.add_argument("--now", dest="staging_now", type=float, default=None)
    proposals.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    proposals.add_argument("--read-only", dest="staging_read_only", action="store_true")
    proposals.set_defaults(func=cmd_proposals)

    review = sub.add_parser(
        "review-proposal",
        help=(
            "Approve or reject staged proposals. Defaults to dry-run unless --execute."
        ),
    )
    review.add_argument("--proposal-id", dest="proposal_id", default=None)
    review.add_argument(
        "--proposal-ids",
        dest="proposal_ids",
        default=None,
        help="Comma-separated proposal ids for batch review",
    )
    review.add_argument("--decision", required=True, choices=("approve", "reject"))
    review.add_argument(
        "--execute",
        action="store_true",
        help="Apply the review. Default is dry-run with zero live-memory writes.",
    )
    review.add_argument("--allow-secrets", dest="allow_secrets", action="store_true")
    review.add_argument("--note", default="")
    review.add_argument("--now", dest="staging_now", type=float, default=None)
    review.add_argument("--json", action="store_true", help="Print review JSON (CLI default)")
    review.add_argument("--read-only", dest="staging_read_only", action="store_true")
    review.set_defaults(func=cmd_review_proposal)

    watch_add = sub.add_parser(
        "watch-add",
        help=(
            "Add or upsert a named memory watch. Idempotent by "
            "(owner, project, session, name); re-adding returns updated=true."
        ),
    )
    watch_add.add_argument("--name", required=True)
    watch_add.add_argument(
        "--rule-type",
        dest="rule_type",
        required=True,
        choices=(
            "query_match",
            "expiring_soon",
            "unconfirmed_ratio",
            "pending_proposals",
            "secret_hygiene",
        ),
    )
    watch_add.add_argument("--params", default=None, help="JSON object with rule parameters")
    watch_add.add_argument("--query", default=None)
    watch_add.add_argument("--kind", default=None)
    watch_add.add_argument("--min-hits", dest="min_hits", type=int, default=None)
    watch_add.add_argument("--min-confidence", dest="min_confidence", type=float, default=None)
    watch_add.add_argument("--within-seconds", dest="within_seconds", type=float, default=None)
    watch_add.add_argument("--min-count", dest="min_count", type=int, default=None)
    watch_add.add_argument("--max-ratio", dest="max_ratio", type=float, default=None)
    watch_add.add_argument(
        "--severity",
        default="warning",
        choices=("info", "warning", "critical"),
    )
    watch_add.add_argument("--disabled", action="store_true")
    watch_add.add_argument("--now", dest="watch_now", type=float, default=None)
    watch_add.add_argument("--json", action="store_true", help="Print watch JSON (CLI default)")
    watch_add.add_argument("--read-only", dest="watch_read_only", action="store_true")
    watch_add.set_defaults(func=cmd_watch_add)

    watch_list = sub.add_parser(
        "watch-list",
        help="List Access-scoped watches. Read-only; missing table returns an empty list.",
    )
    watch_list.add_argument("--enabled-only", dest="enabled_only", action="store_true")
    watch_list.add_argument("--now", dest="watch_now", type=float, default=None)
    watch_list.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    watch_list.add_argument("--read-only", dest="watch_read_only", action="store_true")
    watch_list.set_defaults(func=cmd_watch_list)

    watch_remove = sub.add_parser(
        "watch-remove",
        help="Remove a scoped watch by --watch-id or --name. Missing ids return deleted=false.",
    )
    watch_remove.add_argument("--watch-id", dest="watch_id", default=None)
    watch_remove.add_argument("--name", default=None)
    watch_remove.add_argument("--now", dest="watch_now", type=float, default=None)
    watch_remove.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    watch_remove.add_argument("--read-only", dest="watch_read_only", action="store_true")
    watch_remove.set_defaults(func=cmd_watch_remove)

    watch_check = sub.add_parser(
        "watch-check",
        help="Evaluate enabled watches in the caller scope. Strictly read-only.",
    )
    watch_check.add_argument("--now", dest="watch_now", type=float, default=None)
    watch_check.add_argument("--only-triggered", dest="only_triggered", action="store_true")
    watch_check.add_argument("--rules", default=None, help="Optional JSON array of ad-hoc rules")
    watch_check.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    watch_check.add_argument("--markdown", action="store_true", help="Print Markdown instead of JSON")
    watch_check.add_argument("--read-only", dest="watch_read_only", action="store_true")
    watch_check.set_defaults(func=cmd_watch_check)

    confirm = sub.add_parser(
        "confirm",
        help=(
            "Pin a summary and/or fields. Expired or missing fields yield "
            "null version (expired fields are not pinable)"
        ),
    )
    confirm.add_argument("memory_id")
    confirm.add_argument("--version", required=True, type=int)
    confirm.add_argument("--field", action="append", default=[])
    confirm.add_argument(
        "--fields-only",
        action="store_true",
        help="Do not pin the summary",
    )
    confirm.set_defaults(func=cmd_confirm)

    pread = sub.add_parser("permanent-read", help="Read pinned field values")
    pread.add_argument("memory_id")
    pread.add_argument("--version", required=True, type=int)
    pread.add_argument("--field", action="append", required=True)
    pread.set_defaults(func=cmd_permanent_read)

    forget = sub.add_parser(
        "forget",
        help=(
            "Hide+tombstone related points in scope; by default does NOT erase "
            "question/answer text (pass --erase-text to scrub, needs conversation:erase; "
            "or use erase-point)"
        ),
    )
    forget.add_argument("memory_id")
    forget.add_argument(
        "--erase-text",
        action="store_true",
        help="Also clear question/answer on membership/adopted points (needs conversation:erase)",
    )
    forget.set_defaults(func=cmd_forget)

    decay = sub.add_parser(
        "decay",
        help=(
            "Run retention stages for ALL projects/sessions of --owner by default "
            "(opt-in --only-project/--only-session filters; needs memory:decay_owner)"
        ),
    )
    decay.add_argument(
        "--only-project",
        default=None,
        help="Opt-in: only project/session-scoped memories in this project (excludes user scope)",
    )
    decay.add_argument(
        "--only-session",
        default=None,
        help="Opt-in: only this session (requires --only-project)",
    )
    decay_mode = decay.add_mutually_exclusive_group()
    decay_mode.add_argument(
        "--dry-run", action="store_true",
        help="Preview actions without writing, returning a plan_id and the time used",
    )
    decay_mode.add_argument(
        "--expect-plan", metavar="PLAN_ID",
        help="Apply only if the plan is unchanged. Repeat the preview's --now and scope filters.",
    )
    decay.set_defaults(func=cmd_decay)

    catalog = sub.add_parser(
        "catalog",
        help=(
            "Issue a 5s in-process ticket for non-permanent fields "
            "(monotonic clock; expired tickets are evicted on lookup)"
        ),
    )
    catalog.add_argument("memory_id")
    catalog.add_argument("--version", required=True, type=int)
    catalog.add_argument("--query", default="", help="Query for the locked search snapshot")
    catalog.add_argument("--max-depth", type=int, default=1)
    catalog.set_defaults(func=cmd_catalog)

    open_details = sub.add_parser(
        "open-details",
        help="Redeem a catalog ticket in THIS process only; one-shot shells should use read-fields or session",
    )
    open_details.add_argument(
        "--token",
        required=True,
        help="Ticket string; prefer --token=VALUE so a leading '-' is not parsed as an option",
    )
    open_details.add_argument("--field", action="append", required=True)
    open_details.set_defaults(func=cmd_open_details)

    read_fields = sub.add_parser(
        "read-fields",
        help="Issue a ticket and read non-permanent fields in one process",
    )
    read_fields.add_argument("memory_id")
    read_fields.add_argument("--version", required=True, type=int)
    read_fields.add_argument("--field", action="append", required=True)
    read_fields.add_argument("--query", default="")
    read_fields.add_argument("--max-depth", type=int, default=1)
    read_fields.set_defaults(func=cmd_read_fields)

    attest = sub.add_parser(
        "attest",
        help=(
            "Attach evidence to the current summary_revision "
            "(requires holding the summary permission when one is set)"
        ),
    )
    attest.add_argument("memory_id")
    attest.add_argument("--version", required=True, type=int)
    attest.add_argument("--evidence-key", required=True)
    attest.add_argument(
        "--observed-at",
        required=True,
        type=float,
        help="Observation time (must not be in the future relative to --now)",
    )
    attest.set_defaults(func=cmd_attest)

    adopt = sub.add_parser(
        "adopt",
        help="Adopt a visible point onto a live memory revision",
    )
    adopt.add_argument("memory_id")
    adopt.add_argument("--version", required=True, type=int)
    adopt.add_argument("--point-id", required=True, type=int)
    adopt.set_defaults(func=cmd_adopt)

    erase = sub.add_parser(
        "erase-point",
        help="Erase point text, hide it, and tombstone the source_hash",
    )
    erase.add_argument("point_id", type=int)
    erase.set_defaults(func=cmd_erase_point)

    classify = sub.add_parser(
        "classify",
        help="Classify proposed details against a live memory (needs memory:manage_fields)",
    )
    classify.add_argument("memory_id")
    classify.add_argument("--version", required=True, type=int)
    classify.add_argument("--field", action="append", required=True, help="key=value")
    classify.set_defaults(func=cmd_classify)

    append = sub.add_parser(
        "append",
        help=(
            "Append new detail keys (needs memory:manage_fields). "
            "Returns null version when now >= started+75d even if search still finds the summary "
            "(summary search may continue until ~90d)."
        ),
    )
    append.add_argument("memory_id")
    append.add_argument("--version", required=True, type=int)
    append.add_argument("--field", action="append", required=True, help="key=value")
    append.set_defaults(func=cmd_append)

    audit = sub.add_parser(
        "audit",
        help=(
            "Owner-level raw read-only audit (bypasses perm/scope; filters by --owner only). "
            "Subcommands list/verify/export read the tamper-evident companion log."
        ),
    )
    audit.add_argument("--memory-id", default=None)
    audit.add_argument("--point-id", type=int, default=None)
    audit_sub = audit.add_subparsers(dest="audit_cmd")

    def _add_audit_window(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--since", type=float, default=None, help="Inclusive lower timestamp bound")
        parser.add_argument("--until", type=float, default=None, help="Inclusive upper timestamp bound")
        parser.add_argument("--json", action="store_true", help="Print JSON (CLI default)")

    audit_list = audit_sub.add_parser("list", help="List owner-scoped tamper-evident audit events")
    audit_list.add_argument("--action", default=None)
    audit_list.add_argument("--surface", default=None)
    audit_list.add_argument("--outcome", default=None)
    audit_list.add_argument("--limit", type=int, default=100)
    _add_audit_window(audit_list)
    audit_list.set_defaults(func=cmd_audit_dispatch)

    audit_verify = audit_sub.add_parser("verify", help="Verify the append-only audit hash chain")
    audit_verify.add_argument("--json", action="store_true", help="Print JSON (CLI default)")
    audit_verify.set_defaults(func=cmd_audit_dispatch)

    audit_export = audit_sub.add_parser(
        "export",
        help="Export owner-scoped audit events as JSONL (or a JSON bundle with --json)",
    )
    audit_export.add_argument("--out", default=None, help="Write export to this path instead of stdout")
    _add_audit_window(audit_export)
    audit_export.set_defaults(func=cmd_audit_dispatch)

    audit.set_defaults(func=cmd_audit_dispatch, audit_cmd=None)

    session = sub.add_parser(
        "session",
        help="Interactive REPL keeping one MemoryService (tickets stay valid)",
    )
    session.set_defaults(func=cmd_session)

    correct_detail = sub.add_parser(
        "correct-detail",
        help=(
            "Rewrite one field value (memory:write+manage_fields; permanent "
            "fields also need memory:confirm)"
        ),
    )
    correct_detail.add_argument("memory_id")
    correct_detail.add_argument("--version", required=True, type=int)
    correct_detail.add_argument("--key", required=True)
    correct_detail.add_argument("--value", required=True)
    correct_detail.set_defaults(func=cmd_correct_detail)

    correct_summary = sub.add_parser(
        "correct-summary",
        help=(
            "Rewrite summary text. Requires the summary permission when set; "
            "omitting --observed-at preserves existing observed "
            "(pass --observed-at to replace it)"
        ),
    )
    correct_summary.add_argument("memory_id")
    correct_summary.add_argument("--version", required=True, type=int)
    correct_summary.add_argument("--summary", required=True)
    correct_summary.add_argument(
        "--observed-at",
        type=float,
        default=None,
        help=(
            "Optional. If omitted, existing observed is preserved. "
            "Pass a timestamp to replace it. A no-op leaves observed unchanged."
        ),
    )
    correct_summary.set_defaults(func=cmd_correct_summary)

    export = sub.add_parser(
        "export",
        help=(
            "Export memories as JSONL via public APIs (get_memory by-id + search + "
            "permanent catalog); --all-owner discovers ids via raw-audit; "
            "not_visible_via_public_api only when not summary-live and no permanent fields"
        ),
    )
    export.add_argument("--memory-id", action="append", default=[])
    export.add_argument("--query", default=None)
    export.add_argument(
        "--all-owner",
        action="store_true",
        help="Discover non-forgotten memory ids for --owner via raw-audit, then export via API",
    )
    export.add_argument(
        "--field",
        action="append",
        default=[],
        help="Non-permanent field key to open via catalog ticket (repeatable)",
    )
    export.add_argument(
        "--summaries-only",
        action="store_true",
        help="Do not read field details",
    )
    export.add_argument(
        "--output", "-o",
        type=Path,
        default=None,
        help="Write JSONL to this path (default: print one JSON object per memory)",
    )
    export.set_defaults(func=cmd_export)

    import_cmd = sub.add_parser(
        "import",
        help=(
            "Replay a JSONL batch of public-API ops "
            "(record, confirm, append, classify, attest, adopt, "
            "correct_summary, correct_detail, forget, erase_point, search)"
        ),
    )
    import_cmd.add_argument("file", type=Path, help="JSONL file of op objects")
    import_cmd.add_argument(
        "--continue-on-error",
        action="store_true",
        help="Keep going after a bad row (default: stop)",
    )
    import_cmd.add_argument(
        "--atomic", action="store_true",
        help="Commit all rows together, rolling back on errors, rejected operations or version misses",
    )
    import_cmd.add_argument(
        "--dry-run", action="store_true",
        help="Simulate atomic import on a temporary snapshot without changing the target database",
    )
    import_cmd.set_defaults(func=cmd_import)

    return parser


def cmd_version(_ns: argparse.Namespace | None = None) -> int:
    _print_package_version()
    return 0


def cmd_doctor(ns: argparse.Namespace) -> int:
    report = run_doctor(
        ns.db,
        deep=bool(getattr(ns, "deep", False)),
        now=ns.now,
        owner=getattr(ns, "owner", None) or None,
        session=getattr(ns, "session", None) or None,
        project=getattr(ns, "project", None),
    )
    if getattr(ns, "json", False):
        _write_stdout(report_json(report) + "\n")
    else:
        _write_stdout(format_doctor_text(report))
    return doctor_exit_code(report, strict=bool(getattr(ns, "strict", False)))


def build_doctor_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layered-memory doctor",
        description=(
            "Read-only SQLite health diagnostics. Reports structural metadata, "
            "sizes, and privacy-safe counts only."
        ),
    )
    parser.add_argument("--db", required=True, type=Path, help="SQLite file path")
    parser.add_argument("--owner", default=None, help="Optional owner scope for backlog counts")
    parser.add_argument("--session", default=None, help="Optional session used only for decay preview Access")
    parser.add_argument("--project", default=None, help="Optional project used only for decay preview Access")
    parser.add_argument("--now", type=float, default=None, help="Optional business timestamp")
    parser.add_argument("--deep", action="store_true", help="Run PRAGMA integrity_check instead of quick_check")
    parser.add_argument("--json", action="store_true", help="Print the machine-readable report")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failure (non-zero exit)",
    )
    return parser


def _split_doctor_argv(argv: list[str]) -> tuple[list[str], list[str]] | None:
    """Return (parent_prefix, doctor_args) when the subcommand is doctor."""
    i = 0
    n = len(argv)
    prefix: list[str] = []
    while i < n:
        token = argv[i]
        if token == "--":
            if i + 1 < n and argv[i + 1] == "doctor":
                return prefix, argv[i + 2 :]
            return None
        if token == "doctor":
            return prefix, argv[i + 1 :]
        if token.startswith("-"):
            name, eq, _val = token.partition("=")
            if name in {"-h", "--help", "-V", "--package-version"}:
                return None
            if name in _PARENT_VALUE_FLAGS:
                prefix.append(token)
                if not eq:
                    if i + 1 >= n:
                        return None
                    prefix.append(argv[i + 1])
                    i += 2
                    continue
                i += 1
                continue
            return None
        return None
    return None


def _print_snapshot_payload(payload: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        _write_stdout(json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n")
        return
    for key, value in payload.items():
        if isinstance(value, (dict, list)):
            _write_stdout(f"{key}: {json.dumps(value, ensure_ascii=False, allow_nan=False)}\n")
        else:
            _write_stdout(f"{key}: {value}\n")


def _snapshot_access(ns: argparse.Namespace) -> Access | None:
    owner = getattr(ns, "owner", None)
    session = getattr(ns, "session", None)
    if not owner or not session:
        return None
    return Access(str(owner), str(session), getattr(ns, "project", None), frozenset(DEFAULT_PERMS))


def _record_snapshot_audit(
    ns: argparse.Namespace,
    db_path: str | Path,
    action: str,
    *,
    outcome: str,
    target_id: str = "",
) -> None:
    access = _snapshot_access(ns)
    if access is None:
        return
    path = Path(db_path)
    if not path.is_file():
        return
    record_surface_event(
        path,
        access,
        action,
        actor=str(access.session),
        surface="cli",
        target_id=target_id,
        outcome=outcome,
        now=getattr(ns, "now", None),
    )


def cmd_snapshot_create(ns: argparse.Namespace) -> int:
    try:
        manifest = create_snapshot(
            ns.db,
            ns.out,
            label=getattr(ns, "label", "") or "",
            include_doctor=True,
            now=ns.now,
        )
    except (SnapshotError, ValueError, OSError, sqlite3.Error):
        _record_snapshot_audit(ns, ns.db, "snapshot_create", outcome="error")
        raise
    _record_snapshot_audit(
        ns,
        ns.db,
        "snapshot_create",
        outcome="ok",
        target_id=Path(ns.out).name,
    )
    payload = {"ok": True, "path": str(Path(ns.out)), "manifest": manifest.to_dict()}
    _print_snapshot_payload(payload, as_json=bool(getattr(ns, "json", False)))
    return 0


def cmd_snapshot_verify(ns: argparse.Namespace) -> int:
    result = verify_snapshot(ns.bundle)
    payload = result.to_dict()
    _print_snapshot_payload(payload, as_json=bool(getattr(ns, "json", False)))
    return 0 if result.ok else 1


def cmd_snapshot_restore(ns: argparse.Namespace) -> int:
    try:
        result = restore_snapshot(
            ns.bundle,
            ns.db,
            overwrite=bool(getattr(ns, "overwrite", False)),
            backup_existing=not bool(getattr(ns, "no_backup", False)),
            now=ns.now,
        )
    except (SnapshotError, ValueError, OSError, sqlite3.Error):
        if Path(ns.db).is_file():
            _record_snapshot_audit(ns, ns.db, "snapshot_restore", outcome="error")
        raise
    _record_snapshot_audit(
        ns,
        ns.db,
        "snapshot_restore",
        outcome="ok",
        target_id=Path(ns.bundle).name,
    )
    payload = result.to_dict()
    _print_snapshot_payload(payload, as_json=bool(getattr(ns, "json", False)))
    return 0


def cmd_snapshot_diff(ns: argparse.Namespace) -> int:
    result = diff_snapshots(ns.a, ns.b)
    _print_snapshot_payload(result.to_dict(), as_json=bool(getattr(ns, "json", False)))
    return 0 if result.ok else 1


def cmd_snapshot_dispatch(ns: argparse.Namespace) -> int:
    command = getattr(ns, "snapshot_cmd", None)
    if command == "create":
        return cmd_snapshot_create(ns)
    if command == "verify":
        return cmd_snapshot_verify(ns)
    if command == "restore":
        return cmd_snapshot_restore(ns)
    if command == "diff":
        return cmd_snapshot_diff(ns)
    raise ValueError("snapshot requires a subcommand: create, verify, restore, or diff")


def build_handoff_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layered-memory handoff",
        description=(
            "Verified Access-scoped L1 handoff packets. Export is read-only. "
            "Import defaults to dry-run unless --execute is passed."
        ),
    )
    parser.add_argument("--db", type=Path, default=None, help="SQLite file path")
    parser.add_argument("--owner", default=None)
    parser.add_argument("--session", default=None)
    parser.add_argument("--project", default=None)
    parser.add_argument("--perm", action="append", default=[])
    parser.add_argument("--now", type=float, default=None)
    sub = parser.add_subparsers(dest="handoff_cmd", required=True)

    export = sub.add_parser("export", help="Export a read-only L1 handoff packet")
    export.add_argument("--query", default="")
    export.add_argument(
        "--scope",
        dest="scopes",
        action="append",
        default=None,
        choices=("user", "project", "session"),
    )
    export.add_argument("--budget-tokens", type=int, default=DEFAULT_BUDGET_TOKENS)
    export.add_argument("--title", default=None)
    export.add_argument("--output", default=None)
    export.add_argument("--project", dest="handoff_project", default=None)
    export.add_argument("--session", dest="handoff_session", default=None)
    export.add_argument("--now", dest="handoff_now", type=float, default=None)
    export.add_argument("--json", action="store_true")
    export.set_defaults(func=cmd_handoff_dispatch)

    verify = sub.add_parser("verify", help="Verify a handoff packet")
    verify.add_argument("--input", required=True, help="Input file path, or - for stdin")
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=cmd_handoff_dispatch)

    import_cmd = sub.add_parser("import", help="Import a handoff packet (dry-run by default)")
    import_cmd.add_argument("--input", required=True, help="Input file path, or - for stdin")
    import_cmd.add_argument("--scope", default=None, choices=("user", "project", "session"))
    import_cmd.add_argument("--project", dest="handoff_project", default=None)
    import_cmd.add_argument("--session", dest="handoff_session", default=None)
    import_cmd.add_argument("--execute", action="store_true")
    import_cmd.add_argument("--now", dest="handoff_now", type=float, default=None)
    import_cmd.add_argument("--json", action="store_true")
    import_cmd.set_defaults(func=cmd_handoff_dispatch)
    return parser


def _handoff_argv_from_cli(argv: list[str]) -> list[str] | None:
    split = _split_named_subcommand(argv, "handoff")
    if split is None:
        return None
    prefix, rest = split
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--db", type=Path, default=None)
    parent.add_argument("--owner", default=None)
    parent.add_argument("--session", default=None)
    parent.add_argument("--project", default=None)
    parent.add_argument("--perm", action="append", default=[])
    parent.add_argument("--now", type=float, default=None)
    try:
        known, unknown = parent.parse_known_args(prefix)
    except SystemExit:
        return None
    if unknown:
        return None
    merged: list[str] = []
    rest_has_db = any(item == "--db" or item.startswith("--db=") for item in rest)
    rest_has_owner = any(item == "--owner" or item.startswith("--owner=") for item in rest)
    rest_has_session = any(item == "--session" or item.startswith("--session=") for item in rest)
    rest_has_project = any(item == "--project" or item.startswith("--project=") for item in rest)
    rest_has_now = any(item == "--now" or item.startswith("--now=") for item in rest)
    if known.db is not None and not rest_has_db:
        merged.extend(["--db", str(known.db)])
    if known.owner is not None and not rest_has_owner:
        merged.extend(["--owner", known.owner])
    if known.session is not None and not rest_has_session:
        merged.extend(["--session", known.session])
    if known.project is not None and not rest_has_project:
        merged.extend(["--project", known.project])
    if known.perm:
        for perm in known.perm:
            merged.extend(["--perm", perm])
    if known.now is not None and not rest_has_now:
        merged.extend(["--now", str(known.now)])
    merged.extend(rest)
    return merged


def build_snapshot_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layered-memory snapshot",
        description=(
            "Portable verified SQLite snapshot bundles. Manifests and diffs "
            "contain hashes and privacy-safe counts only."
        ),
    )
    parser.add_argument("--owner", default=None, help="Optional owner used only for audit recording")
    parser.add_argument("--session", default=None, help="Optional session used only for audit recording")
    parser.add_argument("--project", default=None, help="Optional project used only for audit recording")
    sub = parser.add_subparsers(dest="snapshot_cmd", required=True)

    create = sub.add_parser("create", help="Create a verified .tar.gz snapshot bundle")
    create.add_argument("--db", required=True, type=Path, help="SQLite file path")
    create.add_argument("--out", required=True, type=Path, help="Output .tar.gz path")
    create.add_argument("--label", default="", help="Optional privacy-safe snapshot label")
    create.add_argument("--json", action="store_true", help="Print JSON")
    create.add_argument("--now", type=float, default=None, help="Optional business timestamp")
    create.set_defaults(func=cmd_snapshot_dispatch)

    verify = sub.add_parser("verify", help="Verify a snapshot bundle without restoring")
    verify.add_argument("--bundle", required=True, type=Path, help="Snapshot .tar.gz path")
    verify.add_argument("--json", action="store_true", help="Print JSON")
    verify.set_defaults(func=cmd_snapshot_dispatch)

    restore = sub.add_parser("restore", help="Verify and atomically restore a snapshot bundle")
    restore.add_argument("--bundle", required=True, type=Path, help="Snapshot .tar.gz path")
    restore.add_argument("--db", required=True, type=Path, help="Target SQLite file path")
    restore.add_argument("--overwrite", action="store_true", help="Allow replacing an existing target")
    restore.add_argument("--no-backup", action="store_true", help="Skip the pre-restore online backup")
    restore.add_argument("--json", action="store_true", help="Print JSON")
    restore.add_argument("--now", type=float, default=None, help="Optional business timestamp")
    restore.set_defaults(func=cmd_snapshot_dispatch)

    diff = sub.add_parser("diff", help="Privacy-safe structural diff of two snapshot bundles")
    diff.add_argument("--a", required=True, type=Path, help="First snapshot bundle")
    diff.add_argument("--b", required=True, type=Path, help="Second snapshot bundle")
    diff.add_argument("--json", action="store_true", help="Print JSON")
    diff.set_defaults(func=cmd_snapshot_dispatch)
    return parser


def _split_named_subcommand(argv: list[str], name: str) -> tuple[list[str], list[str]] | None:
    """Return (parent_prefix, subcommand_args) when the subcommand is ``name``."""
    i = 0
    n = len(argv)
    prefix: list[str] = []
    while i < n:
        token = argv[i]
        if token == "--":
            if i + 1 < n and argv[i + 1] == name:
                return prefix, argv[i + 2 :]
            return None
        if token == name:
            return prefix, argv[i + 1 :]
        if token.startswith("-"):
            flag, eq, _val = token.partition("=")
            if flag in {"-h", "--help", "-V", "--package-version"}:
                return None
            if flag in _PARENT_VALUE_FLAGS:
                prefix.append(token)
                if not eq:
                    if i + 1 >= n:
                        return None
                    prefix.append(argv[i + 1])
                    i += 2
                    continue
                i += 1
                continue
            return None
        return None
    return None


def _snapshot_argv_from_cli(argv: list[str]) -> list[str] | None:
    split = _split_named_subcommand(argv, "snapshot")
    if split is None:
        return None
    prefix, rest = split
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--db", type=Path, default=None)
    parent.add_argument("--owner", default=None)
    parent.add_argument("--session", default=None)
    parent.add_argument("--project", default=None)
    parent.add_argument("--perm", action="append", default=[])
    parent.add_argument("--now", type=float, default=None)
    try:
        known, unknown = parent.parse_known_args(prefix)
    except SystemExit:
        return None
    if unknown:
        return None
    merged: list[str] = []
    rest_has_owner = any(item == "--owner" or item.startswith("--owner=") for item in rest)
    rest_has_session = any(item == "--session" or item.startswith("--session=") for item in rest)
    rest_has_project = any(item == "--project" or item.startswith("--project=") for item in rest)
    if known.owner is not None and not rest_has_owner:
        merged.extend(["--owner", known.owner])
    if known.session is not None and not rest_has_session:
        merged.extend(["--session", known.session])
    if known.project is not None and not rest_has_project:
        merged.extend(["--project", known.project])
    # create/restore accept --db/--now on the subcommand; inject parent values
    # after the subcommand token when the remainder omitted them.
    if rest:
        subcmd = rest[0]
        sub_rest = rest[1:]
        rest_has_db = any(item == "--db" or item.startswith("--db=") for item in sub_rest)
        rest_has_now = any(item == "--now" or item.startswith("--now=") for item in sub_rest)
        merged.append(subcmd)
        if known.db is not None and not rest_has_db and subcmd in {"create", "restore"}:
            merged.extend(["--db", str(known.db)])
        if known.now is not None and not rest_has_now and subcmd in {"create", "restore"}:
            merged.extend(["--now", str(known.now)])
        merged.extend(sub_rest)
    else:
        merged.extend(rest)
    return merged


def _doctor_argv_from_cli(argv: list[str]) -> list[str] | None:
    split = _split_doctor_argv(argv)
    if split is None:
        return None
    prefix, rest = split
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--db", type=Path, default=None)
    parent.add_argument("--owner", default=None)
    parent.add_argument("--session", default=None)
    parent.add_argument("--project", default=None)
    parent.add_argument("--perm", action="append", default=[])
    parent.add_argument("--now", type=float, default=None)
    try:
        known, unknown = parent.parse_known_args(prefix)
    except SystemExit:
        return None
    if unknown:
        return None
    merged: list[str] = []
    rest_has_db = any(item == "--db" or item.startswith("--db=") for item in rest)
    rest_has_owner = any(item == "--owner" or item.startswith("--owner=") for item in rest)
    rest_has_session = any(item == "--session" or item.startswith("--session=") for item in rest)
    rest_has_project = any(item == "--project" or item.startswith("--project=") for item in rest)
    rest_has_now = any(item == "--now" or item.startswith("--now=") for item in rest)
    if known.db is not None and not rest_has_db:
        merged.extend(["--db", str(known.db)])
    if known.owner is not None and not rest_has_owner:
        merged.extend(["--owner", known.owner])
    if known.session is not None and not rest_has_session:
        merged.extend(["--session", known.session])
    if known.project is not None and not rest_has_project:
        merged.extend(["--project", known.project])
    if known.now is not None and not rest_has_now:
        merged.extend(["--now", str(known.now)])
    merged.extend(rest)
    return merged


def main(argv: list[str] | None = None) -> int:
    argv_list = sys.argv[1:] if argv is None else list(argv)
    if _argv_requests_package_version(argv_list):
        return cmd_version()
    doctor_argv = _doctor_argv_from_cli(argv_list)
    if doctor_argv is not None:
        parser = build_doctor_parser()
        try:
            ns = parser.parse_args(doctor_argv)
            return cmd_doctor(ns)
        except SystemExit as exc:
            code = exc.code
            return 0 if code in (0, None) else 2
        except (ValueError, OSError, sqlite3.Error) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    handoff_argv = _handoff_argv_from_cli(argv_list)
    if handoff_argv is not None:
        parser = build_handoff_parser()
        try:
            ns = parser.parse_args(handoff_argv)
            return cmd_handoff_dispatch(ns)
        except SystemExit as exc:
            code = exc.code
            return 0 if code in (0, None) else 2
        except (ValueError, LookupError, PermissionError, OSError, sqlite3.Error) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    snapshot_argv = _snapshot_argv_from_cli(argv_list)
    if snapshot_argv is not None:
        parser = build_snapshot_parser()
        try:
            ns = parser.parse_args(snapshot_argv)
            return cmd_snapshot_dispatch(ns)
        except SystemExit as exc:
            code = exc.code
            return 0 if code in (0, None) else 2
        except (SnapshotError, ValueError, OSError, sqlite3.Error) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    parser = build_parser()
    ns = parser.parse_args(argv_list)
    try:
        code = ns.func(ns)
        _record_cli_audit(ns, code)
        return code
    except StagingError as exc:
        print(f"error: {exc}", file=sys.stderr)
        try:
            _record_cli_audit(ns, 2)
        except Exception:
            pass
        return 2
    except (ValueError, LookupError, PermissionError, OSError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        try:
            _record_cli_audit(ns, 2)
        except Exception:
            pass
        return 2


if __name__ == "__main__":
    sys.exit(main())
