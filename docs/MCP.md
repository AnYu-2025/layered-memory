# MCP stdio server

`layered-memory-mcp` (`python -m layered_memory.mcp_stdio`) is an optional, zero-dependency JSON-RPC 2.0 server. It speaks newline-delimited JSON and Content-Length framing on stdio. `Access` is built only from trusted startup flags. Tool and resource arguments cannot change `owner`, permissions, course scope, or `now`.

Default mode wraps `MemoryService` only. StudyLedger stays off unless `--enable-study` is set, so existing memory tools, resources, and prompts remain unchanged.

## Start the server

```bash
layered-memory-mcp --db memory.db --owner u --session s --project p
layered-memory-mcp --db memory.db --owner u --session s --project p --read-only
layered-memory-mcp --db memory.db --owner u --session s --project p --federated-source archive=/data/archive.db:1.5
layered-memory-mcp --db memory.db --owner student --session Lec08 --enable-study --course CS-OS
```

| Flag | Role |
| --- | --- |
| `--db` / `--owner` / `--session` | Required trusted database and identity |
| `--project` | Optional MemoryService project scope |
| `--permissions` / `--perm` | Bound permission set |
| `--read-only` | Strip write permissions and reject mutating tools |
| `--now` | Optional fixed business clock |
| `--enable-study` | Expose StudyLedger tools and `study://` resources |
| `--course` | StudyLedger course scope; requires `--enable-study` and binds `Access.project` |
| `--print-client-config CLIENT` | Print ready-to-paste client config and exit 0 |
| `--federated-source` | Repeatable read-only secondary DB as `alias=path[:weight]`; clients see aliases only |

`--course` without `--enable-study` is rejected. If both `--course` and `--project` are set, they must match.

## MemoryService surface (always on)

Tools include `memory_record`, `memory_search`, `memory_get`, `memory_confirm`, `memory_forget`, field/ticket helpers, decay preview, `memory_stats`, graph tools `memory_link`, `memory_unlink`, `memory_neighbors`, `memory_graph_recall`, read-only `memory_pack_context`, read-only `memory_audit_events`, read-only `memory_consolidate_plan`, `memory_consolidate_apply`, `memory_ingest_text`, read-only `memory_export_markdown`, read-only `memory_timeline`, read-only `memory_digest`, read-only `memory_policy_check`, read-only `memory_policy_scan`, read-only `memory_handoff_export`, read-only `memory_handoff_verify`, `memory_handoff_import`, read-only `memory_explain_recall`, read-only `memory_why_not`, read-only `memory_list_proposals`, `memory_propose`, `memory_review_proposal`, read-only `memory_federated_sources`, read-only `memory_federated_recall`, read-only `memory_federated_pack`, read-only `memory_list_watches`, read-only `memory_evaluate_watches`, `memory_add_watch`, `memory_remove_watch`, read-only `memory_ground_claim`, read-only `memory_provenance`, read-only `memory_export_sync_bundle`, and read-only `memory_preview_sync_import`. Graph writes require `memory:write` and are blocked by `--read-only`. Graph reads hydrate neighbors through `get_memory` and keep L1 seed summaries null. `memory_pack_context` is read-only, allowed under `--read-only`, and returns a budgeted markdown/XML/JSON prompt of visible summaries only. Consolidation planning is read-only and returns ids, scores, reason codes, and counts only. `memory_consolidate_apply` defaults to `dry_run=true` and is blocked by `--read-only`. `memory_ingest_text` accepts inline `content` + `format` only, defaults to `dry_run=true`, and is blocked by `--read-only` when `dry_run=false`. `memory_export_markdown` is read-only, allowed under `--read-only`, and returns L1 Markdown only. `memory_timeline` and `memory_digest` are read-only, allowed under `--read-only`, and return Access-scoped L1 buckets, counts, top terms, expiry forecasts, graph hubs, and audit action counts only. `memory_policy_check` is read-only, allowed under `--read-only`, accepts an optional inline `policy` object, and returns Access-scoped quota/hygiene findings without raw secrets or L2 text. `memory_policy_scan` is read-only, allowed under `--read-only`, scans inline `text`, and returns `findings` plus `redacted_text` without echoing raw secret values. `memory_handoff_export` is read-only, allowed under `--read-only`, and returns a verified L1 packet with default secret redaction. `memory_handoff_verify` is read-only, allowed under `--read-only`, and accepts an inline `packet` only. `memory_handoff_import` accepts an inline `packet` only, defaults to `dry_run=true`, and is blocked by `--read-only` when `dry_run=false`. `memory_explain_recall` and `memory_why_not` are read-only, allowed under `--read-only`, and return Access-scoped L1 score breakdowns and exclusion reasons only; inaccessible ids return `not_found_or_inaccessible` with no metadata leakage. `memory_list_proposals` is read-only, allowed under `--read-only`, and returns Access-scoped staging proposals; a missing `memory_proposals` table yields an empty list with zero writes. `memory_propose` stages a change-set without mutating live memory and is blocked under `--read-only`. `memory_review_proposal` defaults to `dry_run=true`; `dry_run=false` is blocked under `--read-only`. `memory_federated_sources`, `memory_federated_recall`, and `memory_federated_pack` are read-only, allowed under `--read-only`, query only startup-registered aliases, and never return host filesystem paths. `memory_list_watches` and `memory_evaluate_watches` are read-only, allowed under `--read-only`, and return Access-scoped watch metadata and L1-safe alerts; a missing `memory_watches` table yields an empty evaluation with zero writes. `memory_add_watch` and `memory_remove_watch` are blocked under `--read-only`. `memory_ground_claim` and `memory_provenance` are read-only, allowed under `--read-only`, and return Access-scoped L1 grounding verdicts or provenance only; inaccessible ids return `found: false` with no metadata leakage. `memory_export_sync_bundle` and `memory_preview_sync_import` are read-only, allowed under `--read-only`, and export or preview Access-scoped L1 sync bundles without field values; preview accepts an inline `bundle` only. Clients cannot override owner, permissions, or `now`. Mutating tools, `--read-only` denials, and privilege-escalation attempts append privacy-safe audit events; payloads never include memory text.

Read-only resources: `memory://stats`, `memory://recent`, `memory://item/<id>`, `memory://health`, `memory://audit`, `memory://snapshot-readiness`.

`memory://health` returns the same privacy-safe doctor report as `layered-memory doctor --json`, bound to the server DB path and `Access`. Clients cannot supply a path, owner, or `now`. The payload contains structural metadata, sizes, and counts only.

`memory://audit` returns the hash-chain verification summary and owner-scoped event counts. It never includes memory text, notes, or secrets.

`memory://snapshot-readiness` returns a privacy-safe readiness summary for the server-bound database: size, WAL status, companion tables, and audit chain head. Clients cannot supply a path. The payload never includes memory text, notes, secrets, or filesystem locations.

Prompts: `memory_recall`, `memory_capture`.

## StudyLedger bridge (`--enable-study`)

Implemented in `layered_memory.mcp_study` and wired into the stdio server only when the flag is on.

Tools:

| Tool | Maps to |
| --- | --- |
| `study_record` | `StudyLedgerService.capture_note` |
| `study_due` | due reviews for the bound course |
| `study_quiz` | `get_recall_quiz` (spoiler-free, versioned) |
| `study_hint` | `StudyIngestService.generate_socratic_hint` |
| `study_review` | version-aware `submit_recall_attempt` |
| `study_export_markdown` | `StudyRelayService.export_course_markdown` |
| `study_glossary` | course glossary terms |
| `study_courses` | course ids for the bound owner |
| `study_verify_claim` | read-only `ground_claim` / `ground_claims` against the bound course |

Read-only resources: `study://courses`, `study://due`, `study://glossary`.

`study_verify_claim` accepts exactly one of `claim` or multi-sentence `text`, plus optional integer `limit` in `[1, 20]` (default 5). Course scope comes from `--course` / `--project` at process start; clients cannot pass `course`, `owner`, permissions, or `now`. Verdicts are `supported`, `weakly_supported`, `contradicted`, or `ungrounded`. The tool is allowed under `--read-only`. Every citation is L1-only and the full payload is sanitized.

Privacy: every StudyLedger tool and resource payload is sanitized. `reflection`, reflection permissions, and permission-locked field values are never returned. MCP cannot write `reflection`. `--read-only` also blocks `study_record` and `study_review`.

## Client config generator

`--print-client-config` prints configuration for the flags you passed, then exits without opening the stdio loop.

Supported clients: `cursor`, `claude-desktop`, `qwen-code`, `codex`, `generic`.

Cursor / Claude Desktop / Qwen Code emit JSON with `mcpServers.layered-memory`. Generic emits `{name, command, args}`. Codex emits a TOML `[mcp_servers.layered-memory]` table.

`--db` is rewritten to an absolute path. JSON uses standard string escaping; Codex TOML escapes Windows backslashes.

```bash
layered-memory-mcp --db memory.db --owner student --session Lec08 \
  --enable-study --course CS-OS --print-client-config cursor
```

Example Cursor / Claude Desktop / Qwen Code snippet:

```json
{
  "mcpServers": {
    "layered-memory": {
      "command": "layered-memory-mcp",
      "args": [
        "--db",
        "/absolute/path/memory.db",
        "--owner",
        "student",
        "--session",
        "Lec08",
        "--enable-study",
        "--course",
        "CS-OS"
      ]
    }
  }
}
```

Example Codex snippet:

```toml
[mcp_servers.layered-memory]
command = "layered-memory-mcp"
args = [
  "--db",
  "/absolute/path/memory.db",
  "--owner",
  "student",
  "--session",
  "Lec08",
  "--enable-study",
  "--course",
  "CS-OS",
]
```

See also [SECURITY.md](../SECURITY.md) and [STUDYLEDGER.md](STUDYLEDGER.md).
