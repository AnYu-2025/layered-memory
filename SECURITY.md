# Security notes

## Threat model (local operator tool)

- This library is a **local SQLite** memory store plus a trusted-operator CLI.
- `Access` (owner/session/project/permissions) must be constructed by a trusted side.
  Never deserialize client-supplied permission objects into `Access`.
- Process-local detail tickets are **not** a cross-process capability; treat CLI
  one-shot `open-details` as unsafe across process boundaries (use `read-fields`
  or `session`).
- `audit` is an owner-level raw SQLite view: it bypasses `--perm` / scope filters
  and can show hidden point text and forgotten rows. Restrict who can run it.
- Default `forget` leaves point `question`/`answer` text in the file; use
  `--erase-text` / `erase_point_text` when content scrubbing is required.
- Do not commit secrets, API keys, or production database files. `.gitignore`
  already drops `.env`, keys, and `*.db`.

## Operator backups and retention

`layered-memory-backup` reads complete SQLite files outside the `Access` model.
Archives may include every owner's private fields, hidden point text, notes,
answers, logs and data in unused SQLite pages. Use `--encrypt` for a hidden
prompt or `--password-file` with a protected file or stdin. Omitting both
options on `create` keeps the legacy plaintext format. The optional `[backup]` extra uses
the cryptography library. A request for encryption always fails closed.

Envelope v1 has an eight-byte magic/version header (`LMBENC`, byte 1, LF),
a random 16-byte salt and 12-byte nonce. Argon2id uses 64 MiB, three iterations
and four lanes to derive a 32-byte key. AES-256-GCM authenticates the header,
salt and nonce as associated data, encrypts the entire ZIP and appends a
16-byte tag. No archive-supplied KDF cost is accepted. An encrypted restore
authenticates the full stream before parsing ZIP metadata or opening SQLite.
Keep passwords separate. There is no password reset or key escrow.

Use protected local temporary storage. Online SQLite copies, decrypted
verification scratch space and restored databases contain plaintext. Include
old copies in deletion policies. Restore only trusted data into fresh directories.
A password authenticates possession of the shared secret, without identifying
a specific sender. Plaintext archive checksums detect accidental corruption.

Use `rekey` to encrypt a legacy archive or rotate its password. Only the new
file uses the new password. The original archive and its copies remain readable
with their original credentials. Keep temporary storage private during rotation.

Automatic backups require encryption. Keep a dedicated, operator-only local
directory on a filesystem with reliable advisory locks, hard links and atomic
renames. Keep the password elsewhere. The plaintext index records a source
fingerprint, timestamps in generated names, and ciphertext hashes. Treat it as
trusted state. A writable directory or a compromised local account can defeat
file checks. Locks coordinate cooperating processes only.

Review `prune` before applying a retention policy. Unattended deletion requires
`auto --prune` and a fresh verified backup. Source file identity and shared
record checks cannot prove database lineage. Use a new directory after restoring
or replacing a database. Use `retire` for a manual original only after checking
its encrypted replacement. Both manual cleanup commands require a matching
plan ID and `--execute`. Removal is per file, with no batch rollback. Inspect
private staging directories and unregistered copies after interruption.
Unlinking does not securely erase storage, replicas or filesystem snapshots.

Recovery drills restore only encrypted archives. They use private temporary
space for a ciphertext copy, a decrypted ZIP and the restored databases, then
exercise writes and rollback on disposable copies. Protect temporary storage
and check it after an abrupt stop. The local drill receipt binds a completed
run to the registered ciphertext. Protect it like the index. A successful
drill does not authorize restoring old data over newer deletion requests.

Failure events contain only the operation, a fixed code and a timestamp.
Use private alert directories and webhook files, separate from backup data
and passwords. An explicit `--alert-webhook-file` enables network delivery to
the configured HTTPS endpoint. This discloses event timing, operation, failure
category and the sender's network address. No webhook is enabled by default.
Monitor failures of the alert channel separately and schedule independent
freshness checks to detect a stopped backup process.

The optional `monitor` command persists health counts, timestamps, a
configuration fingerprint and outstanding notifications. Protect its local
state separately from backup data and credentials. Notifications include
issue codes and random event IDs. Webhook receivers should deduplicate by
`Idempotency-Key` because an interrupted acknowledgement can lead to replay.
The monitor binds the webhook file path. Changing its contents changes the
destination for pending events too. Drain the queue before changing receivers.
Use an independent check of `monitor-status` timestamps to detect a stopped
monitor. A compromised account can tamper with local state and receipts.

`monitor-status` can flag stale checks and export Prometheus text without
opening the archives or any credential files. The timestamp, incident phase
and queue counts still expose operational information. Limit access to
metric files and collectors. No endpoint is started by the CLI.

`monitor-retry` requires the original monitor configuration and defaults to
preview. Execution can send recorded events without the backup password.
Restrict write access to the state directory and delivery configuration.
Check the current webhook destination before resuming a queue. Retries do
not count as health checks or prove that the backup is recoverable.

An older backup can reintroduce erased content or remove tombstones. When
a current database is available, inspect `plan --against` and supply both
`--against` and `--expect-plan` to `restore`. The guard recomputes the comparison,
rejects stale plans and blocks detected privacy regressions. It compares all
owners and exposes aggregate counts only. It cannot infer unrecorded deletions,
authenticate lineage, or prevent writes after the comparison. Pause writers
before an actual cutover and reconcile any external deletion requests.
Restoring without a reference is still supported for disaster recovery.

For managed backups, `points` verifies only the displayed selection. Use
`health` to check the whole inventory. `recover` verifies the selected
encrypted archive again and requires an approved plan for publication.
Include `--against` when a live reference is available. A recovery point ID
identifies registered bytes. It cannot authenticate the operator or establish
that the local index is trustworthy. Keep the index and drill receipt private.

Both restore commands require a trusted, stable destination parent on a
filesystem with exclusive directory rename support. Linux with procfs also
pins that parent for staging and cleanup. On other systems, moving the parent
can strand plaintext staging files. Check for private temporary copies after
an interruption. Do not let untrusted processes write to the staging area.

StudyLedger writes attach the sidecar to the primary transaction. A matching
commit marker in each file detects interrupted WAL commits or mixed copies.
WAL crash atomicity remains per file. Legacy writers and direct SQL can bypass
this protocol. See the [operator guide](docs/OPERATIONS.md) for recovery steps.

Decay previews expose memory IDs and field keys to holders of `memory:decay_owner`.
Protect the plan as sensitive metadata. Confirmation rechecks this permission, then
validates the planned changes within the write transaction.

## Android standalone

The standalone app uses the desktop v1 envelope. It verifies an online
SQLite snapshot and the inner ZIP in a dedicated job under Android private
no-backup storage. Plaintext scratch files are removed before the document
picker opens. Cancellation and failure trigger cleanup. A fresh process
sweeps abandoned job directories on launch. File deletion cannot guarantee
physical erasure on flash storage. The database itself remains plaintext
inside the app sandbox. Debug builds are for testing on trusted devices.

The password stays in the native flow. It is never passed to Python, saved in
an Activity bundle or sent to the document provider. The provider receives
ciphertext, a proposed name and file size. A successful readback establishes
that the selected provider returned identical bytes at that time. Verify the
archive again on the destination computer before relying on it.

Native offline sync uses the Storage Access Framework only. Export opens
`ACTION_CREATE_DOCUMENT`; import opens `ACTION_OPEN_DOCUMENT`. The host reads
at most 1 MiB with a streaming decoder, rejects invalid UTF-8, NUL bytes, and
tampered SHA-256 bundles, and never writes bundle contents or operator tokens
to Logcat. Apply requires an on-screen preview plus an explicit confirmation
dialog. Confirmed or permanent local memories are never overwritten. The flow
adds no broad storage permission and stays on-device.

The embedded HTTP server enables `require_ui_token=True`. The host supplies
a per-server `X-LM-Operator-Token` header when opening the loopback WebView.
HTML pages embed this token, so all four page aliases check it before rendering.
Only a version and status are public via `/api/health`. Desktop HTML remains
accessible by default to clients that can reach the server and satisfy its
Host check. Treat such clients as trusted. Protected routes reject repeated
operator-token headers.

## Portable verified snapshots

`layered_memory.snapshots` writes unencrypted `.tar.gz` bundles that contain a full SQLite copy of every owner. Treat snapshot archives like backups: keep them on trusted storage, and restore only bundles from a trusted source. SHA-256, SQLite integrity checks, and the audit hash chain detect damage or tampering; they do not authenticate the sender. Verification rejects non-regular archive members, path traversal, unexpected names, and oversized payloads before extraction. Manifests and `diff_snapshots` store hashes and aggregate counts only. Local Web snapshot endpoints accept bundle names, never client filesystem paths, and confine files to the server `snapshots_dir`. MCP `memory://snapshot-readiness` binds the server DB path and never returns that path.

## Append-only audit log

`layered_memory.audit` stores companion table `memory_audit_log` in the MemoryService database. Events form a SHA-256 hash chain and never include memory text, field values, graph notes, or secrets. Query and export are scoped to `Access.owner`. MCP `memory_audit_events` and `memory://audit` cannot override owner. Doctor verifies the chain only when the table already exists and reports `checked` plus `first_broken_seq` only. The older `audit --memory-id` command remains an owner-level raw SQLite view and can still show hidden text.

## Deterministic context packer

`layered_memory.packer` is strictly read-only. It never writes memory rows and never creates `memory_links` or `memory_audit_log`. Candidate retrieval, graph expansion, and packing stay inside the bound `Access`: cross-owner, cross-project, cross-session, expired, and forgotten memories are excluded. Packed prompts contain L1 summaries only and never return raw L2 field values or secrets. Search L1 hits keep summary redaction. XML output escapes `&`, `<`, `>`, and quotes so stored text cannot break out of `<memory_context>`. `supersedes` suppression reads existing links and does not mutate them. MCP `memory_pack_context` is allowed under `--read-only` and cannot override owner, permissions, or `now`.

## Verified multi-agent handoff packets

`layered_memory.handoff` exports Access-scoped L1 summaries only. Export is strictly read-only: it never writes memory rows and never creates `memory_links` or `memory_audit_log`. Cross-owner, cross-project, cross-session, expired, and forgotten memories are excluded, and raw L2 field values or evidence text never appear. Default `redact_secrets=True` runs `policy.redact_text()` over exported summaries and notes so leaked credentials cannot cross agent boundaries. Packets are bounded to 1 MiB, reject NaN/Inf/NUL, and carry a canonical SHA-256 `integrity_sha256`. Import always verifies first and defaults to dry-run with zero writes. Execute requires write permission, binds imported memories to the caller `Access`, skips duplicates by content fingerprint, and records one count-only `handoff_import` audit event. Web and MCP callers may supply an inline packet only; arbitrary server filesystem paths are rejected. MCP `memory_handoff_export` and `memory_handoff_verify` are allowed under `--read-only`. `memory_handoff_import` defaults to dry-run; `dry_run=false` is blocked under `--read-only`. Clients cannot override owner, permissions, or `now`.

## Declarative policy, retention quota, and secret hygiene

`layered_memory.policy` is strictly read-only. It never writes memory rows and never creates `memory_links` or `memory_audit_log`. Evaluation stays inside the bound `Access`: cross-owner, cross-project, cross-session, expired, and forgotten memories are excluded. Secret scanning inspects L1 summaries and keys only; `ScanMatch`, `PolicyReport`, CLI/Web/MCP findings, and redaction output never echo the raw matched secret or L2 field text. Custom regexes are bounded in count and length, and invalid patterns raise `ValueError`. `require_audit_chain_intact` calls `AuditLog.verify_chain()` only when `memory_audit_log` already exists. Web and MCP callers may supply an inline `policy` object or inline `text` only; arbitrary server filesystem paths are rejected. MCP `memory_policy_check` and `memory_policy_scan` are allowed under `--read-only` and cannot override owner, permissions, or `now`.

## Episodic timeline, session digest, and decay forecast

`layered_memory.timeline` is strictly read-only. It never writes memory rows and never creates `memory_links` or `memory_audit_log`. Timeline buckets and digest payloads stay inside the bound `Access`: cross-owner, cross-project, cross-session, expired, and forgotten memories are excluded. Previews contain L1 summaries only and never return raw L2 field values or secrets. Graph hub degrees are computed only when `memory_links` already exists and only among currently visible ids. Audit summaries are owner-scoped action counts and never include raw event payloads. `since`, `until`, and `now` must be finite; `since > until` is rejected. MCP `memory_timeline` and `memory_digest` are allowed under `--read-only` and cannot override owner, permissions, or `now`.

## Idempotent structured ingestion and Markdown export

`layered_memory.ingest` parses Markdown or JSONL into Access-bound memories. Web and MCP callers may supply inline `content` only; arbitrary server filesystem paths are rejected. Parsers enforce a 1 MiB cap and reject NUL bytes and invalid UTF-8. Dry-run performs no writes and does not create `memory_links` or `memory_audit_log`. Execute requires write permission, binds every created memory to `Access.owner` / `project` / `session`, skips duplicates by normalized key or summary fingerprint, and records one audit event with counts only. `export_markdown` is strictly read-only, Access-scoped, and L1-summary-only: cross-owner, cross-project, cross-session, expired, and forgotten memories are excluded, and raw L2 field values never appear. MCP `memory_ingest_text` defaults to dry-run; `dry_run=false` is blocked under `--read-only`. `memory_export_markdown` is allowed under `--read-only`. Clients cannot override owner, permissions, or `now`.

## Read-only multi-database federation

`layered_memory.federation` opens the primary database and every pre-registered secondary source strictly read-only (`mode=ro` plus `query_only`). Missing files are never created, and no table or row is written. Recall and pack stay Access-scoped and L1-only: other-owner, out-of-scope, expired, forgotten, and L2 field values never appear. Web and MCP callers may name only startup-registered aliases (`--federated-source alias=path[:weight]`); raw filesystem paths are rejected and never returned. Non-finite `now` values and non-positive or non-finite weights are rejected. MCP tools are allowed under `--read-only`; clients cannot override owner, permissions, or `now`.

## Deterministic memory watches and proactive alerts

`layered_memory.watch` stores named watch rules in companion table `memory_watches`, created lazily on write only. Read-only listing, evaluation, and doctor never create the table. Watches are bound to `(owner, project, session)` and evaluate only live L1 memories in that scope, plus pending staging proposals visible to the same Access. Alerts may include memory ids, counts, and secret-rule ids, but never L2 field values or raw secret text. Audit events for `watch_add` / `watch_remove` store metadata and counts only. Cross-owner, cross-project, and cross-session watch ids return `deleted: false` with no metadata leakage. MCP `memory_list_watches` and `memory_evaluate_watches` are allowed under `--read-only`; `memory_add_watch` and `memory_remove_watch` are blocked. Clients cannot override owner, permissions, or `now`. Non-finite `now` values and invalid thresholds are rejected.

## Guarded memory staging and batch review

`layered_memory.staging` stores proposed create / correct_summary / forget / link changes in companion table `memory_proposals`, created lazily on write only. Read-only listing, fetch, doctor, and dry-run review never create the table. Secret/PII scans record rule IDs and counts only; hygiene reports, structured approval errors, and audit events never echo raw secret text. Identical pending fingerprints are idempotent. Approval is blocked when findings exist unless the reviewer sets `allow_secrets=True`. Execute applies the live change through public MemoryService / graph APIs and writes metadata-only audit events. Cross-owner, cross-project, and cross-session proposal ids return not-found with no metadata leakage. MCP `memory_list_proposals` is allowed under `--read-only`; `memory_propose` and executed reviews are blocked. Clients cannot override owner, permissions, or `now`.

## Deterministic consolidation advisor

`layered_memory.consolidate` plans duplicate clusters and conflicts only over memories currently visible to the bound `Access`. Cross-owner, cross-project, cross-session, expired, and forgotten rows are excluded and never compared. Plans and CLI/Web/MCP payloads return ids, similarity scores, reason codes, and counts; they do not return raw L2 text or secrets. Dry-run apply performs no writes and does not create `memory_links` or `memory_audit_log`. Execute re-checks visibility, requires write permission, and records one audit event with counts only. MCP clients cannot override owner, permissions, or `now`.

## Memory graph links

`layered_memory.graph` stores typed edges in companion table `memory_links` inside the MemoryService database. Linking requires `memory:write` and currently visible endpoints for the bound `Access`. Cross-owner, expired, forgotten, or out-of-scope ids raise a generic lookup failure. Graph recall never returns field values and preserves L1 `summary: null` on search seeds. Doctor reports edge/orphan counts only when the table already exists, and never prints memory text or link notes.

## Read-only doctor diagnostics

`layered-memory doctor`, `GET /api/health/doctor`, and MCP `memory://health` inspect
an existing database without writing memory rows. Reports contain structural
metadata, file sizes, and aggregate counts only. They must not include memory text,
field values, StudyLedger `reflection`, locked fields, or credentials. The Web
endpoint requires the operator token; MCP binds the server DB path and `Access`.
Doctor timestamps must be finite; `nan`/`inf` are rejected so `--json` cannot emit
non-standard `NaN`/`Infinity`. Adversarial coverage lives in `tests/test_security_fuzz.py`.

## Optional local Web console (`layered_memory.web`)

The core library (`service.py`) has no built-in web or bot integration. The
optional `layered-memory-web` (`python -m layered_memory.web`) console is a
strictly local operator diagnostic and acceptance UI with the following threat
model and security boundaries:

- **Loopback by default**: Binds to `127.0.0.1` and refuses non-loopback
  `--host` values unless `--allow-remote` is passed explicitly. Plain HTTP is
  used with no TLS; do **not** expose it directly on untrusted networks.
- **Server-constructed `Access`**: `owner` and maximum `allowed_permissions`
  are fixed at process startup by the trusted operator. Requests may only narrow
  active permissions to a subset of `allowed_permissions` for boundary testing
  and can never escalate permissions or spoof `owner`.
- **DNS rebinding & cross-site protection**: Every `GET` and `POST` request
  must carry a single valid `Host` header matching the allowed hostnames and
  exact listening port (`403 HostError` otherwise, preventing `/` from leaking
  the operator token). `GET /api/state` and all `POST` endpoints also enforce
  same-origin `Origin` and single `Sec-Fetch-Site` (`same-origin` / `none`)
  checks (`403 OriginError`), and `/` sends strict CSP (`frame-ancestors 'none'`),
  `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
- **`--allow-remote` and `Host` validation**: Enabling `--allow-remote` does
  **not** disable `Host` validation. The allowlist always includes loopback
  hosts, the Android emulator alias `10.0.2.2`, plus any explicit non-wildcard
  `--host` and repeatable `--allowed-host` entries; when binding a wildcard
  address (`0.0.0.0` / `::`), operators must pass `--allowed-host <hostname-or-ip>`
  for each remote `Host` they intend to accept.
- **Authenticated read-only state & token safety**: Both `GET /api/state` and
  all `POST` endpoints require the startup-generated `X-LM-Operator-Token`
  (compared in constant time on UTF-8 bytes after rejecting non-ASCII input so
  malformed headers return `403`, never `500`). `GET /api/state?now=...` is
  strictly read-only and never mutates the server's simulated clock.
- **Offline workbench UI**: The single-page console stays self-contained
  (no CDN, fonts, or remote assets). Workbench panels render API and memory
  text through `textContent` / `document.createElement`. `GET /api/workbench/capabilities`
  requires the operator token, performs no database reads or writes, and
  returns module/route metadata with `allow_nan=False`, including the 10
  workbench panels, server `read_only` mode, and registered federated source
  count. Policy scan findings and staging hygiene badges never echo raw secrets.
  Federation panels show startup aliases only, never host filesystem paths.
- **Request framing & resource bounds**: `POST` endpoints reject
  `Transfer-Encoding`, duplicate/non-numeric/negative `Content-Length` (`400`),
  bodies exceeding `max_body_bytes` (default 2 MiB, `413`), invalid parameter
  types (`400`), and stalled request bodies exceeding `request_timeout_sec`
  (default 10s, `408`).

## Optional StudyLedger frontend (`layered_memory.study_web`)

The `layered-memory-study` (`python -m layered_memory.study_web`) server builds on
`study_glossary.py` and `study_guardrail.py` with the same threat model and
security controls as `layered_memory.web`:

- Reuses the exact `Host` allowlist (`--allow-remote` keeps validation active
  via `--allowed-host`), `Origin` / single `Sec-Fetch-Site`, non-ASCII-safe
  `X-LM-Operator-Token`, read-only `GET /api/study/state?now=...`, CSP
  (`frame-ancestors 'none'`), `Content-Length` / `Transfer-Encoding`, `413` body
  cap, `400` type validation, and `408` read-timeout protections.
- Stores StudyLedger workflow state (glossary terms, raw capture index,
  correction logs, 1d/3d/7d recall schedule, and attempts) in a separate
  sidecar SQLite file (`<db_stem>.study.db`) without altering Schema v4.
- Calling `forget_note(..., erase_text=True)` scrubs raw text from **both**
  `MemoryService` points and the sidecar `study_cards` (`raw_question`,
  `raw_answer`, `key_concepts_json`, `source_ref`), `correction_logs`
  (`old_value`, `new_value`, `reason`), and `review_attempts` (`response_text`,
  `matched_concepts_json`, `missing_concepts_json`), and hides erased cards'
  logs from `get_workspace_snapshot`.
- `capture_note` fails closed (`PermissionError`) when storing a sensitive
  reflection without holding `reflection_permission`, and `correct_note`
  redacts protected summary/field values (including `reflection`) as
  `"[redacted]"` in `correction_logs`.
- `export_course_bundle` exports only memories in the active course scope
  (excluding `scope='user'` rows from project bundles); `import_course_bundle`
  validates glossary term schemas strictly and enforces a `record`-only
  allowlist matching the target course scope (rejecting `forget`, `confirm`,
  `erase_text`, `permission`, and scope escalation).
- `layered_memory.study_relay` (`export_delta_packet` / `apply_delta_packet` /
  `export_course_markdown`) excludes `scope='user'` rows from project exports,
  never exports permission-gated fields or `reflection`, enforces canonical
  SHA-256 verification (`hmac.compare_digest`, covering `packet_id` and
  `source_device`) + strict `course_id` match + idempotent `packet_id` replay
  (recording import history only when `errors` is empty so partial failures
  remain retryable) + the same `record`-only allowlist, escapes Markdown table
  cells, and guards `FileRelayTransport` against path traversal and symlinks
  with atomic temp-file publish.
- `layered_memory.study_eval` (`layered-memory-eval` and lock-free
  `/api/study/eval/smoke`) executes strictly inside isolated temporary
  directories (temp-only WAL for faster Windows NTFS smoke runs) and labels
  built-in smoke runs as `synthetic_smoke` (never presented as real user study
  data).
- `layered_memory.study_ingest` redacts secrets, emails, phone numbers, ID
  cards, student IDs, and explicit personal reflection lines before any text
  enters draft extraction or an optional stateless provider. The opt-in
  `OpenAICompatibleStatelessProvider` enforces `https://`, SSRF IP checks
  (blocking loopback/private/link-local/metadata addresses on literals,
  resolved DNS, and IPv4-mapped IPv6 addresses), disabled HTTP redirects,
  bounded response size, and secret scrubbing in errors/`repr()`. Progressive
  Socratic hints check `get_memory` visibility first, sanitize `lecture_id`
  and `source_ref` metadata, and fall back to deterministic offline hints
  whenever a provider response could leak the card summary.
- `layered_memory.study_pilot` (`layered-memory-pilot` and lock-free
  `/api/study/pilot/smoke`) pseudonymizes participant identifiers immediately
  with a per-DB random-salt HMAC-SHA256, never persists raw participant codes
  or closed-book free-text answers, evaluates 48h eligibility on unrounded
  elapsed seconds, omits fabricated `p_value` claims (`None`), and keeps
  `/manifest.webmanifest` protected by the same `Host` header validation as all
  other StudyLedger HTTP routes.
- `layered_memory.study_web` rejects JSON booleans for numeric API parameters
  (`_req_int` / `_req_float` / finite `_opt_float`), enforces strict required
  strings (`_req_str`) and bounded search limits, and rejects non-finite
  `?now=` / `POST /api/clock` values (`NaN`/`Inf` -> `400`, aligned with
  `layered_memory.web`). User preferences (`study_preferences` sidecar table
  via `/api/study/preferences`) accept only an allowlisted schema of
  non-sensitive display/study settings (never operator tokens, API keys, or
  personal reflections). `study_ui.html` strips sensitive `reflection` values
  before writing drafts to `localStorage` and guards offline queue sync
  against re-entrant clicks.
- `export_course_bundle` explicitly strips `reflection` and any
  permission-gated fields from both `memories` and `import_ops`, and
  `import_course_bundle` rejects mismatched `course_id` values when present.

## Optional MCP stdio server (`layered_memory.mcp_stdio`)

The `layered-memory-mcp` (`python -m layered_memory.mcp_stdio`) process is an
opt-in Model Context Protocol server. It speaks JSON-RPC 2.0 over stdio
(newline-delimited JSON, plus Content-Length framing for legacy clients) and
wraps the public `MemoryService` API with these boundaries:

- **Server-constructed `Access`**: `owner`, `session`, `project`, and
  permissions come only from trusted startup flags (`--owner`, `--session`,
  `--project`, `--permissions` / `--perm`). Tool arguments named `owner`,
  `session`, `permissions`, `db`, `access`, `now`, or `read_only` are rejected
  and cannot escalate identity or the business clock.
- **`--read-only`**: strips write permissions down to `conversation:read` and
  `memory:read_pinned`, and rejects mutating tools even if a client retries.
- **`--now`**: optional operator clock. Clients cannot pass `now` in tool
  arguments to bypass expiry or retention windows.
- **Faithful public-API semantics**: search L1 hits keep `summary: null`;
  default `memory_forget` leaves point text; `erase_text=true` requires
  `conversation:erase`; scope and summary/field permissions still apply.
- **Bounded input**: `--max-message-bytes` (default 1 MiB) caps each stdin
  message; oversized, malformed, or non-UTF-8 payloads return structured
  JSON-RPC / tool errors without stack traces and without crashing the loop
  when the stream can be resynchronized.
- **stdio hygiene**: stdout carries only MCP messages; diagnostics go to
  stderr. Shutdown is clean EOF. Detail tickets remain process-local, which
  matches the long-lived MCP server process.
- **Decay preview**: `memory_decay_preview` calls public `preview_decay` and
  does not mutate the live file.
- **Graph tools**: `memory_link` / `memory_unlink` are write tools; `memory_neighbors` / `memory_graph_recall` are read-only. Tool arguments cannot override `owner`, permissions, or `now`.
- **Pack tool**: `memory_pack_context` is read-only, allowed under `--read-only`, and returns visible summaries only. Tool arguments cannot override `owner`, permissions, or `now`.
- **Ingest / export tools**: `memory_ingest_text` accepts inline content only, defaults to dry-run, and is blocked under `--read-only` when `dry_run=false`. `memory_export_markdown` is read-only and allowed under `--read-only`. Tool arguments cannot override `owner`, permissions, or `now`.
- **Handoff tools**: `memory_handoff_export` and `memory_handoff_verify` are read-only and allowed under `--read-only`. `memory_handoff_import` accepts an inline packet only, defaults to dry-run, and is blocked under `--read-only` when `dry_run=false`. Tool arguments cannot override `owner`, permissions, or `now`.
- **Staging tools**: `memory_list_proposals` is read-only and allowed under `--read-only`. `memory_propose` is a write tool. `memory_review_proposal` defaults to dry-run and is blocked under `--read-only` when `dry_run=false`. Tool arguments cannot override `owner`, permissions, or `now`.
- **Resources**: `memory://stats`, `memory://recent`, and `memory://item/<id>`
  are read-only. Candidate ids may be listed from the bound owner, but each
  item is hydrated through `get_memory`, so scope, expiry, and summary
  permission still apply. Resource payloads never include field values.
  Resource params cannot override `owner`, permissions, or `now`.
- **Prompts**: `memory_recall` and `memory_capture` are guidance text only;
  they do not execute writes or change Access.
- **`--enable-study` / `--course`**: StudyLedger tools and `study://`
  resources stay hidden unless `--enable-study` is set. Course scope is
  bound at process start. Tool arguments named `course`, `course_id`,
  `project`, `reflection`, `owner`, permissions, or `now` are rejected.
- **Study privacy**: StudyLedger MCP payloads are sanitized centrally.
  `reflection` and permission-locked field values are never returned.
  Markdown export reuses the public StudyLedger exporter, which already
  omits those fields. Read-only `study_verify_claim` is course-scoped and
  returns sanitized L1 citations only.
- **`--print-client-config`**: prints a client snippet and exits without
  starting the stdio loop. Generated paths are absolute; JSON/TOML
  escaping covers POSIX and Windows.

Do not expose this process to untrusted local users who should not hold the
bound `--owner` database. MCP clients (Cursor, Claude Desktop, and similar)
are treated as untrusted tool callers.

## Reporting

Prefer opening a private report to the repository owner (`ohGGBob`) rather than
filing a public issue that includes production data.

If/when the public GitHub repository exists, GitHub private vulnerability
reports are also acceptable. Still avoid attaching production databases or
raw conversation dumps.

