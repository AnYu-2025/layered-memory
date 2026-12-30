# Changelog — layered memory (overnight packaging)

From user zip `upstream-fixed-layered-memory.zip` through local overnight track (Asia/Shanghai 2026-12-04 → 2026-12-05), morning footgun fixes, and cross-platform CI portability polish.

## Unreleased

- Phase 11 live submission-bundle gate and sync-to-MCP claim verification:
  - `scripts/verify_all.py` now runs `check_submission_bundle(ROOT)` on every invocation. The gate exports `scripts/export_submission_bundle.py --format zip --output <tmp>/submission.zip --verify --json` into a `TemporaryDirectory`, then requires return code 0, `verified is True`, `secret_scan_clean is True`, `checked == included_count` with `included_count > 0`, `baseline_hashes` matching `load_baseline_hashes(root)`, `archive_bytes > 0`, and a 64-hex `archive_sha256`. Subprocess pipes are fully captured and released before the temporary directory is removed so Windows cleanup stays handle-safe.
  - Added an end-to-end test covering StudyLedger capture with a private `reflection`, offline sync-bundle export, preview/apply on a second device, and course-bound MCP `study_verify_claim`. The bound course returns `supported` with an L1 citation and provenance summary; a different bound course returns `ungrounded`; the private reflection text never appears in the MCP payload.
  - Added 4 regression tests, bringing the suite to 1038. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged. `backupProvider` remains `org.bouncycastle:bcprov-jdk15to18:1.87`.

- Phase 10 edge-case hardening from the PR #49 review:
  - `scripts/export_submission_bundle.py --verify --json` now reports the real `SUBMISSION-MANIFEST.json` stats (`excluded_dev_drafts`, `excluded_legacy_companion_count`, `excluded_other_count`, `baseline_hashes`) instead of hardcoded empty values. Verification also fails when a zip archive or directory contains an unlisted extra file.
  - StudyLedger `window.__studyReceiveNativeInput` always assigns `StudyStore.pendingThumbnailDataUrl` (empty when the native payload has no thumbnail) and clears `capture-thumb-preview-slot`, so an unsubmitted OCR thumbnail cannot leak onto a later voice, share, or text capture.
  - Glossary alias grading in `match_concept_with_glossary` and the 48h pilot scorer uses a word-boundary match for pure ASCII alphanumeric aliases of length 2..4 (`os`, `io`, `tcp`, …). `os` no longer matches `cost`, and `io` no longer matches `function`. CJK aliases keep substring matching; 1-character aliases stay exact.
  - Android standalone OCR thumbnails honor EXIF orientation via `android.media.ExifInterface` and build off the main thread. Temporary camera photos are still deleted after OCR and thumbnail finish, and `OcrCaptureHelper.java` still has zero `Log.` calls. `studyLoadingOverlay` is hidden on StudyLedger load, renderer, and engine-startup failure paths. Remaining hardcoded English status/error strings in `activity_main.xml` and `MainActivity.java` moved into `values/strings.xml` and `values-zh-rCN/strings.xml`.
  - Added 5 regression tests, bringing the suite to 1034. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged. `backupProvider` remains `org.bouncycastle:bcprov-jdk15to18:1.87`.

- Phase 9 StudyLedger claim grounding on MCP and web UX hardening:
  - Added read-only `study_verify_claim` to the opt-in StudyLedger MCP bridge. The tool accepts exactly one of `claim` or `text`, optional integer `limit` in `[1, 20]` (default 5), rejects unknown/forbidden arguments, binds `Access` with `bind_study_access` to the process course, runs deterministic `ground_claim` / `ground_claims` with the server clock, and sanitizes the full payload so `reflection` and locked fields cannot leak through citations.
  - Hardened StudyLedger web grounding: `/api/study/ground-claim` sanitizes the response and echoes the request course; the search-page card clears stale results on course switch, ignores duplicate in-flight submits, and rejects empty or oversized claims before posting.
  - Added 6 regression tests, bringing the suite to 1029 after merging main. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged. `backupProvider` remains `org.bouncycastle:bcprov-jdk15to18:1.87`.

- Phase 8 submission-bundle hardening, StudyLedger asset inlining, and offline sync/grounding coverage:
  - `scripts/export_submission_bundle.py` now refuses directory exports onto the repository root, a parent of the root, or inside `.git`; overwriting a non-empty directory requires `--force`. `.env.*` files are excluded while `.env.example` / `.env.sample` stay allowed. `SECRET_RE` also matches common LLM/cloud/VCS keys and extra private-key headers. Coverage HTML is excluded via `htmlcov` so ordinary documentation `html/` folders remain. `--verify` re-hashes every exported file against `SUBMISSION-MANIFEST.json` and exits non-zero on mismatch.
  - `StudyWebApp.render_index_html()` substitutes `/*__STUDY_UI_CSS__*/` and `/*__STUDY_UI_JS__*/` with a single replacement so a marker inside an asset cannot duplicate the inline payload.
  - Added 10 regression tests, bringing the suite to 1018. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged. `backupProvider` remains `org.bouncycastle:bcprov-jdk15to18:1.87`.

- Parallel test runner isolation for SQLite concurrent writers:
  - Added `test_invariants` to `_SERIAL_ISOLATED_MODULES` in `scripts/run_tests_parallel.py` so `ConstraintAndConcurrencyTests` no longer contend with other worker processes on Windows CPU/NTFS locks.
  - Relaxed only the wall-clock ceilings in `tests/test_concurrency_and_scale.py` (`join` timeout and elapsed limit are platform-aware) and joined every worker before asserting none are alive, so a Windows timeout cannot leak an open `stress.db` handle. Correctness, integrity, schema, and lock-error assertions are unchanged.

- Sync bundle round-trip integrity for integral floating-point timestamps:
  - Native Android export now writes `mobile_runtime.export_sync_bundle_json()` unchanged. The previous `org.json.JSONObject` reserialize rewrote values such as `1798565094.0` to `1798565094` and made a freshly exported file fail SHA-256 verification.
  - StudyLedger `POST /api/study/sync/export` still returns the bundle object for existing callers and also returns `bundle_json` from `dump_sync_bundle`. The web panel downloads and reimports that exact text, sending the JSON string to preview/apply so the browser does not rewrite numbers. Tamper detection stays strict; checksums are never recomputed to paper over a rewrite.
  - `dump_sync_bundle` falls back to compact JSON when pretty-printed output would exceed the 1 MiB import limit, so every valid exported bundle can be reimported.
  - Added 3 regression tests, bringing the suite to 1004. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged.

- Native Android offline sync UI and StudyLedger sync-panel hardening:
  - Added standalone **Recall & Decay** actions that export a sync bundle with `ACTION_CREATE_DOCUMENT` and open one with `ACTION_OPEN_DOCUMENT`. Import uses a bounded 1 MiB streaming UTF-8 reader, shows a read-only new/identical/conflict preview, defaults the conflict policy to `skip`, and applies only after explicit confirmation. Document I/O stays off the main thread. Cancellation, Activity recreation, invalid UTF-8, oversized files, and tampered bundles fail closed. The app adds no storage permissions or network access, never logs bundle contents or operator tokens, and never overwrites confirmed/permanent local memories. Existing `ACTION_SEND` Share-to-StudyLedger behavior is unchanged.
  - Hardened the StudyLedger web sync panel: the displayed preview is invalidated when import content or course changes or a new file is loaded; switching courses clears sync state; file size is checked before the whole file is read; export/preview/apply ignore a second click while a request is running. Desktop export/preview/apply endpoints are unchanged.
  - Added 5 regression tests, bringing the suite to 1001. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged. `backupProvider` remains `org.bouncycastle:bcprov-jdk15to18:1.87`.

- StudyLedger Sync Bundle web API, UI panel, and Android apply wrapper:
  - Added token-protected `POST /api/study/sync/export`, `POST /api/study/sync/preview`, and `POST /api/study/sync/apply` in `study_web.py`, guarded by the same `X-LM-Operator-Token` + CSRF + Origin / `Sec-Fetch-Site` checks as other StudyLedger POST endpoints. Export accepts an optional integer `limit` in `[1, 500]` (booleans rejected) and optional `since`, then calls read-only `export_sync_bundle(...)`. Preview accepts a bounded `{bundle}` payload, rejects tampered SHA-256 with HTTP 400, and returns `{counts: {new, identical, conflict}, items}` without mutating the database or creating lazy tables. Apply validates `conflict_policy` (`skip` / `keep_local` / `record_as_point`) and never overwrites confirmed/permanent local memories.
  - Added a compact **手机↔电脑离线同步包（Sync Bundle）** panel on the StudyLedger ledger view: one-click `.json` export, file picker / JSON paste, read-only preview pills, conflict-policy selector, and idempotent import. Every rendered field goes through `esc(...)`.
  - Added `mobile_runtime.apply_sync_import(...)` next to the existing Android export/preview wrappers. The helper is stdlib-only and never logs bundle contents or operator tokens. `backupProvider` remains `org.bouncycastle:bcprov-jdk15to18:1.87`.
  - Added 6 regression tests, bringing the suite to 996 after merging PR #39 and PR #45. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged.

- CI and test suite acceleration (zero new dependencies, zero skipped tests):
  - Added stdlib-only LPT parallel runner `scripts/run_tests_parallel.py` (Windows `spawn`-safe, auto workers `<= 4` via `--jobs` / `LM_TEST_JOBS`) and wired it into `scripts/verify_all.py` and `scripts/ci.sh` (with `--jobs 1` serial fallback).
  - Lowered `HTTPServer.serve_forever` shutdown poll interval from default `0.5s` / `0.05s` to `0.01s` across 23 test files to eliminate idle teardown latency.
  - Enabled pip caching in `.github/workflows/ci.yml` and `.github/workflows/android-apk.yml`, added Gradle cache in `android-apk.yml`, combined `:app:checkBackupInterop` + `assembleDebug` into a single Gradle invocation (eliminating 2 redundant cold-JVM builds), skipped redundant `pip -U` and `apt-get` calls when already installed, and passed `--no-build-isolation` / `--no-isolation` in `scripts/check_packaging.sh` when setuptools/wheel are present.
  - Added 2 regression tests in `tests/test_verify_all.py`, bringing the suite to **990 tests**. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged.

- Direction 2 experiment templates, Plan B quota/hygiene validator, and OPPO real-device benchmark harness:
  - Added `examples/study_corpus_template.json` and `examples/study_pilot_template.json` (strictly `template_unfilled` placeholders with `p_value: null` and zero fabricated numbers).
  - Added `check_plan_b_quotas`, `format_quota_markdown`, `format_benchmark_markdown`, and CLI `--check-quotas` to `src/layered_memory/study_eval.py` (enforcing Plan B Section 6.2 quotas, placeholder detection, and PII/secret scanning without echoing raw sensitive text).
  - Added isolated `POST /api/study/eval/benchmark` (`study_web.py`), `mobile_runtime.run_on_device_benchmark(...)`, and an in-app **端侧规模压测（delete vs WAL）** panel with one-click Markdown copy in `study_ui.html`.
  - Added `scripts/oppo_device_bench.py` (real-device `adb` hardware/APK/DB/cold-start probe + optional forwarded scale benchmark with `<=12`-key `device_meta` summary cap, `1..5` count validation, and `LM_STUDY_TOKEN` env fallback, plus explicitly labeled `--mode host-baseline`) and `docs/EXPERIMENTS-GUIDE.md`.
  - Sanitized backticks and newlines in `format_benchmark_markdown()` and `format_oppo_bench_markdown()` inline device metadata spans.
  - Added 12 regression tests across `tests/test_study_eval.py`, `tests/test_study_web.py`, `tests/test_android_standalone_scaffold.py`, and `tests/test_oppo_device_bench.py`. After syncing with `main` (PR #31 / #40 / #41 / #42 / #43), the suite now has **988 tests**.

- Zero-dependency portable offline sync bundles for Phone ↔ Desktop:
  - Added `src/layered_memory/sync_bundle.py` with read-only `export_sync_bundle`, `verify_sync_bundle`, and `preview_sync_import`, plus `apply_sync_import` that records new L1 memories through public `MemoryService.record_point` / `consolidate`. Bundles use `format_version: 1`, `schema_version: 4`, and a SHA-256 over canonical sorted JSON of `items`. Forgotten, expired, out-of-scope, and permission-gated memories are excluded. Confirmed/permanent local memories are never overwritten; `conflict_policy` is `skip`, `keep_local`, or `record_as_point`. Applying the same bundle twice writes nothing on the second pass.
  - Wired CLI `export-sync` / `import-sync` (`--dry-run` preview by default, `--apply` + `--conflict-policy`), read-only MCP tools `memory_export_sync_bundle` / `memory_preview_sync_import`, and Android standalone `mobile_runtime.export_sync_bundle` / `preview_sync_import`.
  - Added 10 regression tests, bringing the suite to 976. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged.

- StudyLedger read-only claim grounding, concurrency stress, and core-ops benchmark:
  - Added `POST /api/study/ground-claim` in `study_web.py`, guarded by the same `X-LM-Operator-Token` + CSRF + Origin / `Sec-Fetch-Site` checks as other StudyLedger POST endpoints. The handler validates a non-empty `claim` (max 2000 characters) and optional integer `limit` in `[1, 20]` (booleans rejected), then calls read-only `ground_claim(...)` against the local `MemoryService` and returns `verdict`, `confidence`, `matches`, and `contradictions` without mutating the database or creating lazy tables.
  - Added a compact **声明核验（Grounding）** card on the StudyLedger search view so desktop and Android standalone users can paste a note or errata claim and inspect the verdict pill plus L1 evidence snippets. Every rendered field goes through `esc(...)`.
  - Added `tests/test_concurrency_and_scale.py` for threaded `record_point` + `consolidate` + `search` + `ground_claim` + `preview_decay` + `doctor` under DELETE and WAL, requiring no unhandled `database is locked`, `PRAGMA integrity_check == "ok"`, `application_id == 0x4D454D33`, and `user_version == 4`.
  - Added stdlib-only `scripts/bench_core_ops.py` (`--counts 100,500`, `--json`, `--markdown`) that measures live p50/p95 latencies in an isolated `TemporaryDirectory` and never opens a user database.
  - Added 6 regression tests, bringing the suite to 966. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged.

- Deterministic invariant fuzzing and CJK/English grounding quality:
  - Added `tests/test_invariants_fuzz.py`, a stdlib `random.Random(seed)` property suite over `MemoryService` and read-only grounding. After randomized record/consolidate/confirm/edit/forget/ticket/attest/decay sequences it checks `PRAGMA application_id == 0x4D454D33`, `PRAGMA user_version == 4`, and doctor `status == "ok"`; multi-principal search/`ground_claim`/`memory_provenance` isolation; staged 30/45/60/75/90-day decay monotonicity with permanent-pin survival; ticket and attestation replay rejection; and grounding read-only purity (no row mutation, no lazy companion tables).
  - Strengthened `src/layered_memory/grounding.py` CJK phrase alignment and bilingual fact normalization: `2026年12月` matches `2026-12`, `50%` matches `0.5` and `百分之五十`, and Chinese cues `并非` / `不再` / `禁用` / `停用` / `改用` flip polarity. Near-name CJK claims such as `南京大学` vs `北京大学` no longer count as supported. Public `ground_claim` / `ground_claims` / `memory_provenance` APIs and verdicts are unchanged.
  - Added 7 regression tests, bringing the suite to 960. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged.

- Repository LF guard and Android standalone offline share/grounding:
  - Added a root `.gitattributes` that keeps source, docs, and config files on LF, Windows `*.bat` / `*.ps1` on CRLF, and common binaries marked binary. Hash-pinned `src/layered_memory/service.py` and `upstream/layered_memory.py` stay `-text` so their CRLF SHA-256 bytes are unchanged. Original zip tests `tests/test_layered_memory.py` and `upstream/test_layered_memory.py` were normalized to LF.
  - Added `tests/test_repo_hygiene.py` to lock the attribute rules and scan tracked `.py` / `.java` / `.md` / `.sh` / `.yml` files for unexpected CRLF.
  - Android standalone `ACTION_SEND` still records/consolidates shared text in Capture, and can place the same text into StudyLedger draft via `window.__studyReceiveNativeInput("share", text)` when StudyLedger is active or the operator taps **Send to StudyLedger Draft**.
  - Added on-device `mobile_runtime.verify_claim(...)` over stdlib `grounding.py` and a **Verify Claim (Grounding)** control on Recall & Decay. Shared text, OCR/voice text, claim text, passwords, and operator tokens stay out of Logcat.
  - Encrypted backup UX now names the `.lmb` file in the export button, hint, and success status. `backupProvider` remains `org.bouncycastle:bcprov-jdk15to18:1.87`.
  - Added 3 regression tests, bringing the suite to 953. Package version remains 0.4.2; `service.py` and `upstream/layered_memory.py` are unchanged.

- Added a zero-dependency deterministic memory provenance and claim grounding engine (`src/layered_memory/grounding.py`). `ground_claim`, `ground_claims`, and `memory_provenance` are strictly read-only, Access-scoped, and L1-safe: they never write the database, never create `memory_links` or `memory_audit_log`, and never leak L2 field values, other-owner rows, or inaccessible ids. Multi-sentence `text` splits on English `. ! ?` and Chinese `。！？` plus newlines. Verdicts are `supported`, `weakly_supported`, `contradicted`, or `ungrounded`, using public `tokens` / `relevance` plus deterministic polarity and numeric/version/port/date conflict signals. Wired CLI `ground-claim` / `provenance`, local Web `POST /api/grounding/verify` and `GET /api/grounding/provenance`, MCP `memory_ground_claim` / `memory_provenance`, and workbench capability `"grounding": true` without adding a panel. Added 9 regression tests, bringing the suite to 950. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.

- Android standalone OCR lifecycle, offline voice preference, and WebView self-healing (PR #37 follow-up):
  - Saved/restored `OcrCaptureHelper.pendingPhoto` across Activity recreation with canonical path confinement inside `cacheDir/ocr_captures/`, skipped premature cleanup during configuration changes or background recreation, and swept stale `board_*.jpg` leftovers on startup.
  - Added `RecognizerIntent.EXTRA_PREFER_OFFLINE = true` to `startVoiceInput()` and documented dependence on the device's offline Chinese speech pack.
  - Updated `MainActivity.configureStudyView()` `onRenderProcessGone` to remove, destroy, and clear the dead `studyView` so re-selecting the tab rebuilds it cleanly.
  - Added 1 regression test in `tests/test_android_standalone_scaffold.py`. The suite now has **941 tests**.

- Android standalone StudyLedger + offline Chinese OCR / voice capture (`android-standalone/`, `src/layered_memory/study_web.py`, `study_ui.html`):
  - Added `require_ui_token=True` bootstrap protection (`401 Unauthorized` on anonymous/invalid token, `403 CSRFError` on duplicate token headers) and `create_study_server(...)` helper to `study_web.py`.
  - Embedded `StudyWebApp` (`android_standalone_offline`) inside `mobile_runtime.py` (`start_study_server`, cleaned up in `stop_server`, reported in `runtime_status`) sharing the on-device `layered_memory.db` and `memory.study.db` pair included in encrypted `.lmb` backups.
  - Added default **StudyLedger** tab in `MainActivity.java` with minimal `StudyAndroid` JS bridge, bundled offline Google ML Kit Chinese OCR (`com.google.mlkit:text-recognition-chinese:16.0.1`) via app-private `FileProvider` cache (deleted immediately after OCR), and Android native `RecognizerIntent` (`zh-CN`) voice transcription feeding directly into StudyLedger's local desensitized draft extraction pipeline (`window.__studyReceiveNativeInput`).
  - Added 3 regression tests across `tests/test_study_web.py` and `tests/test_android_standalone_scaffold.py`. The suite now has **940 tests**.

- Android standalone backup and workbench privacy
  - Export encrypted desktop-compatible `.lmb` archives through Android’s document picker. Validate the database pair, encrypt privately, and check the saved bytes on readback.
  - Give local primary-only tar snapshots unique `.tar.gz` names and verify them before publication. Existing archives remain untouched.
  - Require a token before serving embedded workbench pages, reject duplicate credentials on protected routes, and keep shared notes out of Android logs.
  - Add a Java-to-Python recovery check to APK CI and 15 regression tests. The suite now has **937 tests**.

- Standalone offline Android APK (`android-standalone/`, `com.layeredmemory.standalone`):
  - Gradle + Chaquopy 17.2 embeds the live `src/layered_memory/` engine (`srcDir` + inspectable `syncLayeredMemoryEngine` copy into `app/build/`, never a second git copy).
  - In-process `mobile_runtime.py` starts Schema v4 `MemoryService` on app-private SQLite (`application_id=0x4D454D33`, `user_version=4`) and serves `layered-memory-web` on loopback.
  - Native Capture / Recall / Workbench tabs, `ACTION_SEND` share target, and ABIs `arm64-v8a` + `x86_64`. The existing `android/` companion is unchanged.
  - `.github/workflows/android-apk.yml` adds `build-standalone-apk` to assemble, `apksigner verify`, and upload `layered-memory-standalone-debug.apk`.
  - Added 5 scaffold tests. Package version remains **0.4.2**. Suite count at that point was **922**.

- Android companion Phase 2 polish (`android/`, `.github/workflows/android-apk.yml`):
  - Connection profiles persist server URL + operator token in `SharedPreferences`, with one-tap `127.0.0.1` / `10.0.2.2` / custom LAN IP, **Test Connection**, and a doctor summary card.
  - Offline queue UX shows pending vs synced counts, inspects pending SQLite rows, clears synced items, and retries failed syncs with per-item errors.
  - Debug APK cleartext HTTP now covers arbitrary RFC1918 LAN IPs; the in-app URL validator still rejects public HTTP hosts.
  - `layered-memory-web` prints the startup `X-LM-Operator-Token` so a phone can paste it.
  - Added GitHub Actions workflow `android-apk.yml` (`workflow_dispatch` plus `android/**` / `web.py` / `web_mobile.html` path filters) that builds, `apksigner verify`s, and uploads `layered-memory-debug.apk` + `SHA256SUMS.txt`. `ci.yml` stays unchanged.
  - Workbench WebView auto-loads after a successful probe, uses software compositing, and reports load / JS / renderer errors instead of a blank pane.
  - Added phone-width `GET /mobile` 10-tab workbench (`web_mobile.html`) so the Android WebView can render all panels without horizontal overflow.
  - If the WebView renderer crashes, the companion falls back to a native 10-tab workbench that calls the same authenticated APIs.
  - Probe success no longer steals the Capture/Offline tabs; connection URL/token are snapshotted on the UI thread before background HTTP; the doctor summary card stays visible after the connection panel collapses. Opening **Connection settings** keeps the panel open so a late probe cannot hide the URL/token fields.
  - Quick-Capture now assigns a unique `source_key` per share/record so a second capture is not rejected with `source_key already belongs to a different point`, and the record/search status line sits above the fold.
  - Offline queue summary stays fully visible after **Sync to Server** (the list scrolls back to the pending/synced counts).
  - Capture and Offline tabs hide the doctor card so share/record status stays above the fold; `/mobile` tabs wrap at phone width instead of scrolling sideways.
  - Expanded Android scaffold tests. Package version remains **0.4.2**.

- Android APK packaging and mobile companion (`android/`, `com.layeredmemory.app`):
  - Added a Gradle-free debug APK build (`android/build_apk.sh`) using SDK 33 `aapt2` / `javac` / `d8` / `zipalign` / `apksigner`.
  - Dual-mode app: workbench WebView, native quick-capture/recall, on-device SQLite offline store with **Sync to Server**, and `ACTION_SEND` share target.
  - Cleartext HTTP limited to loopback / emulator hosts; `adb reverse` is the recommended phone path.
  - Web console now accepts Host/Origin `10.0.2.2`, serves a phone-width workbench layout, and exposes authenticated `GET /api/search` for native clients.
  - Added 8 regression tests for a total of 914. Package version remains **0.4.2**.

- PR #32 follow-up cleanup:
  - Validated `verified_at` via `stamp(verified_at)` in `StudyLedgerService.submit_errata` (`src/layered_memory/study_guardrail.py`) to reject `NaN`/`Inf` and booleans.
  - Deduplicated `_replace_atomic` by importing the shared helper from `src/layered_memory/batch.py` into `src/layered_memory/snapshots.py`.
  - Documented `/api/decay` (`dry_run=False`) in the PR #32 Web read-only guard note below.
  - Added 1 regression test for a total of 906.

- Cross-sector bug fixes and compatibility hardening (without touching `upstream/layered_memory.py` or `src/layered_memory/service.py`):
  - **Zero-dependency mypy compatibility** (`pyproject.toml`): added `[[tool.mypy.overrides]]` with `ignore_missing_imports = true` for optional `cryptography` / `cryptography.*` so `verify_all.py --require-types` passes cleanly without `[backup]` extras while preserving `warn_unused_ignores = true` in CI.
  - **Federation L1 redaction fix** (`src/layered_memory/federation.py`): preserved `summary = None` when `hit.level == "L1"` and `hit.summary is None`, skipped deduplicating redacted hits as `"None"`, and rendered `[L1 summary redacted]` in Markdown output.
  - **Web console read-only & input hardening** (`src/layered_memory/web.py`): enforced `self.read_only` checks across `/api/reset-demo`, live `/api/scenarios/run`, `/api/decay` (`dry_run=False`), `/api/record`, `/api/confirm`, `/api/append-details`, `/api/correct-detail`, `/api/correct-summary`, `/api/attest`, `/api/adopt`, `/api/forget`, `/api/erase-point`, `/api/batch/import` (`dry_run=False`), `/api/graph/link|unlink`, `/api/snapshots/create`, `/api/handoff/import` (`dry_run=False`), `/api/ingest` (`dry_run=False`), `/api/consolidate/apply` (`dry_run=False`), and skipped `record_web_audit` writes in read-only mode. Added `_require_int` / `_require_float` to reject booleans and non-finite `NaN`/`Inf` across `MemoryWebApp.__init__`, `_parse_details`, `/api/record`, `/api/attest`, `/api/consolidate/apply`, `DELETE /api/watches?now=...`, and core int parameters while preserving `TypeError` for non-numeric types.
  - **StudyLedger & MCP numeric validation** (`src/layered_memory/mcp_study.py`, `src/layered_memory/study_guardrail.py`): enforced `math.isfinite(expires_at)` in `_details_from_fields` and used `stamp(now)` across `StudyLedgerService` methods.
  - **SQLite variable-limit chunking** (`src/layered_memory/explain.py`, `src/layered_memory/handoff.py`, `src/layered_memory/packer.py`): chunked `src_id IN (...)` queries at 400 IDs to avoid `sqlite3.OperationalError: too many SQL variables` with `>= 500` visible IDs; preserved deterministic sort order in `handoff._internal_links`.
  - **Snapshot TOCTOU & Windows NTFS replace safety** (`src/layered_memory/snapshots.py`, `src/layered_memory/batch.py`): replaced `mkstemp + unlink` staging in `restore_snapshot` with a private `TemporaryDirectory` and added bounded `win32` `PermissionError` retry around `os.replace`.
  - **Windows console UTF-8 stdout** (`src/layered_memory/cli.py`): added `_write_stdout` fallback to `sys.stdout.buffer` on `UnicodeEncodeError`.
  - Added 10 regression tests for a total of 905.

- Added `points` to list and verify registered encrypted recovery points. Select a point by ID or an inclusive time limit. A damaged selection never silently falls back to an older copy.
- Added preview-first `recover` with a reviewed plan bound to the selected archive, inventory, destination and optional live reference. Operators can require a StudyLedger sidecar or current drill receipt.
- Both restore paths now recheck staged files and publish through an exclusive directory rename. Linux systems with procfs retain the original staging parent during cleanup. Added 65 regression tests for a total of 895. See the [recovery guide](docs/OPERATIONS.md).

- Added independent check and delivery age limits to `monitor-status`, an opt-in strict exit code and Prometheus text output. Read-only probes use saved state without opening backups or sending notifications.
- Added `monitor-retry` to preview and resume pending deliveries without a backup password. It verifies the original configuration, preserves event IDs and never advances the health check timestamp.
- Monitor commands can wait for the state lock. The foreground watcher defers a check on lock contention and rejects inconsistent notification histories. Added 44 regression tests for a total of 830. See the [operator guide](docs/OPERATIONS.md).

- Added `monitor` for scheduled or continuous backup health checks. Persistent incident state suppresses transient failures and supports reminders and confirmed recovery notices. Use `monitor-status` to inspect the last check and outstanding deliveries offline.
- Failed deliveries retry independently in order, including after a restart. Each event has a stable ID for local file and HTTPS receiver deduplication.
- Added optional `auto --lock-wait-seconds` for brief contention with monitoring. Added 67 regression tests for a total of 786. See the [operator guide](docs/OPERATIONS.md).

- Added `health` to verify the managed backup inventory and enforce thresholds for freshness, valid copies, free space, StudyLedger coverage and recovery drills.
- Added `drill` and `auto --drill` for isolated restores, deep diagnostics and rollback tests before automatic pruning. Interrupted drills are retried without waiting for the next backup.
- Added structured backup failure events on stderr with optional private JSON files and opt-in HTTPS delivery. The Windows verification gate now identifies failed tests without including private subtest values in annotations. Added 54 regression tests for a total of 719. See the [operator guide](docs/OPERATIONS.md).

- Added due-aware encrypted backups via `auto`, foreground scheduling via `--watch`, and opt-in automatic pruning after a verified backup. Retention combines recent, daily, weekly, monthly and minimum-age rules.
- Added `prune` for registered archives and `retire` for manual originals after verified rekey. Both preview by default and recheck the reviewed plan before removal. Added 59 regression tests for a total of 665. See the [operator guide](docs/OPERATIONS.md).

- Added `layered-memory-backup rekey` to upgrade plaintext backups or rotate passwords. The new encrypted copy is verified before publication and preserves the original manifest and SQLite bytes.
- Added `plan --against` and guarded `restore --against --expect-plan`. Aggregate reports cover both databases. Stale plans and detected reversals of deletion or access restrictions stop publication. Added 45 regression tests for a total of 606. See the [recovery drill](docs/OPERATIONS.md).

- Added authenticated encrypted `.lmb` archives via `layered-memory-backup --encrypt` or `--password-file` on each subcommand. Optional `[backup]` installs cryptography for Argon2id and AES-256-GCM. Old plaintext backups remain readable.
- StudyLedger now commits paired changes in an attached SQLite transaction, including course imports and relay history. Workspace and quiz reads share a consistent snapshot. Paired commit markers detect divergent WAL files in writes, backup, restore and doctor. See [recovery instructions](docs/OPERATIONS.md). Added 34 tests for a total of 561.

- Upgraded the offline Local Web UI workbench to expose the Phase 15–18 operator subsystems (`src/layered_memory/web_ui.html`, `web_ui.py`, `web.py`). The tabbed console now has 10 panels: the existing Overview, Packer, Timeline, Policy, Graph, and Handoff views plus Explain / Why-Not (`GET /api/recall/explain`, `GET /api/recall/why-not`), Staging Review Queue (`GET /api/staging/proposals`, `POST /api/staging/propose`, dry-run-first `POST /api/staging/review`), Federation (`GET /api/federation/sources`, `GET /api/federation/recall`, `POST /api/federation/pack`), and Watchlist & Alerts (`GET /api/watches`, `GET /api/watches/evaluate`, `POST /api/watches`, `POST /api/watches/remove`, `DELETE /api/watches`). Dynamic API content stays on `textContent` / `document.createElement`. `--read-only` hides mutating propose/review-apply/watch add/remove controls while listing and dry-run preview remain available. `GET /api/workbench/capabilities` still never opens the database and now reports all 10 panels, server `read_only` mode, and the registered `federated_sources` count. Fresh-DB capability and list calls do not create `memory_proposals` or `memory_watches`. Added 3 regression tests, bringing the suite to 527. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency deterministic memory watchlist, saved-query, and proactive alert engine (`src/layered_memory/watch.py`). Companion table `memory_watches` is created lazily on write only. `list_watches`, `evaluate_watches`, and doctor never create the table. Supported rules are `query_match`, `expiring_soon`, `unconfirmed_ratio`, `pending_proposals`, and `secret_hygiene`. Evaluation is Access-scoped and L1-safe: alerts never leak L2 field values, other-owner rows, or raw secret text. Re-adding the same `(owner, project, session, name)` upserts and returns `updated: true`. Writes record metadata-only `watch_add` / `watch_remove` audit events. Wired CLI `watch-add` / `watch-list` / `watch-remove` / `watch-check`, local Web `GET/POST/DELETE /api/watches`, `POST /api/watches/remove`, and `GET /api/watches/evaluate`, MCP `memory_list_watches` / `memory_evaluate_watches` / `memory_add_watch` / `memory_remove_watch`, workbench capability `watches`, and a read-only doctor `watches.counts` check. Added 6 regression tests, bringing the suite to 524. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency read-only multi-database federation, recall fusion, and context pack engine (`src/layered_memory/federation.py`). Every source is opened strictly read-only (`mode=ro` + `query_only`); missing files are never created. `federated_recall` fuses Access-scoped L1 hits with RRF (`k=60`) or per-source weighted normalization, deterministic tie-breaking, and optional near-duplicate collapse (`also_in_sources`). `federated_pack` reuses `packer.estimate_tokens` and keeps `used_tokens <= budget_tokens` with source attribution and XML escaping. Wired CLI `federated-recall` / `federated-pack`, local Web `GET /api/federation/sources`, `GET /api/federation/recall`, and `POST /api/federation/pack` (startup `--federated-source alias=path[:weight]` only; callers cannot pass raw paths), MCP `memory_federated_sources` / `memory_federated_recall` / `memory_federated_pack` (allowed under `--read-only`; clients cannot override owner/permissions/`now` or pass paths), and workbench capability `federation`. Added 10 regression tests, bringing the suite to 518. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency guarded memory staging, change-set proposal, and batch review engine (`src/layered_memory/staging.py`). Companion table `memory_proposals` is created lazily on write only. `list_proposals`, `get_proposal`, doctor, and dry-run review never create the table. Proposals scan text with `policy.scan_text` and store rule IDs plus counts only. Identical pending fingerprints deduplicate. `review_proposal` defaults to dry-run; approve is blocked when secret/PII findings exist unless `allow_secrets=True`. Execute applies `remember` / `correct_summary` / `forget` / `graph.link` and writes metadata-only `proposal_create` / `proposal_approve` / `proposal_reject` audit events. Wired CLI `propose` / `proposals` / `review-proposal`, local Web `GET /api/staging/proposals`, `POST /api/staging/propose`, and `POST /api/staging/review`, MCP `memory_list_proposals` / `memory_propose` / `memory_review_proposal`, workbench capability `staging`, and a read-only doctor `staging.pending` count. Added 8 regression tests, bringing the suite to 508. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency explainable recall debugger and retrieval score breakdown engine (`src/layered_memory/explain.py`). `explain_recall` and `why_not` are strictly read-only, Access-scoped, and L1-safe: they never write the database, never create `memory_links` or `memory_audit_log`, and never leak L2 field values, other-owner rows, or inaccessible ids. Scoring mirrors public search (`tokens` / `relevance`, retention ladder, confirmation grouping) and reports lexical, recency, confidence, graph-hop, and superseded factors plus structured exclusion reasons. Wired CLI `explain-recall` / `why-not`, local Web `GET /api/recall/explain` and `GET /api/recall/why-not`, and MCP `memory_explain_recall` / `memory_why_not` (allowed under `--read-only`; clients cannot override owner/permissions/`now`). Added 7 regression tests, bringing the suite to 500. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Upgraded the optional zero-dependency Local Web UI into an offline workbench (`src/layered_memory/web.py`, `web_ui.html`, `web_ui.py`). Existing remember/recall/confirm/forget/scopes/search console features, strict CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and CSRF/token/Origin checks stay in place. New tabbed panels call the authenticated Doctor, audit verify, packer, timeline/digest, policy check/scan, graph recall/neighbors, read-only consolidate plan, handoff export/verify, and L1 Markdown export APIs. Dynamic API and memory content is rendered with `textContent` / `document.createElement`. Added authenticated read-only `GET /api/workbench/capabilities` (`allow_nan=False`, no DB access) listing enabled modules and routes. Added 4 regression tests, bringing the suite to 493. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency verified multi-agent handoff packet engine (`src/layered_memory/handoff.py`). Export is strictly read-only, Access-scoped, and L1-only: it never writes the database, never creates `memory_links` or `memory_audit_log`, never leaks across owners/projects/sessions/expired/forgotten memories, and never exports L2 or evidence text. Optional `query` / `scopes` and `budget_tokens` (via `packer.estimate_tokens`) select active memories; visible `supersedes` edges suppress obsolete items when `memory_links` exists. `policy.redact_text()` runs by default so raw credentials cannot cross agent boundaries. Packets use schema `layered-memory.handoff.v1`, include internal links whose both endpoints were selected, and carry a canonical SHA-256 `integrity_sha256`. `verify_handoff_packet` rejects tampering, bad schema, NaN/Inf, NUL bytes, and payloads over 1 MiB. Import always verifies first, defaults to dry-run with zero writes, skips duplicates by deterministic content fingerprint, and on execute writes under the caller `Access`, optionally recreates internal links, and records one count-only `handoff_import` audit event. Wired CLI `handoff export|verify|import` (import defaults to dry-run unless `--execute`), local Web `POST /api/handoff/export|verify|import` (inline packet only), and MCP `memory_handoff_export` / `memory_handoff_verify` / `memory_handoff_import` (`dry_run=false` blocked under `--read-only`; clients cannot override owner/permissions/`now`). Added 6 regression tests, bringing the suite to 489. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency declarative policy, retention quota, and secret/PII hygiene guard (`src/layered_memory/policy.py`). Evaluation is strictly read-only, Access-scoped, and L1-safe: it never writes the database, never creates `memory_links` or `memory_audit_log`, and never echoes raw secret values or L2 text in findings. `scan_text` / `redact_text` detect OpenAI/Anthropic-style `sk-` keys, GitHub tokens, AWS access keys, PEM private-key blocks, Bearer/JWT tokens, and `password=` / `api_key=` assignments. `evaluate_policy` checks `max_memories`, per-scope quotas, unconfirmed ratio, required expiry, max TTL, L1 secret patterns, and an optional read-only audit hash chain. Wired CLI `policy check` / `policy scan`, local Web `POST /api/policy/check` and `POST /api/policy/scan`, and MCP `memory_policy_check` / `memory_policy_scan` (allowed under `--read-only`; clients cannot override owner/permissions/`now`). Added 8 regression tests, bringing the suite to 483. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency episodic timeline, deterministic session digest, and decay forecast engine (`src/layered_memory/timeline.py`). Timeline and digest are strictly read-only, Access-scoped, and L1-summary-only: they never write the database, never create `memory_links` or `memory_audit_log`, and never return raw L2 field values or secrets. `build_timeline` groups visible memories into UTC day (`YYYY-MM-DD`) or ISO week (`YYYY-Www`) buckets; `build_digest` reports counts, deterministic CJK+English top terms, soon-to-expire memories, read-only graph hubs, and owner-scoped audit action counts. Wired CLI `timeline` / `digest`, local Web `GET /api/timeline` and `GET /api/digest`, and MCP `memory_timeline` / `memory_digest` (allowed under `--read-only`; clients cannot override owner/permissions/`now`). Added 7 regression tests, bringing the suite to 475. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency idempotent structured ingestion and L1 Markdown knowledge-base exporter (`src/layered_memory/ingest.py`). Markdown (`##`/`###` headings, bullets, optional `key: value` lines) and JSONL (`summary` plus optional `key`/`tags`/`confidence`/`evidence`) parsers enforce a 1 MiB cap and reject NUL / invalid UTF-8. Ingest defaults to dry-run with zero DB writes and does not create `memory_audit_log` or `memory_links`; execute requires write permission, binds created memories to the bound `Access`, skips duplicates by normalized key or summary fingerprint, and records one privacy-safe count-only `ingest` audit event. `export_markdown` is read-only, Access-scoped, and L1-summary-only. Wired CLI `ingest` / `export-md`, local Web `POST /api/ingest` and `GET /api/export/markdown`, and MCP `memory_ingest_text` / `memory_export_markdown`. Added 7 regression tests, bringing the suite to 468. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency deterministic token-budget context packer and prompt composer (`src/layered_memory/packer.py`). Packing is strictly read-only, Access-scoped, and L1-summary-only: it never writes the database, never creates `memory_links` or `memory_audit_log`, and never returns raw L2 field values or secrets. A pure-Python CJK+English estimator keeps `used_tokens <= budget_tokens` for markdown, XML, and JSON. Optional `include_graph` expands via `MemoryGraph.graph_recall`; visible `supersedes` edges suppress older candidates without mutating links. Wired CLI `pack`, local Web `POST /api/pack`, and MCP `memory_pack_context` (allowed under `--read-only`; clients cannot override owner/permissions/`now`). Added 10 regression tests, bringing the suite to 461. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency deterministic memory deduplication, conflict detection, and guarded consolidation advisor (`src/layered_memory/consolidate.py`). Planning is read-only and Access-scoped; CJK+English Jaccard/cosine clustering picks a deterministic winner; conflicts come from visible `contradicts` edges and key/topic/polarity clashes. `apply` defaults to dry-run and does not create `memory_links` or `memory_audit_log`; execute writes `supersedes` edges, optional forgets, and one privacy-safe `consolidate` audit event with counts only. Wired CLI `consolidate plan|apply`, local Web `GET /api/consolidate/plan` and `POST /api/consolidate/apply`, and MCP `memory_consolidate_plan` / `memory_consolidate_apply`. Added 11 regression tests, bringing the suite to 451. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency portable verified snapshot engine (`src/layered_memory/snapshots.py`) that writes `.tar.gz` bundles containing only `manifest.json` and `memory.sqlite`. Creation uses the SQLite Online Backup API, manifests stay privacy-safe, verification rejects path traversal / links / extra members / oversized payloads, restore is atomic with an optional pre-restore backup, and `diff_snapshots` reports structural count deltas only. Wired CLI `snapshot create|verify|restore|diff`, local Web `/api/snapshots` list/create/verify confined to `snapshots_dir`, and MCP `memory://snapshot-readiness`. Added 11 regression tests, bringing the suite to 440. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency append-only tamper-evident audit log (`src/layered_memory/audit.py`) with companion table `memory_audit_log`, SHA-256 hash chaining, `BEGIN IMMEDIATE` concurrent appends, owner-scoped query/export, and a deterministic `manifest_sha256`. Wired CLI (`audit list` / `verify` / `export`, while keeping raw `audit --memory-id`), local Web `/api/audit/...` endpoints, MCP `memory_audit_events` plus `memory://audit`, and a privacy-safe doctor `audit.chain` check that stays silent until the table exists. Detail payloads store bounded metadata only. CLI dry-run import/decay no longer writes the audit table, and concurrent appends retry SQLite lock/busy errors. Added 11 regression tests, bringing the suite to 429. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a zero-dependency memory graph module (`src/layered_memory/graph.py`) with typed links in companion table `memory_links`, bounded path search, and multi-hop `graph_recall`. Wired CLI (`link` / `unlink` / `neighbors` / `graph-recall`), local Web `/api/graph/...` endpoints, MCP tools (`memory_link`, `memory_unlink`, `memory_neighbors`, `memory_graph_recall`), and a privacy-safe doctor check that stays silent until the graph table exists. Visibility, expiry, scope, and L1 redaction still go through public `MemoryService` APIs. Added 13 regression tests, bringing the suite to 418. Package version remains 0.4.2; `service.py` and `upstream/` are unchanged.
- Added a reproducible CJK + English retrieval-quality benchmark (`scripts/eval_retrieval.py`) with `nDCG@k`, `MRR`, `Recall@k`, `Precision@k`, and `scope_leakage_rate`, plus `--json` / `--k` / `--assert-thresholds`. The deterministic fixture currently scores nDCG@10 1.000000, MRR 1.000000, Recall@10 1.000000, Precision@10 0.105556, and scope leakage 0.0. Added multi-process SQLite contention/WAL/JSONL recovery tests and a seeded security fuzz suite for search, MCP stdio, doctor, and the local Web API.
- Fixed doctor/`layered-memory doctor --json` accepting non-finite `--now` (`nan`/`inf`) and emitting non-standard `NaN`/`Infinity` JSON. `run_doctor` now requires a finite timestamp, JSON output uses `allow_nan=False`, and MCP `--now` rejects non-finite clocks. Added 17 regression tests, bringing the suite to 405.
- Added a zero-dependency read-only doctor suite: `layered-memory doctor`, `GET /api/health/doctor`, and MCP `memory://health`. Reports cover SQLite integrity, schema/indexes, WAL/sidecar hygiene, and privacy-safe backlog counts. Memory text, field values, and StudyLedger `reflection` never appear in the report. Added 7 regression tests, bringing the suite to 388.
- Added opt-in StudyLedger MCP bridge (`--enable-study`, optional `--course`) and `--print-client-config` for Cursor, Claude Desktop, Qwen Code, Codex, and generic clients. Study tools/resources stay hidden unless enabled; payloads strip `reflection` and locked fields; client args cannot escalate owner, permissions, course, or `now`. See [docs/MCP.md](docs/MCP.md). Added 13 regression tests, bringing the suite to 381.
- Added optional zero-dependency MCP JSON-RPC 2.0 stdio server `layered_memory.mcp_stdio` (`layered-memory-mcp`) with server-bound `Access`, `--read-only`, tools, read-only resources (`memory://stats`, `memory://recent`, `memory://item/<id>`), and recall/capture prompts. Resources hydrate through `get_memory` and never return field values. `memory_decay_preview` now uses public `preview_decay`. Added 35 MCP regression tests, bringing the suite to 368.
- Fixed StudyGlossary term-cache invalidation for same-length WAL/in-place updates by hashing sidecar bytes instead of relying on mtime/size/header counters that can stay unchanged after a fast checkpoint.
- Added local, unencrypted SQLite backups for all owners with optional StudyLedger data. The new `layered-memory-backup` command creates WAL-aware snapshots, verifies digests and integrity, and restores into a new directory. See the [operator guide](docs/OPERATIONS.md).
- Added `preview_decay`, a read-only service mode, `decay --dry-run` and `--expect-plan`. Both local consoles now preview manual decay and check for changes before applying it. Direct execution remains available for existing callers.
- Added scoped SQLite transactions through `MemoryService.atomic()`, nested savepoints and isolated transaction tickets. CLI, JSONL, console and StudyLedger capture now roll back the point when admission raises an exception.
- Added `import --atomic`, `--dry-run` and matching console actions. Both modes treat service misses as errors. Row failure discards pending placeholders. Replay rejects ambiguous booleans and non-integer IDs and versions.
- Export performs at most one full search, preserves L1 redaction, separates pinned and ticketed fields and reports failed detail reads. Standard output uses one JSON object per line. File output uses atomic replacement and rejects links and live SQLite paths.
- Added `issue_detail_ticket` for callers that do not need search context. Issuance reclaims unused expired tickets. Decay rechecks empty memories after day 90 when the last pinned content expires.
- StudyLedger tracks quiz versions, refreshes automatic concepts after edits, preserves custom concepts and serializes schedule updates. Existing sidecars upgrade on open. Historical unversioned passes require a new attempt before ordinary confirmation. See [migration details](docs/STUDYLEDGER.md#纠错复习与旧库升级).
- Course transfer filters public fields independently per card and strips protected catalog entries. Expired fields no longer suppress other valid fields.
- Added 84 regression tests, bringing the suite to 333. Primary schema v4, package version 0.4.2 and the original upstream file are unchanged.

## Mobile-first UI upgrade, personalized Settings tab, deep audit fixes & PR #11 memos (0.4.2)

Additive bug fixes, interactive UI & mobile micro-framework upgrade, personalized Settings tab, and PR #11 memo cleanups only; **`upstream/` and `service.py` SHA-256 pins, Schema v4 layout, public API, and reserved defaults unchanged**.

### Fixed
- `study_guardrail.py`: `capture_note` handles deduplicated/retried captures idempotently without `IntegrityError` (`deduplicated=True`) and rejects empty stripped `canonical_key`/`question`/`summary`; `correct_note` persists already-committed summary correction logs even when a later `detail_updates` key fails (`partial_error`); `submit_recall_attempt` validates `pass_threshold` is finite within `[0.0, 1.0]` (rejecting booleans); `_build_card_dict` syncs `forgotten` when a card is forgotten directly via `MemoryService`/CLI.
- `study_glossary.py`: `export_course_bundle` strips `reflection` and permission-gated fields from both `memories` and `import_ops` and preserves `canonical_key`; `import_course_bundle` validates `course_id` match when present and registers imported records into sidecar `study_cards` / `review_schedule` with derived fallback concepts (`registered_cards`).
- `study_relay.py`: `export_delta_packet` preserves `canonical_key`, and `apply_delta_packet` registers imported records into target `study_cards` / `review_schedule` (`registered_cards`) with derived fallback quiz concepts (`_fallback_concepts_from_summary`) so relayed notes appear immediately and cannot be trivially passed with a 1-char answer.
- `study_web.py` & `web.py`: rejected non-finite `?now=` query parameters (`NaN`, `inf`, `-inf`) with HTTP `400`; hardened `web.py` `_opt_float`/`_resolve_now`/`/api/reset-demo` to reject `bool`/`NaN`/`Inf`; added strict `_req_str`, normalized `allowed_hosts`, bounded `search/hybrid` `limit` (`1..100`), validated `StudyWebApp.__init__` args, and checked persisted `study_cards` in `seed_demo()` across restarts.
- PR #11 memos: upgraded `StudyGlossary._stat_sig()` to include SQLite header change counter (offset 24..28) and `-wal` stat; extracted shared `write_stdout_utf8` in `study_glossary.py` reused by `study_eval.py` and `study_pilot.py`.

### Added
- `study_guardrail.py` & `study_web.py`: sidecar `study_preferences` table, strict `validate_user_prefs`, and `POST /api/study/preferences` + `POST /api/study/preferences/reset` endpoints (non-sensitive preferences only; synced in bootstrap HTML and `GET /api/study/state`).
- `study_ui.html`: upgraded mobile-first zero-dependency UI & modular micro-framework with 6th **个性化设置** (`#settings`) tab (4 themes: `light`/`dark`/`sepia`/`high_contrast`, font scaling, density, reduce-motion, compact honesty banner, swipe-nav & FAB toggles, pass threshold slider, auto-confirm toggle, search limit, default source/lecture, device name, Markdown permanent-only default, export JSON & reset), partial DOM card search/filter + OCR draft feedback with one-click typo fix (`#btn-apply-ocr-fix`), live correction char-diff badge, due-first review queue + mastery bar + `Ctrl/Cmd+Enter`, 1-tap glossary alias search & inline edit, relay Copy/Download/JSON-file upload, fixed stale state leaks & silent failure toasts, inline SVG icons, `#bn-due-badge`, `#tb-net`, `#fab-capture`, collapsible offline queue, passive horizontal swipe navigation, sticky translucent mobile topbar, `100dvh`, safe-area insets, `touch-action: manipulation`, and `>= 44px` mobile touch targets.
- Added 18 regression tests (**249** tests total) and synced docs.

## Cross-platform compatibility & StudyLedger performance polish (0.4.2)

Additive performance, compatibility, and PR #10 memo refinements only; **`upstream/` and `service.py` SHA-256 pins, Schema v4 layout, public API, and reserved defaults unchanged**.

### Performance (200-card / 10-term local Windows 11 Python 3.13.7 benchmark)
- `study_guardrail.py`: added composite sidecar indexes (`idx_study_cards_owner_course_created`, `idx_review_schedule_owner_course`, `idx_review_attempts_owner_mem_passed`, `idx_review_attempts_owner_mem_id`), batched `_read_memory_rows` (chunked `<= 500`), and batched `forecast_decay` field counts (`get_workspace_snapshot`: `79.07 ms → 10.86 ms`, **7.28x**; `forecast_decay`: `5.12 ms → 1.64 ms`, **3.12x**).
- `study_relay.py`: batched `_public_field_keys_batch` and `_started_map_batch` for delta and Markdown exports (`export_delta_packet`: `1304.24 ms → 910.84 ms`, **1.43x**).
- `study_glossary.py`: stat-coherent `(mtime_ns, size)` per-instance term cache with write invalidation (`20x hybrid_search`: `142.35 ms → 136.72 ms`).
- `study_pilot.py`: cached per-instance HMAC salt bytes (`50x pseudonymize`: `13.27 ms → 0.51 ms`, **26.02x**).

### Compatibility & PR #10 memo polish
- Added `PRAGMA busy_timeout = 10000;` across all sidecar SQLite connectors, bounded Windows `PermissionError` retry around `FileRelayTransport.publish`'s `os.replace`, and UTF-8 stdout fallback (`_write_stdout_utf8`) for non-UTF-8 Windows consoles in `study_eval.py` and `study_pilot.py`.
- `web.py` & `study_web.py`: added `make_http_server` / `format_listen_url` supporting IPv6 literal binds (e.g. `::1` -> `http://[::1]:port/`) and safe small-body (`<= 4 KiB`) draining + `Connection: close` on early 403/400 POST rejections to prevent transient Winsock `WinError 10053` resets.
- `study_ui.html`: cleared `relayExportText`, `pilotSmokeResult`, and `armedEraseId` on course switch; sliced `s.available_courses` before appending; added mobile `font-size: 16px` input rule (iOS auto-zoom fix), `AbortController` fetch timeouts (15s / 45s for smoke), and `Enter`/`Escape` handling on `#input-new-course`.
- `study_eval.py`: clarified `cold_start_ms` as in-process reopen/init latency under warm OS page cache (`cold_start_note`).
- Added 6 regression/compatibility tests (**231** tests total) and synced docs.

## StudyLedger PR #9 follow-up hardening, UX polish & docs refresh (0.4.2)

Additive sidecar refinements, UI polish, and documentation only; **`upstream/` and `service.py` SHA-256 pins, Schema v4 layout, public API, and reserved defaults unchanged**.

### Fixed / Hardened
- `study_ui.html`: stripped sensitive `reflection` before saving drafts to `localStorage` offline queue and added re-entrancy guard (`syncingOffline` + `disabled`) on batch sync.
- `study_ingest.py`: rejected IPv4-mapped IPv6 addresses (`ip_obj.ipv4_mapped`) in `_is_disallowed_ip` and sanitized `lecture_id` / `source_ref` inside `generate_socratic_hint`.
- `study_pilot.py`: evaluated 48h closed-book eligibility on unrounded elapsed seconds (`>= 48.0 * 3600.0`) before rounding display hours.
- `study_web.py`: added strict finite `_opt_float`, `_req_float`, and `_req_int` rejecting JSON booleans (`400`) across numeric endpoints.

### Added
- `study_relay.py`: `get_last_export_cursor()` + `use_cursor` support in `/api/study/relay/delta-export`.
- `study_eval.py`: `cold_start_ms` measurement per benchmark DB and optional `--device-model`/`--device-soc`/`--device-ram`/`--device-os` metadata.
- `study_ui.html`: topbar course workspace switcher & inline new-course creator, side-by-side errata conflict diff cards, incremental relay cursor export controls, and Experiment 3 closed-book quiz + Markdown export form.
- `docs/STUDYLEDGER.md` and refreshed `README.md` / `REVIEW-INDEX.md` / `SECURITY.md` / `ACCEPTANCE-DRAFT.md` / `docs/PRINCIPLES.md`; added 4 regression tests (**225** tests total).

## StudyLedger stateless ingest, Experiment 3 pilot & mobile PWA (0.4.2)

Additive sidecar modules, CLI, and UI/PWA integration only; **`upstream/` and `service.py` SHA-256 pins, Schema v4 layout, public API, and reserved defaults unchanged**.

### Added
- `src/layered_memory/study_ingest.py`: privacy desensitization gate (`sanitize_for_stateless_api` scrubbing secrets, emails, phones, ID cards, student IDs, and reflection lines), pluggable `OcrProvider` / `AsrProvider` / `LlmDraftProvider` protocols, offline `LocalHeuristicDraftProvider` with OCR typo detection, hardened opt-in `OpenAICompatibleStatelessProvider` (HTTPS-only, SSRF IP checks, disabled redirects, bounded responses, secret scrubbing), and progressive L1–L3 spoiler-free Socratic hints with deterministic fallback.
- `src/layered_memory/study_pilot.py` (`layered-memory-pilot`): Experiment 3 de-identified campus pilot telemetry and 48h closed-book A/B harness storing random-salt HMAC-SHA256 participant hashes only (zero raw codes or free-text answers persisted, `p_value=None` descriptive statistics only), plus isolated `synthetic_smoke` mode.
- Integrated `/manifest.webmanifest` (with `manifest-src 'self'` CSP & `Host` validation), explicit `deployment_mode` badge (`loopback_local` vs `lan_bridge_preliminary`), mobile draft-only `localStorage` offline queue, AI draft extraction card, in-place L1–L3 Socratic hints, and Experiment 3 pilot panel into `study_web.py` and `study_ui.html`.
- `tests/test_study_ingest.py` (5 tests), `tests/test_study_pilot.py` (4 tests), and +4 `tests/test_study_web.py` tests (**221** tests total); updated `SECURITY.md`, `scripts/verify_all.py`, and `scripts/check_spdx.sh`.

## StudyLedger delta relay & reproducible eval harness (0.4.2)

Additive sidecar modules, CLI, and UI integration only; **`upstream/` and `service.py` SHA-256 pins, Schema v4 layout, public API, and reserved defaults unchanged**.

### Added
- `src/layered_memory/study_relay.py`: `StudyRelayService` with course-scoped incremental delta packets (`studyledger.delta.v1`, canonical SHA-256 digest via `hmac.compare_digest`, idempotent `packet_id` replay, `record`-only allowlist, tombstoned skip accounting, zero sensitive `reflection` or `scope='user'` leakage), `FileRelayTransport` (path-traversal-safe local transport), and clean Markdown course export (`permanent_only` option).
- `src/layered_memory/study_eval.py` (`layered-memory-eval`): reproducible isolated evaluation harness comparing `NaiveFlatRagBaseline` vs StudyLedger (OCR recurrence, errata hit rate, cross-course Precision@5, 90d prompt token reduction) with explicit `synthetic_smoke` / `external_corpus` labeling plus SQLite `delete` vs `WAL` scale benchmark.
- Integrated `/api/study/relay/delta-export`, `/api/study/relay/delta-import`, `/api/study/relay/markdown`, and `/api/study/eval/smoke` into `study_web.py` and `study_ui.html`.
- `tests/test_study_relay.py` (13 tests), `tests/test_study_eval.py` (7 tests), and +2 `tests/test_study_web.py` tests (**208** tests total); updated `SECURITY.md`, `scripts/verify_all.py`, and `scripts/check_spdx.sh`.
- PR #7 review hardening: moved `/api/study/eval/smoke` outside global `StudyWebApp._lock` and enabled temp-only WAL + `synchronous=NORMAL` in `run_controlled_eval` (fixing Windows NTFS HTTP timeout); widened `test_eval_smoke_endpoint_is_isolated_from_live_db` timeout to `30s`; included `packet_id` and `source_device` in `compute_packet_sha256`; enforced strict `course_id` matching in `apply_delta_packet` and skipped writing import history when `errors` is non-empty so partial failures remain retryable; added symlink rejection and atomic temp-file publish in `FileRelayTransport`; escaped Markdown glossary table pipes/newlines; removed unused `StudyStore.markdownExportText`.

## StudyLedger (Plan B) modules & frontend framework (0.4.2)

Additive sidecar modules and opt-in local frontend only; **`upstream/` and `service.py` SHA-256 pins, Schema v4 layout, public API, and reserved defaults unchanged**.

### Added
- `src/layered_memory/study_glossary.py`: course-scoped bilingual terminology index (`<db_stem>.study.db` sidecar), explainable direct vs glossary-expanded hybrid search preserving `Access`/scope/L1 redaction, and portable JSON course relay bundle export/import.
- `src/layered_memory/study_guardrail.py`: `StudyLedgerService` covering OCR/ASR note capture, dual-column correction with immutable diff logs (preserving `observed`), deterministic errata attestation override, spoiler-free pedagogical guardrail recall check (`1d/3d/7d` independent schedule) gating `confirm_memory`, 5s monotonic ticket sensitive reflection reveal, read-only 30–90d decay forecast, and dual-DB `forget --erase-text` scrubbing.
- `src/layered_memory/study_web.py` + `src/layered_memory/study_ui.html` (`layered-memory-study`): zero-CDN/zero-Node mobile-first 5-view frontend framework (课程与采集 / 双栏纠错与勘误 / 护栏复习台 / 术语与混合检索 / 透明账本与接力) reusing full DNS-rebinding/Origin/token/timeout hardening from `layered_memory.web`.
- `tests/test_study_ledger.py` (14 tests) and `tests/test_study_web.py` (10 tests), bringing suite total to **186** tests; updated `SECURITY.md`, `scripts/verify_all.py`, and `scripts/check_spdx.sh`.
- Security review hardening (PR #6 follow-up): complete sidecar scrubbing on `forget_note(erase_text=True)` (`correction_logs`, `key_concepts_json`, `source_ref`, concept arrays, snapshot filtering), fail-closed `capture_note` reflection permission check, `"[redacted]"` correction logs for protected summary/fields, strictly course-scoped `export_course_bundle`, `record`-only & schema-validated `import_course_bundle`, plus partial DOM 5s ticket countdown updates and two-step confirmation for physical erase in `study_ui.html`.

## Cross-platform & Windows CI polish (0.4.2)

Tests / CI / packaging gates only; **`upstream/` and `service.py` SHA-256 pins, public API, and reserved defaults unchanged**.

### Fixed
- `tests/test_main_module.py`: resolved hardcoded `/workspace/layered-memory` paths dynamically so public GitHub Actions and non-authoring clones pass.
- `tests/test_batch.py`, `tests/test_more_edges.py`, `scripts/check_doc_counts.sh`, `scripts/check_version_sync.sh`: explicit `encoding="utf-8"` file reads for non-UTF-8 Windows locales; NTFS-safe URI test and POSIX-only skip for `scripts/check_packaging.sh` on Windows.
- `src/layered_memory/cli.py` & `src/layered_memory/batch.py`: `_audit_connect` uses RFC 8089 `Path.as_uri()` for Windows drive letters and POSIX special characters.

### Added
- `scripts/verify_all.py` + `tests/test_verify_all.py`: unified cross-platform verification gate (SHA pins, SPDX, version/doc-count sync, secret hygiene, `py_compile`, tests, `mypy`, examples, offline wheel/sdist/venv smoke).
- `.github/workflows/ci.yml`: upgraded `actions/checkout@v7` & `actions/setup-python@v7` and added `windows-latest` job.
- Optional local operator React Web Acceptance Console (`src/layered_memory/web.py`, `src/layered_memory/web_ui.html`, `layered-memory-web`, `tests/test_web_console.py`): strict loopback `Host` (anti-DNS-rebinding, with `--allowed-host` for `--allow-remote`), `Origin`/single `Sec-Fetch-Site`, authenticated read-only `GET /api/state`, non-ASCII-safe token comparison, strict `Content-Length` + 2 MiB cap + `400` param-type errors + `408` read timeout, CSP headers, documented threat model in `SECURITY.md`, live 5s ticket vault, and 6 guided ReAct scenarios (**162** tests).

## Closing polish (2026-12-05 ~13:23–14:02 Asia/Shanghai)

Packaging / typing / docs only; **no** MemoryService default-semantics changes; **no** remotes; `service.py` / `upstream/` SHAs unchanged.

### Fixed
- `batch.py` mypy-clean: permanent-only export path no longer indexes a possibly-null catalog; import `search` op no longer reuses a `dict`-annotated `result` name (false `dict has no attribute point_ids` under mypy).
- Example `batch_roundtrip.sh` falls back to `python -m layered_memory` when the console script is missing; `correct_summary_footgun.sh` uses `read -r`.
- `ci.sh` / `check_morning.sh` compute `SCRIPT_DIR` before `cd` so sourcing `baseline_hashes.sh` works when invoked via bare script name.

### Added
- `scripts/check_types.sh` + `[tool.mypy]` / optional `dev` extra; `make types`; `RUN_TYPES=1` in `ci.sh`.
- `scripts/check_shell.sh` + `make shellcheck`; `RUN_SHELLCHECK=1`; shellcheck-clean scripts/examples.
- Public-release GitHub polish: issue template, PR template, `CODEOWNERS`.
- CI (3.12): types + shellcheck + examples + packaging.
- Gates: `check_types` / `check_shell` / `check_doc_counts` (incl. ACCEPTANCE table sum) / `check_version_sync` / `check_spdx` / `refresh_morning_snapshot` / `bootstrap_dev`; `make verify`.
- Public-repo polish: issue/PR templates, CODEOWNERS, dependabot (Actions), `RELEASING.md`, `CITATION.cff`; SPDX on packaging modules (not pinned `service.py`).
- Packaging smoke: sdist content, installed `py.typed`, installed-wheel `get_memory`/`forget(erase_text=True)`, forget/decay opt-in help locks.
- Examples/docs: LM/python fallbacks; `api_optin_042.py` in `run_all.sh`; CLI `--help` epilog + import ops list; README library snippet; SECURITY/NOTICE/editorconfig tweaks.
- Characterization: permanent-only export, `py.typed` marker, baseline hash pins (**145** tests).
- Morning: live-tree secret-ish scan; snapshot file presence checks for new release files.

Package version remains **0.4.2**.

## Public-prep hour (2026-12-05 ~11:06–12:00 Asia/Shanghai)

Packaging / CI / examples only; **no** MemoryService default-semantics changes; **no** remotes pushed this hour.

### Added / fixed
- `.github/workflows/ci.yml`: Python 3.10–3.13 matrix; examples + packaging smoke on 3.12; `permissions: contents: read`; `workflow_dispatch`; no morning-snapshot dependency.
- `scripts/ci.sh`: checks upstream baseline SHA; allows intentional `service.py` divergence (optional `VERIFY_SERVICE_SHA=1` pin for authoring box).
- `scripts/baseline_hashes.sh`: shared `UPSTREAM_SHA` / `SERVICE_SHA` pins for `ci.sh` + `check_morning.sh`.
- `examples/optin_042.sh` + `examples/run_all.sh`: covers `forget --erase-text`, export `--all-owner` via `get_memory`, and `decay --only-project/--only-session`.
- `CONTRIBUTING.md`, `SECURITY.md`, `Makefile`, `MANIFEST.in` (sdist includes docs/examples/tests/upstream/.github workflow).
- Docs drift: CHANGELOG deferred bullets, batch_roundtrip comment, README CI section, ACCEPTANCE counts / version attribution, PERMISSIONS table join, DESIGN `get_memory` note, PRINCIPLES appendix; packaged-tree note in `docs/MIGRATION.md` (`upstream/` left intact).
- `pyproject.toml` project.urls point at forthcoming `ohGGBob/layered-memory` (no remote pushed this hour).
- Session help: note that outer CLI owns import/export/decay (incl. `--only-*`).
- `SECURITY.md`, `NOTICE`, `.editorconfig`, `docs/MIGRATION.md`; `notes/` pruned from sdist; `examples/README.md` / `scripts/README.md` / `docs/README.md`.
- `batch_roundtrip.sh` asserts queryless `--all-owner` export (`level=ID`).

Package version remains **0.4.2** (no new user-facing API this hour).

## Docs / public-prep (2026-12-05 Asia/Shanghai)

- Added `docs/PRINCIPLES.md` (Chinese paper-like principles).
- MIT `LICENSE` (Copyright 2026 ohGGBob); `pyproject.toml` license → MIT.
- README / DESIGN / PERMISSIONS / REVIEW-INDEX aligned to 0.4.2 (ticket eviction, test count 142, optional APIs).
- `.gitignore` expanded; no remote created in this step.

## 0.4.2 (2026-12-05 ~09:29–10:20 Asia/Shanghai) — opt-in APIs

Still authorized under the morning hour. Defaults unchanged.

### Added
- `forget_memory(..., erase_text=False)` / CLI `forget --erase-text` (needs `conversation:erase`); default still leaves point text.
- `MemoryService.get_memory(access, memory_id)` public by-id fetch when summary-live (Hit level `"ID"`). Export uses it so `--all-owner` no longer needs a matching query for live summaries.
- `run_decay(..., project=None, session=None)` / CLI `decay --only-project` / `--only-session` opt-in filters (exclude user scope; session requires project). Default remains owner-global.

### Docs / tests
- Characterization inverted for export visibility; new locks for erase-text, get_memory, decay filters.
- Package version **0.4.2**.

## 0.4.1 (2026-12-05 ~09:24–10:24 Asia/Shanghai) — morning semantic fixes

User authorized edits to `service.py` for characterized footguns. `upstream/layered_memory.py` remains the pre-change baseline (SHA-256 `9be6b577…`); live `service.py` is intentionally diverged (`bb1306a9…`).

### Changed (MemoryService)
- `correct_summary` / `attest` now require holding the summary `permission` when one is set (deny → `None` / `False`).
- `correct_summary` without `observed_at` **preserves** existing `observed`; only an explicit `observed_at` replaces it.
- `confirm_memory` rejects already-expired (not `_field_live`) fields → `None` (no permanent pin on dead fields).
- `_ticket_for` evicts expired tickets from the in-process map on lookup (behavior-compatible; stops slow map growth).

### Docs / CLI / tests
- CLI help, session help, warnings, `PERMISSIONS.md`, examples updated to match.
- Characterization tests inverted to lock the new deny/preserve/reject behavior.
- `scripts/check_morning.sh` now asserts upstream intact + expected service divergence hash (no longer requires byte identity).
- Package version **0.4.1**.

### Deferred after 0.4.1 (still documented; some later got opt-in APIs in 0.4.2)
- Retention clock still from `started` (future `valid_from` footgun) — **unchanged**.
- Default `forget` still leaves point text; default `run_decay` still owner-global; default non-WAL; L1 `Hit.summary = None` — **defaults unchanged**.
- 0.4.2 later added opt-in `forget --erase-text`, `get_memory` / export-by-id, and `decay --only-*` filters without flipping those defaults.

## Overnight local track (pre-0.4.1; packaging only)

> Historical note: through 0.4.0, `service.py` ≡ upstream. The identity claim below is historical for that track.

### Added
- Package layout: `src/layered_memory/` (`service`, `cli`, `batch`, `py.typed`), `pyproject.toml`, `.venv`, console script `layered-memory`.
- Operator CLI: record/search/confirm/permanent-read/forget/decay/catalog/open-details/read-fields/attest/adopt/erase-point/classify/append/audit/session/correct-detail/correct-summary/import/export.
- Interactive `session` REPL (one process keeps tickets valid).
- JSONL batch import/export via public API only (`batch.py`); documented raw-audit id discovery for `--all-owner`.
- Tests: original 9 + invariants + CLI + session + cli edges + durability + field_ops + subprocess tickets + batch/fuzz + api_edges (**79**).
- Docs: `DESIGN.md`, `REVIEW-QWEN.md`, `PERMISSIONS.md`, `ACCEPTANCE-DRAFT.md`, `REVIEW-INDEX.md`, `NIGHTLOG.md`, `coverage-report/`.
- Examples: `operator_walkthrough.sh`, `correct_summary_footgun.sh`, `batch_roundtrip.sh`.
- CI helpers: `scripts/ci.sh`, `.github/workflows/ci.yml`, `run_tests.sh`.

### Fixed (packaging / CLI only)
- `open-details --token` so tickets starting with `-` are not eaten by argparse.
- Permanent field export uses catalog version (avoids version mismatch).
- Import JSONL parse errors reported per row.


### Stretch 7 (2026-12-05 ~00:41– Asia/Shanghai)
- Batch: shared `_parse_jsonl_line` / `iter_jsonl`; export `not_visible_via_public_api` rows now include a `hint` (at the time: no get-by-id — **superseded by 0.4.2 `get_memory`**; pair `--all-owner` with live summary / permanent fields).
- Tests: +7 batch gap/characterization cases → **86** total.
- Coverage: `batch.py` ~98%, overall ~96%.
- Docs: corrected cloud Origin status (rewrite happened, then reverted to SHA-256 `9be6b577…`; local remains SoT) in `REVIEW-INDEX.md` / `ACCEPTANCE-DRAFT.md`.

### Stretch 8 (2026-12-05 ~00:44– Asia/Shanghai)
- Batch: unsupported-op error now raised from final dispatch (same message); empty-query export fallback covered with stubbed search → **batch.py 100%**.
- Tests: `BatchMissBranchTests`, `test_service_validation.py`, `test_main_module.py` → **96** total.
- Coverage: service ~98%, batch 100%, cli ~99%, overall ~98%.

### Stretch 9 (2026-12-05 ~00:46– Asia/Shanghai)
- Characterization: `tests/test_service_branches.py` (9) chasing residual service branches → service ~99% (only decay stage-60 unreachable break left).
- Clean morning snapshot: `/workspace/layered-memory-morning-snapshot` (no `.venv`).
- Tests **105**; overall coverage ~99%.

### Stretch 10 (2026-12-05 ~00:48– Asia/Shanghai)
- Concurrent decay / multi-handle stress: `tests/test_concurrent_decay.py` (4) — unique retention jobs, stage storm, decay+writers, owner-global footgun lock.
- Morning packet CLI smoke re-verified; snapshot refreshed.
- Tests **109**; coverage still ~99% (1214 only).

### Stretch 11 (2026-12-05 ~00:50– Asia/Shanghai)
- Verified all example scripts on temp DBs; hardened `operator_walkthrough.sh` (mktemp JSON); added `examples/run_all.sh` + optional `RUN_EXAMPLES=1` in `scripts/ci.sh`.
- Seeded stress: `tests/test_stress_seeded.py` (writer/search/decay storm).
- Tests **110**.

### Stretch 12 (2026-12-05 ~00:51– Asia/Shanghai)
- Consistency audit: live ≡ snapshot for acceptance files; service ≡ upstream; no secrets/.venv in snapshot; ACCEPTANCE test table matches 110.
- Added `scripts/check_morning.sh` (cmp + unittest + examples + snapshot hygiene). Fixed `scripts/ci.sh` so `CI OK` prints after optional examples.

### Stretch 13 (2026-12-05 ~00:52– Asia/Shanghai)
- Careful public-API re-read vs tests/docs. New characterizations: search L1 redacts summary; append_details None at +75d while search may still hit. DESIGN search-scoring subsection; tests +110→**112**.

### Stretch 14 (2026-12-05 ~00:55– Asia/Shanghai)
- Operator-facing alignment for stretch-13 findings: CLI `search`/`append` help + session hints; PERMISSIONS/README/walkthrough notes; CLI tests that search JSON may have `summary: null` on L1 and append returns null version at +75d.
### Intentionally not changed
- Documented service footguns (valid_from clock, forget leaving text, correct_summary permission/observed, confirm of dead fields, ticket eviction, owner-global decay).

### Stretch 15 (2026-12-05 ~00:55–00:57 Asia/Shanghai)
- Operator footgun coverage audit vs CLI/PERMISSIONS/README (no service semantics).
- Filled real gaps: forget text-retention, confirm-expired, attest permission skip, catalog non-eviction, decay owner-wide, export `not_visible` help; PERMISSIONS `valid_from` footnote.
- Help lock test → **115** tests. Snapshot refreshed.

### Stretch 16 (2026-12-05 ~00:57– Asia/Shanghai)
- Docs quality pass only (no service / no new tests). Fixed stale README **114** → **115**, ACCEPTANCE “第十四班结束 / 115” attribution, and REVIEW-INDEX vs ACCEPTANCE §4 numbering crosswalk. README already had the external-WAL pragma note; added `check_morning.sh` pointer.

### Stretch 17 (2026-12-05 ~01:15 Asia/Shanghai)
- Ported a cleaned subset of the finished Origin draft (`notes/origin-test_more_edges.py`, `notes/origin-bench_record_search_decay.py`) without copying a rewritten `service.py`.
- CLI honesty: `correct-summary` no-op (same text, version unchanged) no longer claims `observed=NULL`; warning says the call leaves observed unchanged. Real footgun warning kept when the summary changes. Same fix in the session REPL.
- Packaging/CLI quality: `layered-memory version` and parent `-V` / `--package-version` print `layered-memory 0.4.0` without `--db/--owner/--session`. In-process `runpy` coverage of `__main__.py`. `cmd_audit` read-only open failure → exit 2. `scripts/check_packaging.sh` (local wheel, throwaway venv, no publish) hooked from `check_morning.sh` and optional `RUN_PACKAGING=1` in `ci.sh`.
- Deterministic `examples/bench_record_search_decay.py` (not in `run_all.sh`); unit test locks JSON shape only.
- Tests **115 → 124**. Snapshot refreshed.

### Stretch 20 (2026-12-05 ~04:10 Asia/Shanghai)
- CLI: `version` short-circuit now rejects trailing tokens (`version --oops`, `version extra`, `-V extra`) and falls through to argparse (exit 2). The negative-number heuristic matches argparse (`-1`, `-0.5`, `-.5` are values; `-1x` / separate `-1e5` are options). Invalid `--now` values (`--now abc`, `--now=-1x`) also fall through. Attached `--now=-1e5` still short-circuits because `float()` accepts it.
- Tests: +3 in `tests/test_more_edges.py` — trailing-token rejection, `--now` heuristic lock, packaging script refuses unsafe `WHEEL_DIR`/`VENV_DIR` without deleting the canary. **131 → 134**.
- `scripts/check_packaging.sh`: path guard before `rm -rf`; wheel filename must start with `layered_memory-<installed __version__>-`; throwaway venv uses the same interpreter that built the wheel; smoke that `version --oops` does not print the version string.
- Coverage: cli/batch/__main__/__init__ 100%; only remaining miss is `service.py` 1214. Snapshot refreshed.

### Stretch 21 (2026-12-05 ~05:10 Asia/Shanghai)
- CLI: a trailing bare `--` is leftover input, so `-V --` and `version --` no longer short-circuit; argparse exits 2 and does not print the version. `-V -- version` still works. `open-details` help recommends `--token=VALUE`.
- Tests: +3 in `tests/test_more_edges.py` — trailing `--` rejection, packaging realpath + TMPDIR project-tree / ancestor / symlink-trailing-slash guards, and leading-dash tickets via `--token=`. Hardened existing CLI/subprocess ticket calls to the attached form. **134 → 137**.
- `scripts/check_packaging.sh`: guard uses `realpath` and the same `PY` as the wheel build; subsequent rm/mkdir use the validated path; smoke files live under the wheel dir.
- Coverage: cli/batch/__main__/__init__ 100%; only remaining miss is service.py 1214. Snapshot refreshed.


### Stretch 19 (2026-12-05 ~03:10 Asia/Shanghai)
- CLI: `version` short-circuit no longer skips unknown parent flags or treats `--package-version=` / a missing value token (`--db --owner version`) as a version request. `-V` / `--package-version` after another subcommand fall through to argparse (exit 2). Negative values such as `--now -1 version` still work. `store_true` stays exact (`--package-version`, not `--package-version=false`).
- Tests: +3 in `tests/test_more_edges.py` — reject unknown/malformed version argv, `pyproject.toml` `[project].version` matches `__version__`, `audit` opens a DB whose filename contains `?` and `#`. Helper cases cover `--`, unknown long options as values, `--help` / `--help=`, and empty `--db=`. **128 → 131**.
- `scripts/check_packaging.sh` compares output to the installed package `__version__` instead of a hardcoded `0.4.0` regex.
- Coverage: cli/batch/__main__/__init__ 100%; only remaining miss is `service.py` 1214. Snapshot refreshed.

### Stretch 18 (2026-12-05 ~02:10 Asia/Shanghai)
- CLI: `version` short-circuit now finds the subcommand after parent flags, so `layered-memory --db x.db version` (or other unused/partial `--owner`/`--session`/`--project`/`--now`) prints `layered-memory 0.4.0` and exits 0 instead of failing argparse required flags. `version --help` / `-h` still show usage and do not print the version string.
- Tests: +4 in `tests/test_more_edges.py` (`VersionHelpAndMainTests`) covering help short-circuit, partial parent flags, `runpy.run_path` of `cli.py` `__main__`, and `_first_subcommand` helpers. **124 → 128**.
- `scripts/check_packaging.sh` smokes `version --help` and unused `--db` + `version`.
- Coverage: `cli.py` 100%; only remaining miss is `service.py` 1214. Snapshot refreshed.
- Fixed a quoting typo in the new `check_packaging.sh` greps (caught by qwen4 plan-mode review); added locks for help-after-parent-flags, `--perm version` (not a version command), and `--db` alone.


