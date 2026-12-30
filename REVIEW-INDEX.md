# Morning reviewer index — layered memory (2026-12-05)

**Canonical tree:** this repository (historically `/workspace/layered-memory` on the authoring box).
**Upstream baseline** `upstream/layered_memory.py` must remain intact (SHA-256 `9be6b577…`).
**Live** `src/layered_memory/service.py` **intentionally diverges** after 0.4.1 footgun fixes (SHA-256 `6a697e8e…`).

原理说明（论文体）：[`docs/PRINCIPLES.md`](docs/PRINCIPLES.md)。

## Cloud / Origin status (historical)

Cursor Origin draft agent `bc-c95bd224-3404-593b-8423-b5be62c55170` on private draft `tmp-8744c8a0a7aaa777` **initially rewrote** `MemoryService`, then **reverted** to the authentic module (SHA-256 `9be6b577…`). Do **not** merge any rewritten service over this tree — local/`upstream/` remain the source of truth.

Clean snapshot path (authoring box only): see `SNAPSHOT.md` (not part of the published git tree requirement).

## Quick start

```bash
bash scripts/check_morning.sh    # preferred one-shot gate
# must NOT be identical after 0.4.1:
# cmp upstream/layered_memory.py src/layered_memory/service.py
./run_tests.sh
```

Package **0.4.2** · **1029 tests**.

## Where things live

| Path | Role |
| --- | --- |
| `upstream/layered_memory.py` | User original baseline (do not delete) |
| `src/layered_memory/service.py` | Live implementation (0.4.1+ divergence) |
| `src/layered_memory/cli.py` | Operator CLI + `session` REPL |
| `src/layered_memory/doctor.py` | Read-only DB health diagnostics (`layered-memory doctor`) |
| `src/layered_memory/graph.py` | Typed memory links and bounded multi-hop recall |
| `src/layered_memory/audit.py` | Append-only tamper-evident audit log and compliance export |
| `src/layered_memory/snapshots.py` | Portable verified snapshot bundles, atomic restore, and privacy-safe diff |
| `src/layered_memory/consolidate.py` | Deterministic dedup, conflict detection, and guarded consolidation advisor |
| `src/layered_memory/packer.py` | Deterministic token-budget context packer and prompt composer |
| `src/layered_memory/ingest.py` | Idempotent Markdown/JSONL ingestion and L1 Markdown knowledge-base export |
| `src/layered_memory/timeline.py` | Episodic timeline, deterministic session digest, and decay forecast |
| `src/layered_memory/policy.py` | Declarative policy, retention quota, and secret/PII hygiene guard |
| `src/layered_memory/handoff.py` | Verified multi-agent handoff packets, integrity checks, and dry-run import |
| `src/layered_memory/explain.py` | Explainable recall debugger and retrieval score breakdown engine |
| `src/layered_memory/staging.py` | Guarded memory staging, change-set proposals, and batch review |
| `src/layered_memory/federation.py` | Read-only multi-database federation, recall fusion, and context packing |
| `src/layered_memory/watch.py` | Deterministic memory watchlist, saved queries, and proactive alerts |
| `src/layered_memory/grounding.py` | Deterministic claim grounding and L1-safe memory provenance |
| `src/layered_memory/sync_bundle.py` | Zero-dependency offline Phone ↔ Desktop sync bundles |
| `src/layered_memory/batch.py` | Public-API JSONL import/export |
| `src/layered_memory/web.py` / `web_ui.html` / `web_ui.py` | Optional loopback local acceptance console and offline workbench |
| `android/` | Gradle-free debug APK companion (`com.layeredmemory.app`) and emulator smoke scripts |
| `src/layered_memory/study_*.py` / `study_ui.html` | Optional StudyLedger sidecar modules & mobile PWA (`docs/STUDYLEDGER.md`) |
| `tests/` | Original 9 + characterization suite |
| `docs/PRINCIPLES.md` | Paper-like principles (Chinese) |
| `docs/STUDYLEDGER.md` | StudyLedger (Plan B) modules, CLIs & honesty boundaries |
| `docs/MCP.md` | Optional MCP stdio server, StudyLedger bridge & client configs |
| `docs/MIGRATION.md` | Upstream single-file → package |
| `DESIGN.md` | Schema-v4 / ticket / decay design notes |
| `REVIEW-QWEN.md` | Numbered findings (**do not renumber**) |
| `PERMISSIONS.md` | Permission matrix |
| `ACCEPTANCE-DRAFT.md` | Acceptance script / test table |
| `CHANGELOG.md` | Version deltas |
| `CONTRIBUTING.md` | Public-repo contributor notes |
| `SECURITY.md` | Local-operator threat-model notes |
| `NOTICE` | Upstream provenance + copyright pointer |
| `NIGHTLOG.md` | Stretch-by-stretch authoring log |
| `examples/` / `scripts/` | Walkthroughs (incl. `optin_042.sh` / `api_optin_042.py`) + CI / morning / packaging / types / shellcheck / doc+version gates |

## Characterization (post-0.4.2)

Still intentionally unchanged by default:

1. Future `valid_from` vs retention clock from `started`
2. Default `forget` hides + tombstones, leaves point text (opt-in `--erase-text`)
3. Default `run_decay` owner-global (opt-in `--only-project` / `--only-session`)
4. Default journal not WAL (external WAL ok)
5. Search **L1** redacts `Hit.summary`
6. `append_details` returns `None` at `started+75d` while search may continue to ~90d
7. In-process tickets only (use `read-fields` / `session` across process boundaries)

Fixed in 0.4.1: summary permission on `correct_summary`/`attest`; omitting `observed_at` preserves `observed`; `confirm` rejects expired fields; expired tickets evicted on lookup.
Added in 0.4.2: `get_memory`; export visibility for summary-live ids; optional erase-text / decay filters.

## Remaining risks / next work

- Service coverage ~99%; residual miss is decay stage-60 empty-field `break` (see `coverage-report/NOTES.md`).
- Product may want tighter audit than today’s raw-owner view.
- Do not delete `upstream/` or build web/bot integration without an explicit product decision.
- Public CI: `.github/workflows/ci.yml` (no morning-snapshot requirement; 3.12 also runs mypy + shellcheck).
- Publish still postponed until the owner asks; pyproject URLs already point at the forthcoming repo.
