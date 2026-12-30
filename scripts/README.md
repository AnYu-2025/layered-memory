# Scripts

| Script | Role |
| --- | --- |
| `bootstrap_dev.sh` | Create/update `.venv`, editable install, optional `.[dev]` |
| `ci.sh` | Public/local CI entry: upstream SHA, unittest, `py_compile`; optional `RUN_EXAMPLES` / `RUN_PACKAGING` / `RUN_COVERAGE` / `RUN_TYPES` / `RUN_SHELLCHECK` / `RUN_DOC_COUNTS` / `RUN_VERSION_SYNC` / `VERIFY_SERVICE_SHA` |
| `check_morning.sh` | Authoring-box gate: expected service divergence pin + tests + examples + optional snapshot hygiene + packaging |
| `check_packaging.sh` | Local wheel → throwaway venv smoke (no publish); also locks forget/decay opt-in help text |
| `check_types.sh` | Optional mypy over `src/layered_memory` (installs mypy into `.venv` if needed) |
| `check_shell.sh` | Optional shellcheck over scripts/examples/`run_tests.sh` (no-op skip if shellcheck missing) |
| `check_doc_counts.sh` | Fail if README/ACCEPTANCE/REVIEW-INDEX/PRINCIPLES disagree with live test count |
| `check_version_sync.sh` | Fail if pyproject / `__version__` / CITATION / key docs disagree on version |
| `check_spdx.sh` | Require SPDX MIT headers on packaging modules (not pinned service.py) |
| `refresh_morning_snapshot.sh` | Retar authoring-box morning snapshot (excludes `.venv`/build caches) |
| `baseline_hashes.sh` | Shared `UPSTREAM_SHA` / `SERVICE_SHA` pins (sourced by the gates above) |
| `eval_retrieval.py` | Deterministic CJK + English retrieval-quality benchmark (`--json`, `--k`, `--assert-thresholds`) |
| `bench_core_ops.py` | Isolated TemporaryDirectory core-ops latency benchmark (`--counts 100,500`, `--json`, `--markdown`); live p50/p95 only |
| `export_submission_bundle.py` | Judge-ready zip/dir export with baseline pins, secret scan, `--force` directory overwrite, and `--verify` manifest re-hash |
| `verify_all.py` | Cross-platform gate: SHA pins, SPDX, version/doc counts, secrets, tests, types, examples, live submission-bundle export+verify, optional packaging |

GitHub Actions: `../.github/workflows/ci.yml` calls `ci.sh` on 3.10–3.13; on 3.12 also runs types, shellcheck, examples, packaging. No morning snapshot path.
