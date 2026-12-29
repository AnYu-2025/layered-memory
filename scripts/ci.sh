#!/usr/bin/env bash
# Local / CI entrypoint. Does not publish anything.
# Safe for GitHub Actions: does NOT require the authoring-box morning snapshot.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/.."

# Baseline from upstream/ (do not delete). Live service.py may diverge after 0.4.1.
# SCRIPT_DIR is absolute; shellcheck cannot follow the dynamic path.
# shellcheck source=baseline_hashes.sh
# shellcheck disable=SC1091
source "$SCRIPT_DIR/baseline_hashes.sh"
# Optional override for authoring-box pin; CI skips unless VERIFY_SERVICE_SHA=1.
SERVICE_SHA="${EXPECTED_SERVICE_SHA:-$SERVICE_SHA}"

if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv
  .venv/bin/pip install -e ".[backup]"
fi

echo "== upstream baseline intact =="
test -f upstream/layered_memory.py
got_up="$(sha256sum upstream/layered_memory.py | awk '{print $1}')"
if [[ "$got_up" != "$UPSTREAM_SHA" ]]; then
  echo "ERROR: upstream/layered_memory.py hash mismatch" >&2
  echo "  expected $UPSTREAM_SHA" >&2
  echo "  got      $got_up" >&2
  exit 1
fi
echo "upstream=$got_up"

echo "== service.py vs upstream =="
got_svc="$(sha256sum src/layered_memory/service.py | awk '{print $1}')"
if cmp -s upstream/layered_memory.py src/layered_memory/service.py; then
  echo "service=$got_svc (identical to upstream; pre-0.4.1 layout)"
else
  echo "service=$got_svc (intentionally diverged from upstream; expected since 0.4.1)"
fi
if [[ "${VERIFY_SERVICE_SHA:-}" == "1" ]]; then
  if [[ "$got_svc" != "$SERVICE_SHA" ]]; then
    echo "ERROR: service.py hash mismatch (VERIFY_SERVICE_SHA=1)" >&2
    echo "  expected $SERVICE_SHA" >&2
    echo "  got      $got_svc" >&2
    exit 1
  fi
  echo "service SHA pin OK"
fi

echo "== unittest =="
if [[ "${LM_TEST_JOBS:-}" == "1" ]]; then
  .venv/bin/python -m unittest discover -s tests -v
else
  .venv/bin/python "$SCRIPT_DIR/run_tests_parallel.py"
fi

echo "== py_compile =="
.venv/bin/python -m py_compile src/layered_memory/*.py tests/*.py

if [[ "${RUN_TYPES:-}" == "1" ]]; then
  echo "== mypy =="
  bash "$SCRIPT_DIR/check_types.sh"
fi

if [[ "${RUN_SHELLCHECK:-}" == "1" ]]; then
  echo "== shellcheck =="
  bash "$SCRIPT_DIR/check_shell.sh"
fi

if [[ "${RUN_COVERAGE:-}" == "1" ]]; then
  echo "== coverage =="
  .venv/bin/pip install -q coverage 2>/dev/null || true
  .venv/bin/coverage run --source=layered_memory -m unittest discover -s tests -q
  .venv/bin/coverage report --include='*/layered_memory/service.py,*/layered_memory/batch.py,*/layered_memory/cli.py'
fi

if [[ "${RUN_EXAMPLES:-}" == "1" ]]; then
  echo "== examples =="
  bash examples/run_all.sh
fi

if [[ "${RUN_PACKAGING:-}" == "1" ]]; then
  echo "== packaging =="
  bash scripts/check_packaging.sh
fi

if [[ "${RUN_DOC_COUNTS:-}" == "1" ]]; then
  echo "== doc counts =="
  bash "$SCRIPT_DIR/check_doc_counts.sh"
fi

if [[ "${RUN_VERSION_SYNC:-}" == "1" ]]; then
  echo "== version sync =="
  bash "$SCRIPT_DIR/check_version_sync.sh"
fi

echo "CI OK"
