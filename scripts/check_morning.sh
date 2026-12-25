#!/usr/bin/env bash
# Morning consistency checks from ACCEPTANCE-DRAFT / REVIEW-INDEX.
# Exit 0 only if all gates pass.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"
SNAP="${MORNING_SNAPSHOT:-/workspace/layered-memory-morning-snapshot}"
# SCRIPT_DIR is absolute; shellcheck cannot follow the dynamic path.
# shellcheck source=baseline_hashes.sh
# shellcheck disable=SC1091
source "$SCRIPT_DIR/baseline_hashes.sh"

echo "== upstream baseline intact =="
test -f upstream/layered_memory.py
got_up="$(sha256sum upstream/layered_memory.py | awk '{print $1}')"
test "$got_up" = "$UPSTREAM_SHA"

echo "== service.py expected divergence from upstream =="
if cmp -s upstream/layered_memory.py src/layered_memory/service.py; then
  echo "ERROR: service.py unexpectedly identical to upstream; morning fixes missing?" >&2
  exit 1
fi
got_svc="$(sha256sum src/layered_memory/service.py | awk '{print $1}')"
test "$got_svc" = "$SERVICE_SHA"
echo "upstream=$got_up"
echo "service=$got_svc (diverged; expected)"

echo "== unit tests =="
if [[ -x .venv/bin/python ]]; then
  .venv/bin/python -m unittest discover -s tests -q
else
  PYTHONPATH=src python3 -m unittest discover -s tests -q
fi

echo "== examples =="
bash examples/run_all.sh >/tmp/lm-morning-examples.out
[[ "$(tail -n 1 /tmp/lm-morning-examples.out)" == "ALL EXAMPLES OK" ]]

if [[ -d "$SNAP" ]]; then
  echo "== snapshot hygiene ($SNAP) =="
  test ! -e "$SNAP/.venv"
  # snapshot must match live tree service + keep upstream baseline
  cmp -s upstream/layered_memory.py "$SNAP/upstream/layered_memory.py"
  cmp -s src/layered_memory/service.py "$SNAP/src/layered_memory/service.py"
  test -f "$SNAP/RELEASING.md"
  test -f "$SNAP/CITATION.cff"
  test -f "$SNAP/scripts/check_types.sh"
  test -f "$SNAP/examples/api_optin_042.py"
  if command -v rg >/dev/null 2>&1; then
    if rg -n 'BEGIN (RSA |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}' "$SNAP" --glob '!.venv/**' >/tmp/lm-morning-secrets.out 2>/dev/null; then
      echo "secret-like matches in snapshot:" >&2
      cat /tmp/lm-morning-secrets.out >&2
      exit 1
    fi
  fi
else
  echo "== snapshot missing at $SNAP (skip hygiene) =="
fi

echo "== doc counts =="
bash scripts/check_doc_counts.sh

echo "== version sync =="
bash scripts/check_version_sync.sh

echo "== SPDX headers =="
bash scripts/check_spdx.sh

echo "== live tree secret-ish hygiene =="
if command -v rg >/dev/null 2>&1; then
  if rg -n 'BEGIN (RSA |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}' \
      --glob '!.venv/**' --glob '!build/**' --glob '!coverage-report/html/**' \
      --glob '!notes/qwen*-out.txt' --glob '!notes/qwen*-err.txt' \
      . >/tmp/lm-morning-live-secrets.out 2>/dev/null; then
    echo "secret-like matches in live tree:" >&2
    cat /tmp/lm-morning-live-secrets.out >&2
    exit 1
  fi
fi


echo "== packaging (local wheel, throwaway venv; no publish) =="
bash scripts/check_packaging.sh

echo "MORNING CHECKS OK"
