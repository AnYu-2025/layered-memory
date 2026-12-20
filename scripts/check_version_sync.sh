#!/usr/bin/env bash
# Fail if package version markers disagree.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

if [[ -x .venv/bin/python ]]; then
  PY=.venv/bin/python
else
  PY=python3
  export PYTHONPATH="${ROOT}/src${PYTHONPATH:+:$PYTHONPATH}"
fi

VER="$("$PY" - <<'PY'
from pathlib import Path
import re
text = Path("pyproject.toml").read_text(encoding="utf-8")
m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
assert m, "pyproject version missing"
print(m.group(1))
PY
)"

echo "== expected version: $VER =="
fail=0

init_ver="$("$PY" -c 'from layered_memory import __version__; print(__version__)')"
if [[ "$init_ver" != "$VER" ]]; then
  echo "error: layered_memory.__version__=$init_ver != $VER" >&2
  fail=1
else
  echo "ok __version__"
fi

if ! grep -Eq "^version: ${VER}$" CITATION.cff; then
  echo "error: CITATION.cff version mismatch" >&2
  fail=1
else
  echo "ok CITATION.cff"
fi

if ! grep -Eq "\\*\\*${VER}\\*\\*|version remains \\*\\*${VER}\\*\\*|Package version remains \\*\\*${VER}\\*\\*|包版本仍 \\*\\*${VER}\\*\\*|\\*\\*版本\\*\\*：${VER}|Package \\*\\*${VER}\\*\\*" README.md CHANGELOG.md ACCEPTANCE-DRAFT.md REVIEW-INDEX.md; then
  # softer: each file should mention the version somehow
  for f in README.md CHANGELOG.md ACCEPTANCE-DRAFT.md REVIEW-INDEX.md; do
    if ! grep -Fq "$VER" "$f"; then
      echo "error: $f does not mention $VER" >&2
      fail=1
    else
      echo "ok $f mentions $VER"
    fi
  done
else
  echo "ok docs mention $VER"
fi

if [[ "$fail" -ne 0 ]]; then
  exit 1
fi
echo "VERSION SYNC OK ($VER)"
