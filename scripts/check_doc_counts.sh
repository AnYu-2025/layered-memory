#!/usr/bin/env bash
# Fail if key docs claim a test count that does not match the live suite.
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

COUNT="$("$PY" - <<'PY'
import unittest
print(unittest.defaultTestLoader.discover("tests").countTestCases())
PY
)"

if [[ ! "$COUNT" =~ ^[0-9]+$ ]] || [[ "$COUNT" -lt 1 ]]; then
  echo "error: could not count tests (got '$COUNT')" >&2
  exit 1
fi

echo "== live suite count: $COUNT =="
fail=0
for f in README.md ACCEPTANCE-DRAFT.md REVIEW-INDEX.md docs/PRINCIPLES.md; do
  if grep -Eq "${COUNT} tests|全量 \*\*${COUNT}\*\*|单元测试 \*\*${COUNT}\*\*|· \*\*${COUNT} tests\*\*" "$f"; then
    echo "ok $f"
  else
    echo "error: $f does not mention live count $COUNT" >&2
    fail=1
  fi
done
if [[ "$fail" -ne 0 ]]; then
  exit 1
fi
echo "== ACCEPTANCE per-file table sum =="
"$PY" - "$COUNT" <<'PY'
import re
import sys
from pathlib import Path
count = int(sys.argv[1])
text = Path("ACCEPTANCE-DRAFT.md").read_text(encoding="utf-8")
nums = [int(m.group(1)) for m in re.finditer(r"^\| (\d+) \| `tests/", text, re.M)]
total = sum(nums)
print("table_sum", total, "rows", len(nums))
assert total == count, (total, count)
print("ACCEPTANCE table sum OK")
PY

echo "DOC COUNTS OK ($COUNT)"
