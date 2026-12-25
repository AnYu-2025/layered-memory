#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${ROOT}/.venv/bin/python"
if [[ ! -x "$PY" ]]; then
  PY=python3
  export PYTHONPATH="${ROOT}/src${PYTHONPATH:+:$PYTHONPATH}"
fi
if [[ -x "${ROOT}/.venv/bin/layered-memory" ]]; then
  LM=("${ROOT}/.venv/bin/layered-memory")
else
  LM=("$PY" -m layered_memory)
fi
DB="$(mktemp /tmp/lm-batch.XXXXXX.db)"
NOW=8640000
BATCH="$(mktemp /tmp/lm-batch.XXXXXX.jsonl)"
OUT="$(mktemp /tmp/lm-export.XXXXXX.jsonl)"
OUT2="$(mktemp /tmp/lm-export2.XXXXXX.jsonl)"
trap 'rm -f "$DB" "$BATCH" "$OUT" "$OUT2"' EXIT
cat > "$BATCH" << JSONL
{"op":"record","question":"meal","answer":"猪脚饭","source_key":"meal","summary":"猪脚饭","fields":{"address":"新港西路"},"alias":"m","now":${NOW}}
{"op":"confirm","memory_id":"\$m_memory_id","version":"\$m_version","fields_only":true,"field_keys":["address"],"now":${NOW}}
{"op":"append","memory_id":"\$m_memory_id","version":"\$last_version","fields":{"phone":"10086"},"now":${NOW}}
{"op":"search","query":"猪脚饭","now":${NOW}}
JSONL
echo "== preview: no changes =="
"${LM[@]}" --db "$DB" --owner u --session s --project p --now "$NOW" import "$BATCH" --dry-run
test ! -s "$DB"
echo "== atomic import =="
"${LM[@]}" --db "$DB" --owner u --session s --project p --now "$NOW" import "$BATCH" --atomic
echo "== export with query =="
"${LM[@]}" --db "$DB" --owner u --session s --project p --now "$NOW" \
  export --all-owner --query 猪脚饭 --field phone -o "$OUT"
cat "$OUT"
echo "== export --all-owner without --query (get_memory path) =="
"${LM[@]}" --db "$DB" --owner u --session s --project p --now "$NOW" \
  export --all-owner -o "$OUT2"
"$PY" - << PY
import json
rows = [json.loads(line) for line in open("$OUT2") if line.strip()]
assert rows and all("error" not in r for r in rows), rows
assert any(r.get("summary") == "猪脚饭" for r in rows), rows
assert any(r.get("level") == "ID" for r in rows), rows
print("queryless export OK", len(rows), "row(s)")
PY
echo "batch roundtrip OK"
