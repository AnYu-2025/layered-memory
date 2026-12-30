#!/usr/bin/env bash
# Ensure packaging modules (except pinned service.py) carry SPDX MIT headers.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

fail=0
for f in src/layered_memory/__init__.py src/layered_memory/__main__.py \
         src/layered_memory/backup_crypto.py src/layered_memory/recovery.py src/layered_memory/study_transaction.py \
         src/layered_memory/backup_alerts.py src/layered_memory/backup_drill.py src/layered_memory/backup_health.py \
         src/layered_memory/backup_incident.py src/layered_memory/backup_monitor.py src/layered_memory/backup_monitor_store.py \
         src/layered_memory/backup_auto.py src/layered_memory/backup_files.py src/layered_memory/backup_metrics.py \
         src/layered_memory/backup_points.py src/layered_memory/backup_publish.py src/layered_memory/backup_recover.py \
         src/layered_memory/backup_retention.py src/layered_memory/backup_retire.py \
         src/layered_memory/backup.py src/layered_memory/batch.py src/layered_memory/cli.py \
         src/layered_memory/web.py src/layered_memory/web_ui.py \
         src/layered_memory/study_glossary.py \
         src/layered_memory/study_prefs.py src/layered_memory/study_schema.py \
         src/layered_memory/study_recall.py \
         src/layered_memory/study_guardrail.py src/layered_memory/study_web.py \
         src/layered_memory/study_relay.py src/layered_memory/study_eval.py \
         src/layered_memory/study_ingest.py src/layered_memory/study_pilot.py \
         src/layered_memory/mcp_stdio.py src/layered_memory/mcp_study.py \
         src/layered_memory/doctor.py src/layered_memory/graph.py \
         src/layered_memory/audit.py src/layered_memory/snapshots.py \
         src/layered_memory/consolidate.py src/layered_memory/packer.py \
         src/layered_memory/ingest.py src/layered_memory/timeline.py \
         src/layered_memory/policy.py src/layered_memory/handoff.py \
         src/layered_memory/explain.py src/layered_memory/staging.py \
         src/layered_memory/federation.py src/layered_memory/watch.py \
         src/layered_memory/grounding.py src/layered_memory/sync_bundle.py \
         examples/api_optin_042.py; do
  if ! grep -Fq 'SPDX-License-Identifier: MIT' "$f"; then
    echo "error: missing SPDX in $f" >&2
    fail=1
  else
    echo "ok $f"
  fi
done
# service.py intentionally has no SPDX churn (SHA pin)
if grep -Fq 'SPDX-License-Identifier' src/layered_memory/service.py; then
  echo "note: service.py unexpectedly has SPDX (SHA pin may need refresh)" >&2
fi
if [[ "$fail" -ne 0 ]]; then
  exit 1
fi
echo "SPDX OK"
