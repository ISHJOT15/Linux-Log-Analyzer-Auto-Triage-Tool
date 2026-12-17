#!/usr/bin/env bash
# Production / cron pipeline runner:
# 1. Collects system metrics via Bash collector and ingests into PostgreSQL
# 2. Incrementally parses syslog, auth.log, and application logs + runs auto-triage
# 3. Optionally builds the daily HTML report if --report is passed

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

if [[ -f ".env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source ".env"
    set +a
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
export PYTHONPATH="${PROJECT_DIR}/src"

"$PYTHON_BIN" -m log_analyzer.cli init-db
./scripts/collect_metrics.sh | "$PYTHON_BIN" -m log_analyzer.cli ingest-metrics --stdin
"$PYTHON_BIN" -m log_analyzer.cli parse-logs

if [[ "${1:-}" == "--report" ]]; then
    "$PYTHON_BIN" -m log_analyzer.cli report
fi
