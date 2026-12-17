# Linux Log Analyzer & Auto-Triage Tool

Automated Ubuntu server monitoring, incremental log parsing, auto-triage alerting, PostgreSQL trend storage, scheduled `cron` HTML reporting, and `pytest` CI pipeline.

## Architecture

```text
  Ubuntu System Utilities                Log Sources
  (top/proc, free, df, systemctl)        (syslog, auth.log, app.log)
             |                                      |
             v                                      v
  scripts/collect_metrics.sh             src/log_analyzer/parser.py
         (JSON stdout)                   (Regex + Inode/Offset Checkpointing)
             \                                      /
              \-->  src/log_analyzer/triage.py  <--/
                    (Severity, Categories, Burst Detection, Remediation Hints)
                                |
                                v
                   PostgreSQL (`system_metrics`, `log_events`, `triage_alerts`)
                                |
            +-------------------+-------------------+
            |                                       |
            v                                       v
  SQL Trend Analysis (`sql/trend_queries.sql`)   Daily HTML Report (`cron` -> `reports/latest_report.html`)
```

## Project Structure

- `scripts/collect_metrics.sh` — Collects CPU, memory, disk, and service health using native system utilities and emits JSON.
- `scripts/run_pipeline.sh` — Runs metric ingestion + incremental log parsing + optional HTML report generation.
- `scripts/simulate_incident.sh` — Appends simulated SSH brute-force, OOM-kill, service crash, and app error events for live demos.
- `src/log_analyzer/parser.py` — Parses `syslog`, `auth.log`, and application logs with `logrotate`-safe inode/offset checkpointing.
- `src/log_analyzer/triage.py` — Classifies severity (`CRITICAL`..`INFO`), detects SSH brute-force bursts, checks resource thresholds, and attaches remediation hints.
- `src/log_analyzer/db.py` — PostgreSQL repository (`psycopg`) with a built-in SQLite mode for zero-setup unit testing and local Mac demos.
- `src/log_analyzer/report.py` — Generates self-contained daily HTML dashboards (`reports/latest_report.html`).
- `sql/schema.sql` & `sql/trend_queries.sql` — PostgreSQL DDL and 7-day SQL trend queries.
- `cron/crontab.example` — Schedules 15-minute monitoring and daily 08:00 AM HTML reports on Ubuntu.
- `.github/workflows/ci.yml` — GitHub Actions CI running Bash syntax checks and `pytest` against a live PostgreSQL 16 container.

---

## Quick Start (Local Demo on Mac or Linux)

Run the full end-to-end pipeline immediately using the included sample logs:

```bash
cd linux-log-analyzer
chmod +x scripts/*.sh
PYTHONPATH=src python3 -m log_analyzer.cli demo
```

Then open the generated HTML dashboard:

```bash
open reports/latest_report.html   # macOS
# or xdg-open reports/latest_report.html on Ubuntu desktop
```

## Ubuntu + PostgreSQL Production Setup

1. Create database and load schema:
   ```bash
   psql -U postgres -c "CREATE DATABASE log_analyzer;"
   psql -U postgres -d log_analyzer -f sql/schema.sql
   ```
2. Install Python dependencies and configure `.env`:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   cp .env.example .env
   # Edit .env to set DATABASE_URL=postgresql://... and /var/log/* paths
   ```
3. Schedule with `cron`:
   ```bash
   crontab cron/crontab.example
   ```

## Docker Compose (Ubuntu + PostgreSQL)

```bash
docker compose up --build
```

---

## 5-Minute Interview Demo Script

1. **Explain the architecture:** Show the pipeline above (Bash collector -> Python parser/triage -> PostgreSQL -> daily HTML report).
2. **Simulate a live incident:**
   ```bash
   ./scripts/simulate_incident.sh
   PYTHONPATH=src python3 -m log_analyzer.cli demo
   ```
3. **Show SQL trend output:**
   ```bash
   PYTHONPATH=src python3 -m log_analyzer.cli trends --days 7
   ```
   *(Or run queries directly from `sql/trend_queries.sql` inside `psql`.)*
4. **Show the HTML report:** Open `reports/latest_report.html` to show system health cards, service status, 7-day trend bars, top attacking IPs, and auto-triage remediation hints.
5. **Prove reliability with tests & CI:**
   ```bash
   pytest -v
   ```
   Point to `.github/workflows/ci.yml` to explain how every push validates Bash scripts and tests against PostgreSQL 16.
