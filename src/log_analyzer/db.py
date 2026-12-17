"""Database layer supporting PostgreSQL (primary) and SQLite (local demo / unit tests)."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from log_analyzer.triage import TriageAlert, TriagedEvent

POSTGRES_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS system_metrics (
    id BIGSERIAL PRIMARY KEY,
    hostname TEXT NOT NULL,
    os_family TEXT NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL,
    cpu_percent DOUBLE PRECISION NOT NULL,
    load_avg_1m DOUBLE PRECISION NOT NULL,
    memory_used_mb DOUBLE PRECISION NOT NULL,
    memory_total_mb DOUBLE PRECISION NOT NULL,
    memory_percent DOUBLE PRECISION NOT NULL,
    disk_used_gb DOUBLE PRECISION NOT NULL,
    disk_total_gb DOUBLE PRECISION NOT NULL,
    disk_percent DOUBLE PRECISION NOT NULL,
    services_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_system_metrics_collected_at
    ON system_metrics (collected_at DESC);

CREATE TABLE IF NOT EXISTS log_events (
    id BIGSERIAL PRIMARY KEY,
    event_hash TEXT NOT NULL UNIQUE,
    source_type TEXT NOT NULL,
    source_file TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    host TEXT,
    service TEXT,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    source_ip TEXT,
    username TEXT,
    message TEXT NOT NULL,
    remediation_hint TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_log_events_timestamp
    ON log_events (event_timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_log_events_severity_category
    ON log_events (severity, category);

CREATE TABLE IF NOT EXISTS triage_alerts (
    id BIGSERIAL PRIMARY KEY,
    alert_key TEXT NOT NULL UNIQUE,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    details TEXT NOT NULL,
    remediation_hint TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 1,
    triggered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_triage_alerts_triggered_at
    ON triage_alerts (triggered_at DESC);

CREATE TABLE IF NOT EXISTS log_checkpoints (
    file_path TEXT PRIMARY KEY,
    inode BIGINT NOT NULL,
    byte_offset BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""

SQLITE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS system_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL,
    os_family TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    cpu_percent REAL NOT NULL,
    load_avg_1m REAL NOT NULL,
    memory_used_mb REAL NOT NULL,
    memory_total_mb REAL NOT NULL,
    memory_percent REAL NOT NULL,
    disk_used_gb REAL NOT NULL,
    disk_total_gb REAL NOT NULL,
    disk_percent REAL NOT NULL,
    services_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_system_metrics_collected_at
    ON system_metrics (collected_at DESC);

CREATE TABLE IF NOT EXISTS log_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_hash TEXT NOT NULL UNIQUE,
    source_type TEXT NOT NULL,
    source_file TEXT NOT NULL,
    event_timestamp TEXT NOT NULL,
    host TEXT,
    service TEXT,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    source_ip TEXT,
    username TEXT,
    message TEXT NOT NULL,
    remediation_hint TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_log_events_timestamp
    ON log_events (event_timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_log_events_severity_category
    ON log_events (severity, category);

CREATE TABLE IF NOT EXISTS triage_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_key TEXT NOT NULL UNIQUE,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    details TEXT NOT NULL,
    remediation_hint TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 1,
    triggered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_triage_alerts_triggered_at
    ON triage_alerts (triggered_at DESC);

CREATE TABLE IF NOT EXISTS log_checkpoints (
    file_path TEXT PRIMARY KEY,
    inode INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


def _connect_postgres(database_url: str) -> Any:
    try:
        import psycopg  # type: ignore

        return psycopg.connect(database_url)
    except ImportError:
        try:
            import psycopg2  # type: ignore

            return psycopg2.connect(database_url)
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL URL configured, but neither `psycopg` nor `psycopg2` is installed. "
                "Install with: pip install -r requirements.txt"
            ) from exc


class DatabaseRepository:
    """Unified repository supporting PostgreSQL and SQLite backends."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self.is_postgres = database_url.startswith(("postgresql://", "postgres://"))
        self._memory_conn: sqlite3.Connection | None = None

        if not self.is_postgres:
            if not database_url.startswith("sqlite:///"):
                raise ValueError(f"Unsupported DATABASE_URL scheme: {database_url}")
            raw_path = database_url.removeprefix("sqlite:///")
            if raw_path == ":memory:":
                self._memory_conn = sqlite3.connect(":memory:")
                self._memory_conn.row_factory = sqlite3.Row
            else:
                Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
                self._sqlite_path = raw_path
        else:
            self._sqlite_path = ""

    @property
    def ph(self) -> str:
        """Parameter placeholder for the active SQL dialect."""
        return "%s" if self.is_postgres else "?"

    @contextmanager
    def _connection(self) -> Iterator[Any]:
        if self.is_postgres:
            conn = _connect_postgres(self.database_url)
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        elif self._memory_conn is not None:
            try:
                yield self._memory_conn
                self._memory_conn.commit()
            except Exception:
                self._memory_conn.rollback()
                raise
        else:
            conn = sqlite3.connect(self._sqlite_path)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _fetchall_dicts(self, cur: Any) -> list[dict[str, Any]]:
        if self.is_postgres:
            cols = [desc[0] for desc in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
        return [dict(row) for row in cur.fetchall()]

    def init_schema(self) -> None:
        """Create tables and indexes if they do not exist."""
        with self._connection() as conn:
            if self.is_postgres:
                with conn.cursor() as cur:
                    cur.execute(POSTGRES_SCHEMA_SQL)
            else:
                conn.executescript(SQLITE_SCHEMA_SQL)

    def insert_metric(self, metric: dict[str, Any]) -> None:
        """Persist a single Bash-collected system metric snapshot."""
        services_json = json.dumps(metric.get("services", []))
        sql = f"""
            INSERT INTO system_metrics (
                hostname, os_family, collected_at, cpu_percent, load_avg_1m,
                memory_used_mb, memory_total_mb, memory_percent,
                disk_used_gb, disk_total_gb, disk_percent, services_json
            ) VALUES ({', '.join([self.ph] * 12)})
        """
        params = (
            str(metric["hostname"]),
            str(metric.get("os_family", "linux")),
            str(metric["collected_at"]),
            float(metric["cpu_percent"]),
            float(metric.get("load_avg_1m", 0.0)),
            float(metric["memory_used_mb"]),
            float(metric["memory_total_mb"]),
            float(metric["memory_percent"]),
            float(metric["disk_used_gb"]),
            float(metric["disk_total_gb"]),
            float(metric["disk_percent"]),
            services_json,
        )
        with self._connection() as conn:
            cur = conn.cursor()
            cur.execute(sql, params)

    def get_checkpoint(self, file_path: str) -> tuple[int, int] | None:
        """Return (inode, byte_offset) for file_path if tracked."""
        sql = f"SELECT inode, byte_offset FROM log_checkpoints WHERE file_path = {self.ph}"
        with self._connection() as conn:
            cur = conn.cursor()
            cur.execute(sql, (file_path,))
            rows = self._fetchall_dicts(cur)
        if not rows:
            return None
        return int(rows[0]["inode"]), int(rows[0]["byte_offset"])

    def upsert_checkpoint(self, file_path: str, inode: int, byte_offset: int) -> None:
        """Update incremental log reading checkpoint."""
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = f"""
            INSERT INTO log_checkpoints (file_path, inode, byte_offset, updated_at)
            VALUES ({self.ph}, {self.ph}, {self.ph}, {self.ph})
            ON CONFLICT (file_path) DO UPDATE SET
                inode = EXCLUDED.inode,
                byte_offset = EXCLUDED.byte_offset,
                updated_at = EXCLUDED.updated_at
        """
        with self._connection() as conn:
            cur = conn.cursor()
            cur.execute(sql, (file_path, inode, byte_offset, now_iso))

    def insert_log_events(self, events: list[TriagedEvent]) -> int:
        """Insert triaged log events, ignoring duplicates via event_hash."""
        if not events:
            return 0

        sql = f"""
            INSERT INTO log_events (
                event_hash, source_type, source_file, event_timestamp, host, service,
                severity, category, source_ip, username, message, remediation_hint
            ) VALUES ({', '.join([self.ph] * 12)})
            ON CONFLICT (event_hash) DO NOTHING
        """
        inserted = 0
        with self._connection() as conn:
            cur = conn.cursor()
            for item in events:
                ev = item.event
                cur.execute(
                    sql,
                    (
                        ev.event_hash,
                        ev.source_type,
                        ev.source_file,
                        ev.event_timestamp.isoformat(),
                        ev.host,
                        ev.service,
                        item.severity,
                        item.category,
                        ev.source_ip,
                        ev.username,
                        ev.message,
                        item.remediation_hint,
                    ),
                )
                if cur.rowcount and cur.rowcount > 0:
                    inserted += int(cur.rowcount)
        return inserted

    def upsert_triage_alerts(self, alerts: list[TriageAlert]) -> int:
        """Insert or update auto-triage alerts keyed by alert_key."""
        if not alerts:
            return 0

        sql = f"""
            INSERT INTO triage_alerts (
                alert_key, severity, category, title, details,
                remediation_hint, event_count, triggered_at, resolved
            ) VALUES ({', '.join([self.ph] * 8)}, { 'FALSE' if self.is_postgres else '0' })
            ON CONFLICT (alert_key) DO UPDATE SET
                severity = EXCLUDED.severity,
                details = EXCLUDED.details,
                event_count = CASE
                    WHEN EXCLUDED.event_count > triage_alerts.event_count
                    THEN EXCLUDED.event_count
                    ELSE triage_alerts.event_count
                END,
                triggered_at = EXCLUDED.triggered_at,
                resolved = { 'FALSE' if self.is_postgres else '0' }
        """
        with self._connection() as conn:
            cur = conn.cursor()
            for alert in alerts:
                cur.execute(
                    sql,
                    (
                        alert.alert_key,
                        alert.severity,
                        alert.category,
                        alert.title,
                        alert.details,
                        alert.remediation_hint,
                        alert.event_count,
                        alert.triggered_at.isoformat(),
                    ),
                )
        return len(alerts)

    def get_trend_summary(self, days: int = 7) -> dict[str, Any]:
        """Run SQL trend aggregations for reports and CLI inspection."""
        cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()

        with self._connection() as conn:
            cur = conn.cursor()

            # Latest system metric snapshot
            cur.execute(
                "SELECT * FROM system_metrics ORDER BY collected_at DESC LIMIT 1"
            )
            latest_rows = self._fetchall_dicts(cur)
            latest_metric = latest_rows[0] if latest_rows else None
            if latest_metric:
                latest_metric["services"] = json.loads(latest_metric.get("services_json", "[]"))

            # Resource summary over window
            cur.execute(
                f"""
                SELECT
                    COUNT(*) AS sample_count,
                    ROUND(AVG(cpu_percent), 1) AS avg_cpu,
                    ROUND(MAX(cpu_percent), 1) AS max_cpu,
                    ROUND(AVG(memory_percent), 1) AS avg_mem,
                    ROUND(MAX(memory_percent), 1) AS max_mem,
                    ROUND(AVG(disk_percent), 1) AS avg_disk,
                    ROUND(MAX(disk_percent), 1) AS max_disk
                FROM system_metrics
                WHERE collected_at >= {self.ph}
                """,
                (cutoff_iso,),
            )
            resource_rows = self._fetchall_dicts(cur)
            resource_summary = resource_rows[0] if resource_rows else {}

            # Daily incident trend by severity
            if self.is_postgres:
                daily_sql = f"""
                    SELECT
                        TO_CHAR(DATE_TRUNC('day', event_timestamp AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
                        COUNT(*) FILTER (WHERE severity = 'CRITICAL') AS critical_count,
                        COUNT(*) FILTER (WHERE severity = 'HIGH') AS high_count,
                        COUNT(*) FILTER (WHERE severity = 'MEDIUM') AS medium_count,
                        COUNT(*) FILTER (WHERE severity = 'LOW') AS low_count,
                        COUNT(*) AS total_events
                    FROM log_events
                    WHERE event_timestamp >= {self.ph}
                    GROUP BY DATE_TRUNC('day', event_timestamp AT TIME ZONE 'UTC')
                    ORDER BY day DESC
                """
            else:
                daily_sql = f"""
                    SELECT
                        SUBSTR(event_timestamp, 1, 10) AS day,
                        SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count,
                        SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high_count,
                        SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_count,
                        SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END) AS low_count,
                        COUNT(*) AS total_events
                    FROM log_events
                    WHERE event_timestamp >= {self.ph}
                    GROUP BY SUBSTR(event_timestamp, 1, 10)
                    ORDER BY day DESC
                """
            cur.execute(daily_sql, (cutoff_iso,))
            daily_trends = self._fetchall_dicts(cur)

            # Top failed login IPs
            cur.execute(
                f"""
                SELECT
                    source_ip,
                    COUNT(*) AS failed_attempts,
                    MAX(event_timestamp) AS last_seen
                FROM log_events
                WHERE category = 'auth_failure'
                  AND source_ip IS NOT NULL
                  AND event_timestamp >= {self.ph}
                GROUP BY source_ip
                ORDER BY failed_attempts DESC
                LIMIT 10
                """,
                (cutoff_iso,),
            )
            top_failed_ips = self._fetchall_dicts(cur)

            # Top failing services / components
            cur.execute(
                f"""
                SELECT
                    COALESCE(service, 'unknown') AS service_name,
                    category,
                    COUNT(*) AS incident_count,
                    MAX(event_timestamp) AS last_incident
                FROM log_events
                WHERE severity IN ('CRITICAL', 'HIGH', 'MEDIUM')
                  AND event_timestamp >= {self.ph}
                GROUP BY COALESCE(service, 'unknown'), category
                ORDER BY incident_count DESC
                LIMIT 10
                """,
                (cutoff_iso,),
            )
            top_failing_services = self._fetchall_dicts(cur)

            # Active triage alerts
            resolved_clause = "resolved = FALSE" if self.is_postgres else "resolved = 0"
            cur.execute(
                f"""
                SELECT alert_key, severity, category, title, details,
                       remediation_hint, event_count, triggered_at
                FROM triage_alerts
                WHERE {resolved_clause}
                ORDER BY triggered_at DESC
                LIMIT 20
                """
            )
            active_alerts = self._fetchall_dicts(cur)

            # Recent high-signal events
            cur.execute(
                """
                SELECT event_timestamp, source_type, service, severity, category,
                       source_ip, message, remediation_hint
                FROM log_events
                WHERE severity != 'INFO'
                ORDER BY event_timestamp DESC
                LIMIT 25
                """
            )
            recent_events = self._fetchall_dicts(cur)

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "window_days": days,
            "latest_metric": latest_metric,
            "resource_summary": resource_summary,
            "daily_trends": daily_trends,
            "top_failed_ips": top_failed_ips,
            "top_failing_services": top_failing_services,
            "active_alerts": active_alerts,
            "recent_events": recent_events,
        }
