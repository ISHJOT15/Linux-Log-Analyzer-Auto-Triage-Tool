-- PostgreSQL Schema for Linux Log Analyzer & Auto-Triage Tool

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
    source_type TEXT NOT NULL,          -- syslog | auth | app
    source_file TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    host TEXT,
    service TEXT,
    severity TEXT NOT NULL,             -- CRITICAL | HIGH | MEDIUM | LOW | INFO
    category TEXT NOT NULL,             -- auth_failure | oom_kill | service_crash | app_error | disk_io | warning | info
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
    severity TEXT NOT NULL,             -- CRITICAL | HIGH | MEDIUM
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
