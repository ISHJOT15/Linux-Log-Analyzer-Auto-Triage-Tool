-- Useful PostgreSQL Trend Analysis Queries for Live Demos & Operations

-- 1. Daily incident trend by severity (last 7 days)
SELECT
    DATE_TRUNC('day', event_timestamp)::date AS day,
    COUNT(*) FILTER (WHERE severity = 'CRITICAL') AS critical_count,
    COUNT(*) FILTER (WHERE severity = 'HIGH')     AS high_count,
    COUNT(*) FILTER (WHERE severity = 'MEDIUM')   AS medium_count,
    COUNT(*)                                      AS total_events
FROM log_events
WHERE event_timestamp >= NOW() - INTERVAL '7 days'
GROUP BY 1
ORDER BY 1 DESC;

-- 2. Top source IPs attempting failed SSH logins (brute-force detection)
SELECT
    source_ip,
    COUNT(*) AS failed_attempts,
    MIN(event_timestamp) AS first_seen,
    MAX(event_timestamp) AS last_seen
FROM log_events
WHERE category = 'auth_failure'
  AND source_ip IS NOT NULL
  AND event_timestamp >= NOW() - INTERVAL '7 days'
GROUP BY source_ip
ORDER BY failed_attempts DESC
LIMIT 10;

-- 3. Most unstable services / components (errors & crashes)
SELECT
    COALESCE(service, 'unknown') AS service_name,
    category,
    COUNT(*) AS incident_count,
    MAX(event_timestamp) AS last_incident
FROM log_events
WHERE severity IN ('CRITICAL', 'HIGH', 'MEDIUM')
  AND event_timestamp >= NOW() - INTERVAL '7 days'
GROUP BY 1, 2
ORDER BY incident_count DESC
LIMIT 10;

-- 4. Hourly CPU, Memory, and Disk utilization trend
SELECT
    DATE_TRUNC('hour', collected_at) AS hour_bucket,
    ROUND(AVG(cpu_percent)::numeric, 2)    AS avg_cpu_pct,
    ROUND(MAX(cpu_percent)::numeric, 2)    AS peak_cpu_pct,
    ROUND(AVG(memory_percent)::numeric, 2) AS avg_mem_pct,
    ROUND(MAX(disk_percent)::numeric, 2)   AS max_disk_pct
FROM system_metrics
WHERE collected_at >= NOW() - INTERVAL '24 hours'
GROUP BY 1
ORDER BY 1 DESC;

-- 5. Active auto-triage alerts with remediation hints
SELECT
    triggered_at,
    severity,
    category,
    title,
    event_count,
    remediation_hint
FROM triage_alerts
WHERE resolved = FALSE
ORDER BY triggered_at DESC
LIMIT 20;
