"""Auto-triage rules: severity scoring, remediation hints, burst & threshold alerts."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

from log_analyzer.config import Settings
from log_analyzer.parser import ParsedLogEvent


@dataclass(frozen=True)
class TriagedEvent:
    """A parsed log event enriched with auto-triage classification and guidance."""

    event: ParsedLogEvent
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    category: str
    remediation_hint: str


@dataclass(frozen=True)
class TriageAlert:
    """High-level incident alert generated from log bursts or system metric thresholds."""

    alert_key: str
    severity: str
    category: str
    title: str
    details: str
    remediation_hint: str
    event_count: int
    triggered_at: datetime


@dataclass(frozen=True)
class TriageRule:
    pattern: re.Pattern[str]
    severity: str
    category: str
    remediation_hint: str


# Ordered from most severe/specific to least severe
TRIAGE_RULES: tuple[TriageRule, ...] = (
    TriageRule(
        pattern=re.compile(r"Out of memory:\s*Killed process|MemoryError", re.IGNORECASE),
        severity="CRITICAL",
        category="oom_kill",
        remediation_hint="Inspect memory-heavy processes (`ps aux --sort=-%mem`), adjust heap/worker limits, or add swap/RAM.",
    ),
    TriageRule(
        pattern=re.compile(r"EXT4-fs error|I/O error|Read-only file system|kernel panic", re.IGNORECASE),
        severity="CRITICAL",
        category="disk_io",
        remediation_hint="Run `dmesg -T` and `smartctl` / `fsck` checks immediately; verify disk health and backups.",
    ),
    TriageRule(
        pattern=re.compile(r"Main process exited|Failed with result|segfault|core dumped", re.IGNORECASE),
        severity="HIGH",
        category="service_crash",
        remediation_hint="Inspect `journalctl -u <service> -n 100` for stack traces and verify systemd restart policy.",
    ),
    TriageRule(
        pattern=re.compile(
            r"Failed (?:password|publickey)|authentication failure|command not allowed|Invalid user",
            re.IGNORECASE,
        ),
        severity="MEDIUM",
        category="auth_failure",
        remediation_hint="Verify source IP against allowlist, enforce SSH key-only auth, and enable `fail2ban`.",
    ),
    TriageRule(
        pattern=re.compile(
            r"ConnectionRefusedError|deadlock detected|Unhandled exception|TimeoutError|HTTP 5\d\d",
            re.IGNORECASE,
        ),
        severity="HIGH",
        category="app_error",
        remediation_hint="Check downstream service availability, DB connection pools, and recent application deploys.",
    ),
)

LEVEL_DEFAULTS: dict[str, tuple[str, str, str]] = {
    "CRITICAL": (
        "CRITICAL",
        "app_error",
        "Investigate application traceback immediately and check service health.",
    ),
    "FATAL": (
        "CRITICAL",
        "app_error",
        "Investigate fatal application failure immediately and restart impacted workers.",
    ),
    "ERROR": (
        "HIGH",
        "app_error",
        "Review application error logs and verify upstream dependencies.",
    ),
    "WARNING": (
        "LOW",
        "warning",
        "Monitor trend; escalate if frequency increases.",
    ),
}


def triage_event(event: ParsedLogEvent) -> TriagedEvent:
    """Classify a parsed log event with severity, category, and remediation hint."""
    for rule in TRIAGE_RULES:
        if rule.pattern.search(event.message):
            severity = rule.severity
            if event.raw_level in ("CRITICAL", "FATAL") and severity != "CRITICAL":
                severity = "CRITICAL"
            return TriagedEvent(
                event=event,
                severity=severity,
                category=rule.category,
                remediation_hint=rule.remediation_hint,
            )

    if event.raw_level and event.raw_level in LEVEL_DEFAULTS:
        severity, category, hint = LEVEL_DEFAULTS[event.raw_level]
        return TriagedEvent(
            event=event,
            severity=severity,
            category=category,
            remediation_hint=hint,
        )

    return TriagedEvent(
        event=event,
        severity="INFO",
        category="info",
        remediation_hint="No action required.",
    )


def detect_burst_alerts(
    triaged_events: Iterable[TriagedEvent],
    failed_login_threshold: int = 5,
    window_minutes: int = 5,
) -> list[TriageAlert]:
    """Detect concentrated bursts such as SSH brute-force attacks or repeated crashes."""
    alerts: list[TriageAlert] = []
    auth_by_ip: dict[str, list[TriagedEvent]] = defaultdict(list)
    crashes_by_service: dict[str, list[TriagedEvent]] = defaultdict(list)

    for item in triaged_events:
        if item.category == "auth_failure" and item.event.source_ip:
            auth_by_ip[item.event.source_ip].append(item)
        elif item.category in ("service_crash", "oom_kill"):
            svc = item.event.service or "system"
            crashes_by_service[svc].append(item)

    window = timedelta(minutes=window_minutes)
    for ip, items in auth_by_ip.items():
        items_sorted = sorted(items, key=lambda x: x.event.event_timestamp)
        max_in_window = 0
        left = 0
        for right in range(len(items_sorted)):
            while (
                items_sorted[right].event.event_timestamp
                - items_sorted[left].event.event_timestamp
                > window
            ):
                left += 1
            max_in_window = max(max_in_window, right - left + 1)

        if max_in_window >= failed_login_threshold:
            latest_ts = items_sorted[-1].event.event_timestamp
            alerts.append(
                TriageAlert(
                    alert_key=f"ssh_bruteforce:{ip}:{latest_ts.strftime('%Y%m%d%H')}",
                    severity="CRITICAL",
                    category="auth_failure",
                    title=f"Possible SSH brute-force attack from {ip}",
                    details=(
                        f"Detected {max_in_window} failed authentication attempts from {ip} "
                        f"within {window_minutes} minutes."
                    ),
                    remediation_hint=f"Block {ip} via `ufw deny from {ip}` and verify `fail2ban` sshd jail is active.",
                    event_count=len(items_sorted),
                    triggered_at=latest_ts,
                )
            )

    for svc, items in crashes_by_service.items():
        latest_ts = max(item.event.event_timestamp for item in items)
        has_oom = any(item.category == "oom_kill" for item in items)
        alerts.append(
            TriageAlert(
                alert_key=f"crash:{svc}:{latest_ts.strftime('%Y%m%d%H')}",
                severity="CRITICAL" if has_oom else "HIGH",
                category="oom_kill" if has_oom else "service_crash",
                title=f"Service/process instability detected on {svc}",
                details=f"Observed {len(items)} crash or OOM-kill event(s) for {svc}.",
                remediation_hint=f"Inspect `journalctl -u {svc} -n 100` and check memory limits/OOM logs.",
                event_count=len(items),
                triggered_at=latest_ts,
            )
        )

    return alerts


def evaluate_system_metrics(metric: dict, settings: Settings) -> list[TriageAlert]:
    """Generate auto-triage alerts when CPU, memory, disk, or services fail health checks."""
    alerts: list[TriageAlert] = []
    now = datetime.now(timezone.utc)
    host = metric.get("hostname", "unknown")

    cpu = float(metric.get("cpu_percent", 0.0))
    mem = float(metric.get("memory_percent", 0.0))
    disk = float(metric.get("disk_percent", 0.0))

    if cpu >= settings.cpu_warn_threshold:
        alerts.append(
            TriageAlert(
                alert_key=f"cpu_high:{host}:{now.strftime('%Y%m%d%H')}",
                severity="CRITICAL" if cpu >= 95.0 else "HIGH",
                category="resource_threshold",
                title=f"High CPU utilization on {host} ({cpu:.1f}%)",
                details=f"CPU usage reached {cpu:.1f}% (threshold {settings.cpu_warn_threshold:.1f}%).",
                remediation_hint="Run `top -o %CPU` or `pidstat 1` to identify runaway processes.",
                event_count=1,
                triggered_at=now,
            )
        )

    if mem >= settings.mem_warn_threshold:
        alerts.append(
            TriageAlert(
                alert_key=f"mem_high:{host}:{now.strftime('%Y%m%d%H')}",
                severity="CRITICAL" if mem >= 95.0 else "HIGH",
                category="resource_threshold",
                title=f"High memory utilization on {host} ({mem:.1f}%)",
                details=f"Memory usage reached {mem:.1f}% (threshold {settings.mem_warn_threshold:.1f}%).",
                remediation_hint="Check top memory consumers (`ps aux --sort=-%mem`) to prevent OOM kills.",
                event_count=1,
                triggered_at=now,
            )
        )

    if disk >= settings.disk_warn_threshold:
        alerts.append(
            TriageAlert(
                alert_key=f"disk_high:{host}:{now.strftime('%Y%m%d%H')}",
                severity="CRITICAL" if disk >= 95.0 else "HIGH",
                category="resource_threshold",
                title=f"Low disk space on {host} ({disk:.1f}% used)",
                details=f"Disk usage reached {disk:.1f}% (threshold {settings.disk_warn_threshold:.1f}%).",
                remediation_hint="Run `du -sh /var/log/*` and `journalctl --vacuum-time=7d` to reclaim space.",
                event_count=1,
                triggered_at=now,
            )
        )

    for svc in metric.get("services", []):
        if not svc.get("healthy", False):
            svc_name = svc.get("name", "unknown")
            alerts.append(
                TriageAlert(
                    alert_key=f"service_down:{host}:{svc_name}:{now.strftime('%Y%m%d%H')}",
                    severity="HIGH",
                    category="service_health",
                    title=f"Monitored service '{svc_name}' is {svc.get('status', 'inactive')} on {host}",
                    details=f"Service health check reported status '{svc.get('status', 'inactive')}'.",
                    remediation_hint=f"Run `sudo systemctl status {svc_name}` and `sudo systemctl restart {svc_name}`.",
                    event_count=1,
                    triggered_at=now,
                )
            )

    return alerts
