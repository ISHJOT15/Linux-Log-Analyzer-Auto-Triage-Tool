"""Tests for auto-triage rules, burst detection, and threshold alerts."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from log_analyzer.config import Settings
from log_analyzer.parser import parse_line
from log_analyzer.triage import detect_burst_alerts, evaluate_system_metrics, triage_event


def test_triage_event_classifications() -> None:
    oom = parse_line(
        "Dec 18 00:35:09 ubuntu kernel: [1.0] Out of memory: Killed process 123 (python3)",
        source_type="syslog",
        source_file="syslog",
        year=2026,
    )
    assert oom is not None
    t_oom = triage_event(oom)
    assert t_oom.severity == "CRITICAL"
    assert t_oom.category == "oom_kill"
    assert "ps aux" in t_oom.remediation_hint

    ssh_fail = parse_line(
        "Dec 18 00:11:01 ubuntu sshd[10]: Failed password for root from 203.0.113.9 port 2222 ssh2",
        source_type="auth",
        source_file="auth.log",
        year=2026,
    )
    assert ssh_fail is not None
    t_ssh = triage_event(ssh_fail)
    assert t_ssh.severity == "MEDIUM"
    assert t_ssh.category == "auth_failure"


def test_detect_ssh_bruteforce_burst() -> None:
    base_ts = datetime(2026, 12, 18, 0, 10, 0, tzinfo=timezone.utc)
    triaged = []
    for idx in range(5):
        ts_str = (base_ts + timedelta(seconds=idx * 10)).strftime("%b %d %H:%M:%S")
        line = f"{ts_str} ubuntu sshd[{100+idx}]: Failed password for root from 198.51.100.77 port 500{idx} ssh2"
        ev = parse_line(line, source_type="auth", source_file="auth.log", year=2026)
        assert ev is not None
        triaged.append(triage_event(ev))

    alerts = detect_burst_alerts(triaged, failed_login_threshold=5, window_minutes=5)
    assert len(alerts) == 1
    assert alerts[0].severity == "CRITICAL"
    assert "198.51.100.77" in alerts[0].title
    assert alerts[0].event_count == 5


def test_evaluate_system_metrics_thresholds(tmp_path: Path) -> None:
    settings = Settings(
        database_url="sqlite:///:memory:",
        syslog_path=tmp_path / "syslog",
        auth_log_path=tmp_path / "auth.log",
        app_log_path=tmp_path / "app.log",
        report_dir=tmp_path / "reports",
        cpu_warn_threshold=80.0,
        mem_warn_threshold=85.0,
        disk_warn_threshold=85.0,
        failed_login_burst_threshold=5,
        failed_login_window_minutes=5,
    )
    metric = {
        "hostname": "ubuntu-prod",
        "cpu_percent": 92.4,
        "memory_percent": 88.0,
        "disk_percent": 40.0,
        "services": [
            {"name": "postgresql", "status": "active", "healthy": True},
            {"name": "nginx", "status": "failed", "healthy": False},
        ],
    }
    alerts = evaluate_system_metrics(metric, settings)
    categories = {a.category for a in alerts}
    titles = " | ".join(a.title for a in alerts)
    assert "resource_threshold" in categories
    assert "service_health" in categories
    assert "CPU" in titles
    assert "memory" in titles
    assert "nginx" in titles
