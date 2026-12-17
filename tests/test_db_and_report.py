"""Tests for DatabaseRepository (SQLite & optional live PostgreSQL) and HTML reports."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from log_analyzer.db import DatabaseRepository
from log_analyzer.parser import parse_line
from log_analyzer.report import render_html_report, write_html_report
from log_analyzer.triage import detect_burst_alerts, triage_event


def _seed_sample_data(repo: DatabaseRepository) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    repo.insert_metric(
        {
            "hostname": "ubuntu-ci",
            "os_family": "ubuntu-linux",
            "collected_at": now_iso,
            "cpu_percent": 45.2,
            "load_avg_1m": 1.15,
            "memory_used_mb": 2048,
            "memory_total_mb": 4096,
            "memory_percent": 50.0,
            "disk_used_gb": 22.5,
            "disk_total_gb": 50.0,
            "disk_percent": 45.0,
            "services": [{"name": "postgresql", "status": "active", "healthy": True}],
        }
    )

    now_syslog = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
    lines = [
        ("auth", f"{now_syslog} ubuntu-ci sshd[1]: Failed password for root from 203.0.113.55 port 1111 ssh2"),
        ("auth", f"{now_syslog} ubuntu-ci sshd[2]: Failed password for root from 203.0.113.55 port 1112 ssh2"),
        ("auth", f"{now_syslog} ubuntu-ci sshd[3]: Failed password for root from 203.0.113.55 port 1113 ssh2"),
        ("auth", f"{now_syslog} ubuntu-ci sshd[4]: Failed password for root from 203.0.113.55 port 1114 ssh2"),
        ("auth", f"{now_syslog} ubuntu-ci sshd[5]: Failed password for root from 203.0.113.55 port 1115 ssh2"),
        ("syslog", f"{now_syslog} ubuntu-ci kernel: [12.3] Out of memory: Killed process 88 (python3)"),
    ]
    triaged = []
    for src, line in lines:
        ev = parse_line(line, source_type=src, source_file=f"/var/log/{src}")
        assert ev is not None
        triaged.append(triage_event(ev))

    inserted = repo.insert_log_events(triaged)
    assert inserted == len(lines)
    # Re-inserting same events must deduplicate cleanly
    assert repo.insert_log_events(triaged) == 0

    alerts = detect_burst_alerts(triaged, failed_login_threshold=5, window_minutes=5)
    repo.upsert_triage_alerts(alerts)


def test_sqlite_repository_and_html_report(tmp_path: Path) -> None:
    repo = DatabaseRepository("sqlite:///:memory:")
    repo.init_schema()
    _seed_sample_data(repo)

    summary = repo.get_trend_summary(days=7)
    assert summary["latest_metric"]["hostname"] == "ubuntu-ci"
    assert len(summary["daily_trends"]) >= 1
    assert summary["top_failed_ips"][0]["source_ip"] == "203.0.113.55"
    assert summary["top_failed_ips"][0]["failed_attempts"] == 5
    assert any("brute-force" in a["title"].lower() for a in summary["active_alerts"])

    dated_path, latest_path = write_html_report(summary, tmp_path / "reports")
    assert dated_path.is_file()
    assert latest_path.is_file()
    html_text = latest_path.read_text(encoding="utf-8")
    assert "STATUS: CRITICAL" in html_text
    assert "203.0.113.55" in html_text
    assert "ubuntu-ci" in html_text


def test_html_report_escapes_untrusted_log_content() -> None:
    summary = {
        "generated_at": "2026-12-18T00:00:00Z",
        "window_days": 7,
        "latest_metric": {"hostname": "<script>alert(1)</script>", "services": []},
        "resource_summary": {},
        "daily_trends": [],
        "top_failed_ips": [],
        "top_failing_services": [],
        "active_alerts": [],
        "recent_events": [],
    }
    rendered = render_html_report(summary)
    assert "<script>alert(1)</script>" not in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered


@pytest.mark.skipif(
    not os.getenv("TEST_POSTGRES_URL"),
    reason="Set TEST_POSTGRES_URL (runs in GitHub Actions CI) to test live PostgreSQL.",
)
def test_live_postgres_integration() -> None:
    repo = DatabaseRepository(os.environ["TEST_POSTGRES_URL"])
    repo.init_schema()
    _seed_sample_data(repo)
    summary = repo.get_trend_summary(days=7)
    assert summary["latest_metric"]["hostname"] == "ubuntu-ci"
    assert summary["top_failed_ips"][0]["source_ip"] == "203.0.113.55"
