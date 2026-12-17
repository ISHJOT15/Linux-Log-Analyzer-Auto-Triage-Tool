"""Tests for log line parsing and logrotate-safe incremental reading."""

from __future__ import annotations

from pathlib import Path

from log_analyzer.parser import parse_line, read_incremental_lines


def test_parse_syslog_oom_and_systemd_crash() -> None:
    oom_line = "Dec 18 00:35:09 ubuntu-prod kernel: [45318.9] Out of memory: Killed process 3910 (java)"
    ev = parse_line(oom_line, source_type="syslog", source_file="/var/log/syslog", year=2026)
    assert ev is not None
    assert ev.host == "ubuntu-prod"
    assert ev.service == "kernel"
    assert ev.event_timestamp.year == 2026

    svc_line = "Dec 18 00:22:45 ubuntu-prod systemd[1]: nginx.service: Failed with result 'exit-code'."
    svc_ev = parse_line(svc_line, source_type="syslog", source_file="/var/log/syslog", year=2026)
    assert svc_ev is not None
    assert svc_ev.service == "nginx.service"


def test_parse_auth_log_extracts_user_and_ip() -> None:
    line = "Dec 18 00:11:01 ubuntu-prod sshd[4201]: Failed password for invalid user admin from 198.51.100.24 port 44110 ssh2"
    ev = parse_line(line, source_type="auth", source_file="/var/log/auth.log", year=2026)
    assert ev is not None
    assert ev.source_type == "auth"
    assert ev.username == "admin"
    assert ev.source_ip == "198.51.100.24"
    assert ev.service == "sshd"


def test_parse_app_log_and_ignore_malformed() -> None:
    line = "2026-12-18 00:19:44,882 ERROR [orders.service] Database query failed: deadlock detected"
    ev = parse_line(line, source_type="app", source_file="/var/log/app.log")
    assert ev is not None
    assert ev.raw_level == "ERROR"
    assert ev.service == "orders.service"
    assert "deadlock" in ev.message

    assert parse_line("not a valid log line", source_type="app", source_file="app.log") is None
    assert parse_line("", source_type="syslog", source_file="syslog") is None


def test_incremental_reading_and_log_rotation(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    line1 = "2026-12-18 00:01:00,000 INFO [api] line one\n"
    line2 = "2026-12-18 00:02:00,000 ERROR [api] line two\n"
    log_file.write_text(line1, encoding="utf-8")

    lines, inode, offset = read_incremental_lines(log_file)
    assert lines == [line1]
    assert offset == len(line1.encode("utf-8"))

    # Append second line -> only new line returned
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(line2)
    lines2, inode2, offset2 = read_incremental_lines(log_file, stored_inode=inode, stored_offset=offset)
    assert lines2 == [line2]
    assert inode2 == inode
    assert offset2 > offset

    # Simulate truncation (logrotate copytruncate) -> offset resets to 0
    rotated_line = "2026-12-18 00:03:00,000 WARNING [api] rotated\n"
    log_file.write_text(rotated_line, encoding="utf-8")
    lines3, _, offset3 = read_incremental_lines(log_file, stored_inode=inode2, stored_offset=offset2)
    assert lines3 == [rotated_line]
    assert offset3 == len(rotated_line.encode("utf-8"))
