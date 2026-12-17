"""Command-line interface for Linux Log Analyzer & Auto-Triage Tool."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from log_analyzer.config import Settings
from log_analyzer.db import DatabaseRepository
from log_analyzer.parser import parse_line, read_incremental_lines
from log_analyzer.report import write_html_report
from log_analyzer.triage import (
    TriagedEvent,
    detect_burst_alerts,
    evaluate_system_metrics,
    triage_event,
)


def _ingest_metrics(repo: DatabaseRepository, settings: Settings, metric_json: str) -> int:
    metric = json.loads(metric_json)
    repo.insert_metric(metric)
    alerts = evaluate_system_metrics(metric, settings)
    repo.upsert_triage_alerts(alerts)
    print(
        f"Ingested metrics for {metric['hostname']} "
        f"(CPU={metric['cpu_percent']}%, MEM={metric['memory_percent']}%, DISK={metric['disk_percent']}%) | "
        f"alerts={len(alerts)}"
    )
    return 0


def _parse_logs(repo: DatabaseRepository, settings: Settings, full_scan: bool = False) -> int:
    sources = [
        ("syslog", settings.syslog_path),
        ("auth", settings.auth_log_path),
        ("app", settings.app_log_path),
    ]
    all_triaged: list[TriagedEvent] = []

    for source_type, path in sources:
        if not path.is_file():
            continue
        file_key = str(path.resolve())
        checkpoint = None if full_scan else repo.get_checkpoint(file_key)
        stored_inode, stored_offset = checkpoint if checkpoint else (None, 0)

        lines, current_inode, new_offset = read_incremental_lines(
            path, stored_inode=stored_inode, stored_offset=stored_offset
        )
        for line in lines:
            parsed = parse_line(line, source_type=source_type, source_file=str(path))
            if parsed is not None:
                all_triaged.append(triage_event(parsed))

        repo.upsert_checkpoint(file_key, current_inode, new_offset)

    inserted = repo.insert_log_events(all_triaged)
    alerts = detect_burst_alerts(
        all_triaged,
        failed_login_threshold=settings.failed_login_burst_threshold,
        window_minutes=settings.failed_login_window_minutes,
    )
    repo.upsert_triage_alerts(alerts)

    print(
        f"Parsed {len(all_triaged)} log events ({inserted} new stored) | "
        f"burst/crash alerts triggered={len(alerts)}"
    )
    return 0


def _print_trends(repo: DatabaseRepository, days: int) -> int:
    summary = repo.get_trend_summary(days=days)
    print(json.dumps(summary, indent=2, default=str))
    return 0


def _generate_report(repo: DatabaseRepository, settings: Settings, days: int) -> int:
    summary = repo.get_trend_summary(days=days)
    dated_path, latest_path = write_html_report(summary, settings.report_dir)
    print(f"Generated HTML report: {dated_path} (latest: {latest_path})")
    return 0


def _run_demo(settings: Settings, project_root: Path) -> int:
    """Run an end-to-end interview demonstration locally."""
    repo = DatabaseRepository(settings.database_url)
    repo.init_schema()

    collector = project_root / "scripts" / "collect_metrics.sh"
    result = subprocess.run(
        ["bash", str(collector)],
        capture_output=True,
        text=True,
        check=True,
    )
    _ingest_metrics(repo, settings, result.stdout)
    _parse_logs(repo, settings, full_scan=True)

    summary = repo.get_trend_summary(days=7)
    dated_path, latest_path = write_html_report(summary, settings.report_dir)

    print("\n--- SQL Trend Highlights (Last 7 Days) ---")
    print(f"Daily Trend Buckets: {len(summary['daily_trends'])}")
    print(f"Top Failed IPs: {summary['top_failed_ips']}")
    print(f"Top Failing Services: {summary['top_failing_services']}")
    print(f"Active Auto-Triage Alerts: {len(summary['active_alerts'])}")
    for alert in summary["active_alerts"]:
        print(f"  [{alert['severity']}] {alert['title']} -> {alert['remediation_hint']}")
    print(f"\nHTML Report Ready: {latest_path} (dated copy: {dated_path})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Linux Log Analyzer & Auto-Triage Tool",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Initialize database schema")

    ingest_p = sub.add_parser("ingest-metrics", help="Ingest JSON metrics from collect_metrics.sh")
    ingest_p.add_argument("--stdin", action="store_true", help="Read JSON payload from stdin")
    ingest_p.add_argument("--file", type=Path, help="Read JSON payload from file")

    parse_p = sub.add_parser("parse-logs", help="Incrementally parse syslog, auth.log, and app logs")
    parse_p.add_argument("--full", action="store_true", help="Ignore checkpoints and re-scan from byte 0")

    trends_p = sub.add_parser("trends", help="Print SQL trend analysis JSON summary")
    trends_p.add_argument("--days", type=int, default=7, help="Lookback window in days")

    report_p = sub.add_parser("report", help="Generate daily HTML dashboard report")
    report_p.add_argument("--days", type=int, default=7, help="Lookback window in days")

    sub.add_parser("demo", help="Run full local demo (metrics + sample logs + triage + HTML report)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    project_root = Path.cwd()
    settings = Settings.from_env(project_root)

    if args.command == "demo":
        return _run_demo(settings, project_root)

    repo = DatabaseRepository(settings.database_url)
    if args.command == "init-db":
        repo.init_schema()
        print(f"Database schema initialized ({settings.database_url}).")
        return 0
    if args.command == "ingest-metrics":
        if args.stdin:
            payload = sys.stdin.read()
        elif args.file:
            payload = args.file.read_text(encoding="utf-8")
        else:
            raise SystemExit("Specify --stdin or --file")
        return _ingest_metrics(repo, settings, payload)
    if args.command == "parse-logs":
        return _parse_logs(repo, settings, full_scan=args.full)
    if args.command == "trends":
        return _print_trends(repo, days=args.days)
    if args.command == "report":
        return _generate_report(repo, settings, days=args.days)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
