"""End-to-end CLI pipeline tests."""

from __future__ import annotations

import shutil
from pathlib import Path

from log_analyzer.cli import main

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_cli_full_pipeline(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "scripts").mkdir()
    shutil.copy(PROJECT_ROOT / "scripts" / "collect_metrics.sh", tmp_path / "scripts" / "collect_metrics.sh")

    sample_dir = tmp_path / "sample_logs"
    shutil.copytree(PROJECT_ROOT / "sample_logs", sample_dir)

    db_path = tmp_path / "data" / "test.db"
    report_dir = tmp_path / "reports"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SYSLOG_PATH", str(sample_dir / "syslog.sample"))
    monkeypatch.setenv("AUTH_LOG_PATH", str(sample_dir / "auth.log.sample"))
    monkeypatch.setenv("APP_LOG_PATH", str(sample_dir / "app.log.sample"))
    monkeypatch.setenv("REPORT_DIR", str(report_dir))

    assert main(["init-db"]) == 0
    assert main(["demo"]) == 0
    assert (report_dir / "latest_report.html").is_file()
    assert main(["trends", "--days", "7"]) == 0
    assert main(["report", "--days", "7"]) == 0
