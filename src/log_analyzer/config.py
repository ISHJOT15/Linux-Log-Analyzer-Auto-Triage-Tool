"""Environment-based configuration loader."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv(dotenv_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a .env file without overriding existing env vars."""
    if not dotenv_path.is_file():
        return
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


@dataclass(frozen=True)
class Settings:
    """Application settings resolved from environment variables."""

    database_url: str
    syslog_path: Path
    auth_log_path: Path
    app_log_path: Path
    report_dir: Path
    cpu_warn_threshold: float
    mem_warn_threshold: float
    disk_warn_threshold: float
    failed_login_burst_threshold: int
    failed_login_window_minutes: int

    @classmethod
    def from_env(cls, project_root: Path | None = None) -> "Settings":
        root = project_root or Path.cwd()
        _load_dotenv(root / ".env")
        return cls(
            database_url=os.getenv("DATABASE_URL", f"sqlite:///{root / 'data' / 'log_analyzer.db'}"),
            syslog_path=Path(os.getenv("SYSLOG_PATH", str(root / "sample_logs" / "syslog.sample"))),
            auth_log_path=Path(os.getenv("AUTH_LOG_PATH", str(root / "sample_logs" / "auth.log.sample"))),
            app_log_path=Path(os.getenv("APP_LOG_PATH", str(root / "sample_logs" / "app.log.sample"))),
            report_dir=Path(os.getenv("REPORT_DIR", str(root / "reports"))),
            cpu_warn_threshold=float(os.getenv("CPU_WARN_THRESHOLD", "80.0")),
            mem_warn_threshold=float(os.getenv("MEM_WARN_THRESHOLD", "85.0")),
            disk_warn_threshold=float(os.getenv("DISK_WARN_THRESHOLD", "85.0")),
            failed_login_burst_threshold=int(os.getenv("FAILED_LOGIN_BURST_THRESHOLD", "5")),
            failed_login_window_minutes=int(os.getenv("FAILED_LOGIN_WINDOW_MINUTES", "5")),
        )
