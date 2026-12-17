"""Incremental log file reader and regex parsers for syslog, auth.log, and app logs."""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\s]+?)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)

APP_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?)\s+"
    r"(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)\s+"
    r"(?:\[(?P<service>[^\]]+)\]|(?P<service_plain>[a-zA-Z0-9_.-]+):)\s*"
    r"(?P<msg>.+)$"
)

FAILED_SSH_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED_SSH_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
SUDO_USER_RE = re.compile(r"\buser=(?P<user>\S+)")
SYSTEMD_UNIT_RE = re.compile(r"(?P<unit>[a-zA-Z0-9_.-]+\.service):")
GENERIC_IP_RE = re.compile(r"\b(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\b")


@dataclass(frozen=True)
class ParsedLogEvent:
    """Normalized log event extracted from a single log line."""

    event_hash: str
    source_type: str
    source_file: str
    event_timestamp: datetime
    host: str | None
    service: str | None
    raw_level: str | None
    message: str
    source_ip: str | None = None
    username: str | None = None


def _compute_event_hash(source_type: str, source_file: str, line: str) -> str:
    payload = f"{source_type}|{source_file}|{line.strip()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _parse_syslog_timestamp(ts_str: str, year: int) -> datetime:
    normalized = " ".join(ts_str.split())
    dt = datetime.strptime(f"{year} {normalized}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc)


def _parse_app_timestamp(ts_str: str) -> datetime:
    cleaned = ts_str.replace(",", ".").rstrip("Z")
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_syslog_service(proc: str, message: str) -> str:
    if proc == "systemd":
        unit_match = SYSTEMD_UNIT_RE.search(message)
        if unit_match:
            return unit_match.group("unit")
    return proc


def parse_syslog_line(
    line: str,
    source_file: str,
    source_type: str = "syslog",
    year: int | None = None,
) -> ParsedLogEvent | None:
    """Parse an Ubuntu RFC-3164 syslog or auth.log line."""
    stripped = line.strip()
    if not stripped:
        return None

    match = SYSLOG_RE.match(stripped)
    if not match:
        return None

    target_year = year or datetime.now(timezone.utc).year
    ts = _parse_syslog_timestamp(match.group("ts"), target_year)
    host = match.group("host")
    proc = match.group("proc")
    msg = match.group("msg").strip()
    service = _extract_syslog_service(proc, msg)

    source_ip: str | None = None
    username: str | None = None

    if source_type == "auth":
        ssh_fail = FAILED_SSH_RE.search(msg)
        ssh_ok = ACCEPTED_SSH_RE.search(msg)
        if ssh_fail:
            username = ssh_fail.group("user")
            source_ip = ssh_fail.group("ip")
        elif ssh_ok:
            username = ssh_ok.group("user")
            source_ip = ssh_ok.group("ip")
        else:
            sudo_match = SUDO_USER_RE.search(msg)
            if sudo_match:
                username = sudo_match.group("user")
            ip_match = GENERIC_IP_RE.search(msg)
            if ip_match:
                source_ip = ip_match.group("ip")

    return ParsedLogEvent(
        event_hash=_compute_event_hash(source_type, source_file, stripped),
        source_type=source_type,
        source_file=source_file,
        event_timestamp=ts,
        host=host,
        service=service,
        raw_level=None,
        message=msg,
        source_ip=source_ip,
        username=username,
    )


def parse_app_line(line: str, source_file: str) -> ParsedLogEvent | None:
    """Parse a structured application log line."""
    stripped = line.strip()
    if not stripped:
        return None

    match = APP_LOG_RE.match(stripped)
    if not match:
        return None

    ts = _parse_app_timestamp(match.group("ts"))
    level = match.group("level").upper()
    if level == "WARN":
        level = "WARNING"
    service = match.group("service") or match.group("service_plain")
    msg = match.group("msg").strip()

    return ParsedLogEvent(
        event_hash=_compute_event_hash("app", source_file, stripped),
        source_type="app",
        source_file=source_file,
        event_timestamp=ts,
        host=None,
        service=service,
        raw_level=level,
        message=msg,
    )


def parse_line(line: str, source_type: str, source_file: str, year: int | None = None) -> ParsedLogEvent | None:
    """Dispatch parsing based on log source type."""
    if source_type in ("syslog", "auth"):
        return parse_syslog_line(line, source_file=source_file, source_type=source_type, year=year)
    if source_type == "app":
        return parse_app_line(line, source_file=source_file)
    raise ValueError(f"Unsupported source_type: {source_type}")


def read_incremental_lines(
    file_path: Path,
    stored_inode: int | None = None,
    stored_offset: int = 0,
) -> tuple[list[str], int, int]:
    """Read only new lines from file_path, resetting offset safely on log rotation."""
    if not file_path.is_file():
        return [], 0, 0

    stat = os.stat(file_path)
    current_inode = int(stat.st_ino)
    current_size = int(stat.st_size)

    # Reset offset if logrotate replaced or truncated the file
    offset = stored_offset
    if stored_inode is not None and stored_inode != current_inode:
        offset = 0
    elif current_size < offset:
        offset = 0

    with file_path.open("r", encoding="utf-8", errors="replace") as fh:
        fh.seek(offset)
        lines = fh.readlines()
        new_offset = fh.tell()

    return lines, current_inode, new_offset
