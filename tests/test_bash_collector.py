"""Tests for Bash monitoring scripts."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_bash_scripts_have_valid_syntax() -> None:
    scripts = list((PROJECT_ROOT / "scripts").glob("*.sh"))
    assert scripts, "Expected Bash scripts in scripts/"
    for script in scripts:
        result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert result.returncode == 0, f"Syntax error in {script.name}: {result.stderr}"


def test_collect_metrics_emits_valid_json() -> None:
    collector = PROJECT_ROOT / "scripts" / "collect_metrics.sh"
    result = subprocess.run(
        ["bash", str(collector)],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "MONITORED_SERVICES": "python3,nonexistent_svc"},
        check=True,
    )
    payload = json.loads(result.stdout)

    assert payload["hostname"]
    assert payload["os_family"] in ("ubuntu-linux", "macos-demo")
    assert 0.0 <= float(payload["cpu_percent"]) <= 100.0 * 64
    assert float(payload["memory_total_mb"]) > 0
    assert float(payload["disk_total_gb"]) > 0
    assert isinstance(payload["services"], list)
    assert len(payload["services"]) == 2
    svc_map = {s["name"]: s for s in payload["services"]}
    assert svc_map["nonexistent_svc"]["healthy"] is False
