"""Self-contained daily HTML health and trend report generator."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _severity_badge(severity: str) -> str:
    sev = severity.upper()
    colors = {
        "CRITICAL": ("#991b1b", "#fee2e2"),
        "HIGH": ("#9a3412", "#ffedd5"),
        "MEDIUM": ("#854d0e", "#fef9c3"),
        "LOW": ("#1e40af", "#dbeafe"),
        "INFO": ("#334155", "#f1f5f9"),
    }
    fg, bg = colors.get(sev, ("#334155", "#f1f5f9"))
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
        f'font-size:12px;font-weight:700;color:{fg};background:{bg};">{_esc(sev)}</span>'
    )


def _overall_status(summary: dict[str, Any]) -> tuple[str, str, str]:
    alerts = summary.get("active_alerts", [])
    severities = {a.get("severity") for a in alerts}
    if "CRITICAL" in severities:
        return "CRITICAL", "#991b1b", "#fef2f2"
    if "HIGH" in severities or "MEDIUM" in severities:
        return "DEGRADED", "#9a3412", "#fff7ed"
    return "HEALTHY", "#166534", "#f0fdf4"


def render_html_report(summary: dict[str, Any]) -> str:
    """Render a standalone HTML dashboard from SQL trend summary data."""
    status_label, status_fg, status_bg = _overall_status(summary)
    latest = summary.get("latest_metric") or {}
    res = summary.get("resource_summary") or {}
    alerts = summary.get("active_alerts", [])
    daily_trends = summary.get("daily_trends", [])
    top_ips = summary.get("top_failed_ips", [])
    top_svcs = summary.get("top_failing_services", [])
    recent_events = summary.get("recent_events", [])

    cpu_pct = latest.get("cpu_percent", 0.0)
    mem_pct = latest.get("memory_percent", 0.0)
    disk_pct = latest.get("disk_percent", 0.0)
    hostname = latest.get("hostname", "N/A")
    os_family = latest.get("os_family", "ubuntu-linux")

    services_html = ""
    for svc in latest.get("services", []):
        healthy = bool(svc.get("healthy", False))
        pill_fg, pill_bg = ("#166534", "#dcfce7") if healthy else ("#991b1b", "#fee2e2")
        services_html += (
            f'<span style="display:inline-flex;align-items:center;gap:6px;padding:6px 12px;'
            f'border-radius:8px;background:{pill_bg};color:{pill_fg};font-weight:600;font-size:13px;">'
            f'{"&#9679;" if healthy else "&#9650;"} {_esc(svc.get("name"))}: {_esc(svc.get("status"))}'
            f"</span>"
        )
    if not services_html:
        services_html = '<span style="color:#64748b;">No service snapshots recorded yet.</span>'

    alerts_rows = ""
    for alert in alerts:
        alerts_rows += (
            f"<tr>"
            f"<td>{_severity_badge(str(alert.get('severity', 'MEDIUM')))}</td>"
            f"<td><strong>{_esc(alert.get('title'))}</strong><br>"
            f"<span style='color:#475569;font-size:13px;'>{_esc(alert.get('details'))}</span></td>"
            f"<td>{_esc(alert.get('event_count'))}</td>"
            f"<td style='font-size:13px;color:#0f172a;'>{_esc(alert.get('remediation_hint'))}</td>"
            f"</tr>"
        )
    if not alerts_rows:
        alerts_rows = '<tr><td colspan="4" style="color:#64748b;text-align:center;">No active auto-triage alerts.</td></tr>'

    max_daily = max((int(d.get("total_events", 0)) for d in daily_trends), default=1) or 1
    trends_rows = ""
    for day in daily_trends:
        total = int(day.get("total_events", 0))
        bar_width = int((total / max_daily) * 100)
        trends_rows += (
            f"<tr>"
            f"<td><code>{_esc(day.get('day'))}</code></td>"
            f"<td>{_esc(day.get('critical_count'))}</td>"
            f"<td>{_esc(day.get('high_count'))}</td>"
            f"<td>{_esc(day.get('medium_count'))}</td>"
            f"<td><strong>{total}</strong>"
            f"<div style='height:6px;background:#e2e8f0;border-radius:4px;margin-top:4px;'>"
            f"<div style='height:6px;width:{bar_width}%;background:#2563eb;border-radius:4px;'></div>"
            f"</div></td>"
            f"</tr>"
        )
    if not trends_rows:
        trends_rows = '<tr><td colspan="5" style="color:#64748b;text-align:center;">No trend rows yet.</td></tr>'

    ip_rows = "".join(
        f"<tr><td><code>{_esc(ip.get('source_ip'))}</code></td>"
        f"<td><strong>{_esc(ip.get('failed_attempts'))}</strong></td>"
        f"<td style='font-size:12px;color:#475569;'>{_esc(ip.get('last_seen'))}</td></tr>"
        for ip in top_ips
    ) or '<tr><td colspan="3" style="color:#64748b;text-align:center;">No failed login IPs detected.</td></tr>'

    svc_rows = "".join(
        f"<tr><td><code>{_esc(s.get('service_name'))}</code></td>"
        f"<td>{_esc(s.get('category'))}</td>"
        f"<td><strong>{_esc(s.get('incident_count'))}</strong></td></tr>"
        for s in top_svcs
    ) or '<tr><td colspan="3" style="color:#64748b;text-align:center;">No failing services detected.</td></tr>'

    event_rows = "".join(
        f"<tr>"
        f"<td style='white-space:nowrap;font-size:12px;'>{_esc(str(ev.get('event_timestamp'))[:19])}</td>"
        f"<td>{_severity_badge(str(ev.get('severity', 'INFO')))}</td>"
        f"<td><code>{_esc(ev.get('source_type'))}</code> / {_esc(ev.get('service') or '-')}</td>"
        f"<td style='font-size:13px;'>{_esc(ev.get('message'))}</td>"
        f"</tr>"
        for ev in recent_events
    ) or '<tr><td colspan="4" style="color:#64748b;text-align:center;">No warning/error events logged.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Linux Log Analyzer &amp; Auto-Triage Report</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; }}
    .container {{ max-width: 1120px; margin: 0 auto; }}
    .header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; background: #ffffff; padding: 20px 24px; border-radius: 12px; border: 1px solid #e2e8f0; margin-bottom: 20px; }}
    .status-pill {{ padding: 8px 16px; border-radius: 999px; font-weight: 800; font-size: 14px; color: {status_fg}; background: {status_bg}; border: 1px solid {status_fg}33; }}
    .grid-3 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 20px; }}
    .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 20px; margin-bottom: 20px; }}
    .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 18px 20px; margin-bottom: 20px; }}
    .metric-val {{ font-size: 28px; font-weight: 800; margin: 6px 0; }}
    .bar-bg {{ height: 8px; background: #e2e8f0; border-radius: 999px; overflow: hidden; }}
    .bar-fill {{ height: 8px; background: #2563eb; border-radius: 999px; }}
    h1 {{ margin: 0; font-size: 22px; }}
    h2 {{ margin: 0 0 12px 0; font-size: 16px; color: #1e293b; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
    th {{ color: #475569; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }}
    code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12px; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1>Linux Log Analyzer &amp; Auto-Triage Daily Report</h1>
        <div style="color:#475569;font-size:13px;margin-top:4px;">
          Host: <strong>{_esc(hostname)}</strong> ({_esc(os_family)}) &bull;
          Generated: <code>{_esc(summary.get('generated_at'))}</code> &bull;
          Window: Last {_esc(summary.get('window_days', 7))} days
        </div>
      </div>
      <div class="status-pill">STATUS: {_esc(status_label)}</div>
    </div>

    <div class="grid-3">
      <div class="card" style="margin-bottom:0;">
        <div style="color:#475569;font-size:13px;font-weight:600;">CPU Utilization</div>
        <div class="metric-val">{float(cpu_pct):.1f}%</div>
        <div class="bar-bg"><div class="bar-fill" style="width:{min(float(cpu_pct), 100):.1f}%;"></div></div>
        <div style="color:#64748b;font-size:12px;margin-top:6px;">7d Avg: {float(res.get('avg_cpu') or 0):.1f}% | Peak: {float(res.get('max_cpu') or 0):.1f}%</div>
      </div>
      <div class="card" style="margin-bottom:0;">
        <div style="color:#475569;font-size:13px;font-weight:600;">Memory Utilization</div>
        <div class="metric-val">{float(mem_pct):.1f}%</div>
        <div class="bar-bg"><div class="bar-fill" style="width:{min(float(mem_pct), 100):.1f}%;background:#0284c7;"></div></div>
        <div style="color:#64748b;font-size:12px;margin-top:6px;">{float(latest.get('memory_used_mb') or 0):.0f} / {float(latest.get('memory_total_mb') or 0):.0f} MB</div>
      </div>
      <div class="card" style="margin-bottom:0;">
        <div style="color:#475569;font-size:13px;font-weight:600;">Disk Utilization (/)</div>
        <div class="metric-val">{float(disk_pct):.1f}%</div>
        <div class="bar-bg"><div class="bar-fill" style="width:{min(float(disk_pct), 100):.1f}%;background:#7c3aed;"></div></div>
        <div style="color:#64748b;font-size:12px;margin-top:6px;">{float(latest.get('disk_used_gb') or 0):.1f} / {float(latest.get('disk_total_gb') or 0):.1f} GB</div>
      </div>
    </div>

    <div class="card">
      <h2>Service Health Checks</h2>
      <div style="display:flex;flex-wrap:wrap;gap:10px;">{services_html}</div>
    </div>

    <div class="card">
      <h2>Active Auto-Triage Alerts &amp; Remediation Hints</h2>
      <table>
        <thead><tr><th>Severity</th><th>Incident</th><th>Count</th><th>Suggested Remediation</th></tr></thead>
        <tbody>{alerts_rows}</tbody>
      </table>
    </div>

    <div class="card">
      <h2>7-Day SQL Log Trend Analysis</h2>
      <table>
        <thead><tr><th>Date</th><th>Critical</th><th>High</th><th>Medium</th><th>Total Events</th></tr></thead>
        <tbody>{trends_rows}</tbody>
      </table>
    </div>

    <div class="grid-2">
      <div class="card" style="margin-bottom:0;">
        <h2>Top Failed Login IPs</h2>
        <table>
          <thead><tr><th>Source IP</th><th>Attempts</th><th>Last Seen</th></tr></thead>
          <tbody>{ip_rows}</tbody>
        </table>
      </div>
      <div class="card" style="margin-bottom:0;">
        <h2>Top Failing Services / Components</h2>
        <table>
          <thead><tr><th>Service</th><th>Category</th><th>Incidents</th></tr></thead>
          <tbody>{svc_rows}</tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Recent Non-Info Log Events</h2>
      <table>
        <thead><tr><th>Timestamp (UTC)</th><th>Severity</th><th>Source / Service</th><th>Message</th></tr></thead>
        <tbody>{event_rows}</tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""


def write_html_report(summary: dict[str, Any], report_dir: Path) -> tuple[Path, Path]:
    """Write dated daily HTML report and update latest_report.html."""
    report_dir.mkdir(parents=True, exist_ok=True)
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    dated_path = report_dir / f"daily_report_{today_str}.html"
    latest_path = report_dir / "latest_report.html"
    content = render_html_report(summary)
    dated_path.write_text(content, encoding="utf-8")
    latest_path.write_text(content, encoding="utf-8")
    return dated_path, latest_path
