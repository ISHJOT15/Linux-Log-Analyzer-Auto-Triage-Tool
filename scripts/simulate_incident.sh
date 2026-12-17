#!/usr/bin/env bash
# Interview Demo Helper: appends realistic Linux incidents into sample_logs/
# so you can demonstrate live detection, PostgreSQL trends, and HTML reporting.

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

NOW_SYSLOG="$(date +"%b %e %H:%M:%S")"
NOW_ISO="$(date +"%Y-%m-%d %H:%M:%S,120")"

cat <<EOF >> sample_logs/auth.log.sample
${NOW_SYSLOG} ubuntu-prod sshd[9101]: Failed password for invalid user admin from 203.0.113.45 port 51201 ssh2
${NOW_SYSLOG} ubuntu-prod sshd[9102]: Failed password for invalid user admin from 203.0.113.45 port 51202 ssh2
${NOW_SYSLOG} ubuntu-prod sshd[9103]: Failed password for root from 203.0.113.45 port 51203 ssh2
${NOW_SYSLOG} ubuntu-prod sshd[9104]: Failed password for root from 203.0.113.45 port 51204 ssh2
${NOW_SYSLOG} ubuntu-prod sshd[9105]: Failed password for invalid user deploy from 203.0.113.45 port 51205 ssh2
${NOW_SYSLOG} ubuntu-prod sshd[9106]: Failed password for invalid user postgres from 203.0.113.45 port 51206 ssh2
EOF

cat <<EOF >> sample_logs/syslog.sample
${NOW_SYSLOG} ubuntu-prod kernel: [94218.412001] Out of memory: Killed process 4812 (python3) total-vm:2412000kB, anon-rss:1980000kB
${NOW_SYSLOG} ubuntu-prod systemd[1]: nginx.service: Main process exited, code=killed, status=9/KILL
${NOW_SYSLOG} ubuntu-prod systemd[1]: nginx.service: Failed with result 'signal'.
EOF

cat <<EOF >> sample_logs/app.log.sample
${NOW_ISO} ERROR [billing.worker] ConnectionRefusedError: PostgreSQL pool exhausted on 10.0.1.14:5432
${NOW_ISO} CRITICAL [api.gateway] Unhandled exception in /v1/checkout: TimeoutError after 30.0s
EOF

echo "Appended simulated SSH brute-force, OOM kill, nginx crash, and app errors to sample_logs/."
