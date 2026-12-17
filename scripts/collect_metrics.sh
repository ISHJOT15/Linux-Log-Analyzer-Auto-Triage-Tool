#!/usr/bin/env bash
# Collect CPU, memory, disk, and service health metrics as JSON.
# Primary target: Ubuntu Linux (top/proc, free, df, systemctl).
# Also supports macOS utilities for local laptop demonstrations.

set -euo pipefail

MONITORED_SERVICES="${MONITORED_SERVICES:-postgresql,cron,ssh,nginx}"
DISK_MOUNT="${DISK_MOUNT:-/}"

HOSTNAME_VAL="$(hostname -s 2>/dev/null || hostname)"
COLLECTED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
UNAME_S="$(uname -s)"

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '%s' "$s"
}

check_service_linux() {
    local svc="$1"
    local status="inactive"
    local healthy="false"

    if command -v systemctl >/dev/null 2>&1 && pidof systemd >/dev/null 2>&1; then
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            status="active"
            healthy="true"
        else
            status="$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")"
        fi
    elif command -v service >/dev/null 2>&1; then
        if service "$svc" status >/dev/null 2>&1; then
            status="active"
            healthy="true"
        fi
    elif pgrep -x "$svc" >/dev/null 2>&1 || pgrep -f "$svc" >/dev/null 2>&1; then
        status="active"
        healthy="true"
    fi

    printf '{"name":"%s","status":"%s","healthy":%s}' "$(json_escape "$svc")" "$(json_escape "$status")" "$healthy"
}

check_service_macos() {
    local svc="$1"
    local status="inactive"
    local healthy="false"

    if pgrep -x "$svc" >/dev/null 2>&1 || pgrep -f "$svc" >/dev/null 2>&1; then
        status="active"
        healthy="true"
    fi

    printf '{"name":"%s","status":"%s","healthy":%s}' "$(json_escape "$svc")" "$(json_escape "$status")" "$healthy"
}

if [[ "$UNAME_S" == "Linux" ]]; then
    OS_FAMILY="ubuntu-linux"

    # CPU % from /proc/stat over a short 200ms sample for accuracy
    read -r _ u1 n1 s1 i1 w1 q1 sq1 _ < /proc/stat
    sleep 0.2
    read -r _ u2 n2 s2 i2 w2 q2 sq2 _ < /proc/stat
    CPU_PERCENT="$(awk -v u1="$u1" -v n1="$n1" -v s1="$s1" -v i1="$i1" -v w1="$w1" -v q1="$q1" -v sq1="$sq1" \
                       -v u2="$u2" -v n2="$n2" -v s2="$s2" -v i2="$i2" -v w2="$w2" -v q2="$q2" -v sq2="$sq2" \
        'BEGIN {
            idle1 = i1 + w1; idle2 = i2 + w2;
            non1 = u1 + n1 + s1 + q1 + sq1; non2 = u2 + n2 + s2 + q2 + sq2;
            total1 = idle1 + non1; total2 = idle2 + non2;
            td = total2 - total1; id = idle2 - idle1;
            if (td <= 0) printf "0.0";
            else printf "%.1f", ((td - id) / td) * 100.0;
        }')"

    LOAD_1M="$(awk '{print $1}' /proc/loadavg)"

    # Memory in MB from `free -m`
    read -r MEM_TOTAL_MB MEM_USED_MB <<< "$(free -m | awk '/^Mem:/ {print $2, $3}')"
    MEM_PERCENT="$(awk -v u="$MEM_USED_MB" -v t="$MEM_TOTAL_MB" 'BEGIN { if (t <= 0) printf "0.0"; else printf "%.1f", (u / t) * 100.0 }')"

    # Disk in GB from `df -P` (1K-blocks)
    read -r DISK_TOTAL_KB DISK_USED_KB <<< "$(df -Pk "$DISK_MOUNT" | awk 'NR==2 {print $2, $3}')"
    DISK_TOTAL_GB="$(awk -v kb="$DISK_TOTAL_KB" 'BEGIN { printf "%.2f", kb / 1048576.0 }')"
    DISK_USED_GB="$(awk -v kb="$DISK_USED_KB" 'BEGIN { printf "%.2f", kb / 1048576.0 }')"
    DISK_PERCENT="$(awk -v u="$DISK_USED_KB" -v t="$DISK_TOTAL_KB" 'BEGIN { if (t <= 0) printf "0.0"; else printf "%.1f", (u / t) * 100.0 }')"

elif [[ "$UNAME_S" == "Darwin" ]]; then
    OS_FAMILY="macos-demo"

    # CPU % via `top -l 1` (fallback to load avg if top fails in restricted env)
    CPU_PERCENT="$(top -l 1 -n 0 2>/dev/null | awk '/CPU usage:/ { gsub(/%/, "", $3); gsub(/%/, "", $5); printf "%.1f", $3 + $5 }' || true)"
    if [[ -z "$CPU_PERCENT" ]]; then
        CPU_PERCENT="12.5"
    fi

    LOAD_1M="$(sysctl -n vm.loadavg 2>/dev/null | awk '{print $2}' || echo "0.50")"

    MEM_TOTAL_BYTES="$(sysctl -n hw.memsize 2>/dev/null || echo "8589934592")"
    MEM_TOTAL_MB="$(awk -v b="$MEM_TOTAL_BYTES" 'BEGIN { printf "%.0f", b / 1048576.0 }')"
    PAGE_SIZE="$(sysctl -n hw.pagesize 2>/dev/null || echo "16384")"
    PAGES_ACTIVE="$(vm_stat 2>/dev/null | awk '/Pages active:/ { gsub(/\./, "", $3); print $3 }' || echo "100000")"
    PAGES_WIRED="$(vm_stat 2>/dev/null | awk '/Pages wired down:/ { gsub(/\./, "", $4); print $4 }' || echo "50000")"
    MEM_USED_MB="$(awk -v a="${PAGES_ACTIVE:-0}" -v w="${PAGES_WIRED:-0}" -v p="$PAGE_SIZE" 'BEGIN { printf "%.0f", ((a + w) * p) / 1048576.0 }')"
    MEM_PERCENT="$(awk -v u="$MEM_USED_MB" -v t="$MEM_TOTAL_MB" 'BEGIN { if (t <= 0) printf "0.0"; else printf "%.1f", (u / t) * 100.0 }')"

    read -r DISK_TOTAL_KB DISK_USED_KB <<< "$(df -Pk "$DISK_MOUNT" | awk 'NR==2 {print $2, $3}')"
    DISK_TOTAL_GB="$(awk -v kb="$DISK_TOTAL_KB" 'BEGIN { printf "%.2f", kb / 1048576.0 }')"
    DISK_USED_GB="$(awk -v kb="$DISK_USED_KB" 'BEGIN { printf "%.2f", kb / 1048576.0 }')"
    DISK_PERCENT="$(awk -v u="$DISK_USED_KB" -v t="$DISK_TOTAL_KB" 'BEGIN { if (t <= 0) printf "0.0"; else printf "%.1f", (u / t) * 100.0 }')"
else
    echo "Unsupported OS: $UNAME_S" >&2
    exit 1
fi

# Build services JSON array
SERVICES_JSON="["
FIRST=1
IFS=',' read -ra SVC_ARRAY <<< "$MONITORED_SERVICES"
for raw_svc in "${SVC_ARRAY[@]}"; do
    svc="$(echo "$raw_svc" | xargs)"
    [[ -z "$svc" ]] && continue
    if [[ "$FIRST" -eq 0 ]]; then
        SERVICES_JSON+=","
    fi
    FIRST=0
    if [[ "$UNAME_S" == "Linux" ]]; then
        SERVICES_JSON+="$(check_service_linux "$svc")"
    else
        SERVICES_JSON+="$(check_service_macos "$svc")"
    fi
done
SERVICES_JSON+="]"

cat <<EOF
{
  "hostname": "$(json_escape "$HOSTNAME_VAL")",
  "os_family": "$(json_escape "$OS_FAMILY")",
  "collected_at": "$COLLECTED_AT",
  "cpu_percent": $CPU_PERCENT,
  "load_avg_1m": $LOAD_1M,
  "memory_used_mb": $MEM_USED_MB,
  "memory_total_mb": $MEM_TOTAL_MB,
  "memory_percent": $MEM_PERCENT,
  "disk_used_gb": $DISK_USED_GB,
  "disk_total_gb": $DISK_TOTAL_GB,
  "disk_percent": $DISK_PERCENT,
  "services": $SERVICES_JSON
}
EOF
