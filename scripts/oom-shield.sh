#!/usr/bin/env bash
# Tiered OOM-score immunity shield for critical headless server daemons.
# Protects sshd (-1000), tailscaled (-900), and proxy/tunnel daemons (-500) from being
# reaped before heavyweight batch workloads during memory pressure.
set -euo pipefail

shield_proc() {
  local name="$1"
  local score="$2"
  local pid
  for pid in $(pgrep -x "$name" 2>/dev/null || true); do
    if [[ -w "/proc/$pid/oom_score_adj" ]]; then
      echo "$score" > "/proc/$pid/oom_score_adj" 2>/dev/null || true
    fi
  done
}

shield_proc "sshd" -1000
shield_proc "tailscaled" -900
shield_proc "mihomo" -500
shield_proc "cloudflared" -500
echo "[oom-shield] applied tiered oom_score_adj protections"
