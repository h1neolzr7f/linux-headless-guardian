#!/usr/bin/env bash
# Parameterized zstd/lz4 zram swap setup for low-RAM headless Linux hosts.
# Usage: sudo ZRAM_SIZE=4G ZRAM_ALGO=zstd ZRAM_PRIO=100 ./zram-swap-setup.sh {start|stop|status}
set -euo pipefail

ZRAM_SIZE="${ZRAM_SIZE:-4G}"
ZRAM_ALGO="${ZRAM_ALGO:-zstd}"
ZRAM_PRIO="${ZRAM_PRIO:-100}"

case "${1:-start}" in
  start)
    modprobe zram num_devices=1
    if swapon --show=NAME --noheadings | grep -qx '/dev/zram0'; then
      echo "[zram-swap] /dev/zram0 already active"
      exit 0
    fi
    if [[ -e /sys/block/zram0/reset ]]; then
      echo 1 > /sys/block/zram0/reset 2>/dev/null || true
    fi
    echo "$ZRAM_ALGO" > /sys/block/zram0/comp_algorithm 2>/dev/null || echo lz4 > /sys/block/zram0/comp_algorithm
    echo "$ZRAM_SIZE" > /sys/block/zram0/disksize
    mkswap /dev/zram0 >/dev/null
    swapon -p "$ZRAM_PRIO" /dev/zram0
    echo "[zram-swap] enabled $ZRAM_SIZE ($ZRAM_ALGO) /dev/zram0 (prio=$ZRAM_PRIO)"
    ;;
  stop)
    swapoff /dev/zram0 2>/dev/null || true
    echo 1 > /sys/block/zram0/reset 2>/dev/null || true
    echo "[zram-swap] stopped /dev/zram0"
    ;;
  status)
    swapon --show
    ;;
  *)
    echo "Usage: $0 {start|stop|status}" >&2
    exit 2
    ;;
esac
