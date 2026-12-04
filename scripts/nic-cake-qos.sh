#!/usr/bin/env bash
# Symmetric Egress + Ingress (ifb0) CAKE SQM + DSCP EF Voice Queue + EEE Disable
# Usage: sudo ./nic-cake-qos.sh <iface> [--egress 92mbit] [--ingress 85mbit] [--reject-ipv6-cidr 2001:db8::/32]
set -euo pipefail

IFACE="${1:-eth0}"
shift || true

EGRESS_OVERRIDE=""
INGRESS_OVERRIDE=""
REJECT_IPV6_CIDR=""
EXTRA_EF_CIDRS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --egress) EGRESS_OVERRIDE="$2"; shift 2 ;;
    --ingress) INGRESS_OVERRIDE="$2"; shift 2 ;;
    --reject-ipv6-cidr) REJECT_IPV6_CIDR="$2"; shift 2 ;;
    --ef-cidr) EXTRA_EF_CIDRS+=("$2"); shift 2 ;;
    -h|--help)
      echo "Usage: $0 <iface> [--egress <rate>] [--ingress <rate>] [--ef-cidr <cidr>] [--reject-ipv6-cidr <cidr>]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -d "/sys/class/net/$IFACE" ]] || { echo "[nic-cake-qos] interface $IFACE not present; skipping"; exit 0; }

# 1. Disable Energy-Efficient Ethernet (prevents Intel e1000e LPI wake micro-stalls)
if command -v ethtool >/dev/null 2>&1; then
  ethtool --set-eee "$IFACE" eee off 2>/dev/null || true
fi

# 2. Auto-size CAKE shaping slightly below link ceiling so Linux CAKE owns the queue
SPEED_MBPS=$(cat "/sys/class/net/$IFACE/speed" 2>/dev/null || echo 0)
EGRESS_BW="unlimited"
INGRESS_BW=""
if [[ -n "$EGRESS_OVERRIDE" ]]; then
  EGRESS_BW="bandwidth $EGRESS_OVERRIDE"
elif [[ "$SPEED_MBPS" =~ ^[0-9]+$ ]] && [[ "$SPEED_MBPS" -gt 0 ]]; then
  if [[ "$SPEED_MBPS" -le 100 ]]; then
    EGRESS_BW="bandwidth 92mbit"
    INGRESS_BW="bandwidth 85mbit"
  elif [[ "$SPEED_MBPS" -le 1000 ]]; then
    EGRESS_BW="bandwidth 940mbit"
    INGRESS_BW="bandwidth 900mbit"
  else
    EGRESS_BW="bandwidth 2300mbit"
    INGRESS_BW="bandwidth 2200mbit"
  fi
fi
if [[ -n "$INGRESS_OVERRIDE" ]]; then
  INGRESS_BW="bandwidth $INGRESS_OVERRIDE"
fi

if command -v tc >/dev/null 2>&1; then
  # shellcheck disable=SC2086
  tc qdisc replace dev "$IFACE" root cake $EGRESS_BW diffserv4 triple-isolate nat wash ack-filter 2>/dev/null || true

  # 3. Symmetric Ingress CAKE via ifb0 (eliminates download bufferbloat)
  if [[ -n "$INGRESS_BW" ]]; then
    modprobe ifb numifbs=1 2>/dev/null || true
    if ip link show ifb0 >/dev/null 2>&1; then
      ip link set dev ifb0 up 2>/dev/null || true
      tc qdisc replace dev "$IFACE" handle ffff: ingress 2>/dev/null || true
      tc filter del dev "$IFACE" parent ffff: 2>/dev/null || true
      tc filter add dev "$IFACE" parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev ifb0 2>/dev/null || true
      # shellcheck disable=SC2086
      tc qdisc replace dev ifb0 root cake $INGRESS_BW diffserv4 triple-isolate nat ingress 2>/dev/null || true
    fi
  fi
fi

# 4. Idempotent DiffServ4 DSCP EF (Voice) classification for control-plane & real-time traffic
if command -v iptables >/dev/null 2>&1; then
  iptables -t mangle -N CAKE_DSCP 2>/dev/null || true
  iptables -t mangle -F CAKE_DSCP
  iptables -t mangle -C POSTROUTING -o "$IFACE" -j CAKE_DSCP 2>/dev/null || \
    iptables -t mangle -A POSTROUTING -o "$IFACE" -j CAKE_DSCP

  # DNS / DoT / SSH / WireGuard / STUN-TURN / small interactive TLS packets
  iptables -t mangle -A CAKE_DSCP -p udp --dport 53 -j DSCP --set-dscp-class EF
  iptables -t mangle -A CAKE_DSCP -p tcp --dport 53 -j DSCP --set-dscp-class EF
  iptables -t mangle -A CAKE_DSCP -p tcp --dport 853 -j DSCP --set-dscp-class EF
  iptables -t mangle -A CAKE_DSCP -p tcp --dport 22 -j DSCP --set-dscp-class EF
  iptables -t mangle -A CAKE_DSCP -p udp --dport 41641 -j DSCP --set-dscp-class EF
  iptables -t mangle -A CAKE_DSCP -p udp --dport 3478 -j DSCP --set-dscp-class EF
  iptables -t mangle -A CAKE_DSCP -p tcp --dport 3478 -j DSCP --set-dscp-class EF
  iptables -t mangle -A CAKE_DSCP -p tcp --dport 443 -m length --length 0:160 -j DSCP --set-dscp-class EF
  for cidr in "${EXTRA_EF_CIDRS[@]}"; do
    iptables -t mangle -A CAKE_DSCP -d "$cidr" -j DSCP --set-dscp-class EF
  done
fi

# 5. Optional instant IPv6 fail-fast guard (prevents 25s dual-stack blackhole stalls on IPv4-only tunnels)
if [[ -n "$REJECT_IPV6_CIDR" ]] && command -v ip6tables >/dev/null 2>&1; then
  ip6tables -C OUTPUT -d "$REJECT_IPV6_CIDR" -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || \
    ip6tables -I OUTPUT 1 -d "$REJECT_IPV6_CIDR" -j REJECT --reject-with icmp6-adm-prohibited
  ip6tables -C OUTPUT -p tcp -d "$REJECT_IPV6_CIDR" -j REJECT --reject-with tcp-reset 2>/dev/null || \
    ip6tables -I OUTPUT 1 -p tcp -d "$REJECT_IPV6_CIDR" -j REJECT --reject-with tcp-reset
fi

echo "[nic-cake-qos] configured dev=$IFACE egress='$EGRESS_BW' ingress='${INGRESS_BW:-none}'"
