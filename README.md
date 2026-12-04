# linux-headless-guardian

[![Python Integration Tests & ShellCheck CI](https://github.com/h1neolzr7f/linux-headless-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/h1neolzr7f/linux-headless-guardian/actions/workflows/ci.yml)
[![Zero External Dependencies](https://img.shields.io/badge/Python-3.10%2B%20Stdlib%20Only-blue.svg)](guardian/)
[![ShellCheck Clean](https://img.shields.io/badge/Bash-ShellCheck%20Clean-brightgreen.svg)](scripts/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Battle-tested, **zero-dependency** resilience, QoS, and zero-trust reverse-tunnel security toolkit extracted from a 24/7 headless Ubuntu 24.04 mini-server (8 cores, 7.6 GiB RAM). Built strictly on **Python 3 stdlib + Bash + Linux `tc`/CAKE + `systemd`**.

## Architecture & Four Production Modules

```text
  [Remote Cloud Worker / Untrusted Edge]
                   │  SSH Reverse Tunnel (-R)
                   ▼
  ┌──────────────────────────────────────────────────────────┐
  │  1. guardian.tunnel_guard (Zero-Trust Dual-Port Gate)    │
  │   ├─ :18765 HTTP Method+Path Allowlist + Body Caps       │
  │   └─ :17897 SSRF-Safe Proxy (blocks LAN/Tailscale/IMDS,  │
  │             obfuscated hex/octal/int IPs, keep-alive     │
  │             host-check smuggling via Connection: close)  │
  └──────────────────────────────────────────────────────────┘
                   │
                   ▼
  ┌──────────────────────────────────────────────────────────┐
  │  2. guardian.proxy_reactor (~18 MB RSS stdlib asyncio)   │
  │   • Real-time /logs?level=warning NDJSON reactor         │
  │   • Debounced provider healthchecks                      │
  │   • Surgical pruning of ONLY alive=false leaf sessions   │
  │   • Atomic JSON telemetry state snapshots                │
  └──────────────────────────────────────────────────────────┘
                   │
                   ▼
  ┌──────────────────────────────────────────────────────────┐
  │  3. Linux Kernel Network & Memory Hardening              │
  │   • scripts/nic-cake-qos.sh: Symmetric Egress+Ingress    │
  │     (ifb0) CAKE SQM + DSCP EF Voice queue + EEE off      │
  │   • scripts/zram-swap-setup.sh: zstd zram (prio=100)     │
  │   • scripts/oom-shield.sh: Tiered oom_score_adj shield   │
  │   • sysctl/99-headless-resilience.conf: BBR + panic boot │
  └──────────────────────────────────────────────────────────┘
```

### 1. Zero-Trust Dual-Port Reverse-Tunnel Guard ([`guardian/tunnel_guard.py`](guardian/tunnel_guard.py), [`guardian/ssrf.py`](guardian/ssrf.py))
When exposing local AI/TTS/GPU services to a remote cloud node over an SSH reverse tunnel (`ssh -R`), a naive port forward exposes your entire local admin API and LAN/Tailscale subnet to SSRF if the remote node is ever compromised.
- **API Gate**: Strictly enforces an explicit `(Method, Path)` allowlist with per-route `max_bytes` (`413`) and timeouts; every other endpoint or verb (`PUT`/`DELETE`/`PATCH`/`HEAD`) immediately receives `403 Forbidden`.
- **SSRF-Hardened Egress Proxy**: Validates every `CONNECT` and plain HTTP request against loopback, RFC1918 private networks, link-local / cloud IMDS (`169.254.169.254`), CGNAT / Tailscale (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and **obfuscated integer/hex/octal IPv4 literals** (`2130706433`, `0x7f.1`, `0177.0.0.1`). Forces `Connection: close` and `Proxy-Connection: close` on plain HTTP to eliminate keep-alive host-check smuggling.

### 2. Event-Driven Sub-Second Proxy Self-Healing Reactor ([`guardian/proxy_reactor.py`](guardian/proxy_reactor.py))
- Pure stdlib `asyncio` (~18 MB RSS, zero `pip` dependencies) streaming `/logs?level=warning` from Clash/Mihomo-compatible controllers.
- On dial/connect/timeout warnings, fires debounced provider healthchecks and **surgically terminates only connections pinned to `alive=false` leaf nodes** (preserving all healthy long-lived SSH/WebSocket sessions).
- Writes atomic telemetry snapshots via `mkstemp` + `os.replace`.

### 3. Symmetric CAKE SQM + DSCP EF Voice QoS ([`scripts/nic-cake-qos.sh`](scripts/nic-cake-qos.sh))
- Auto-detects 100 Mbps / 1 Gbps / 2.5 Gbps link speeds and configures **symmetric Egress + Ingress (`ifb0`) CAKE SQM** (`diffserv4 triple-isolate nat wash ack-filter`) to eliminate upload/download bufferbloat.
- Disables Intel `e1000e` Energy-Efficient Ethernet (EEE) micro-stalls and marks SSH, DNS/DoT, WireGuard/Tailscale (`41641`), STUN/TURN (`3478`), and small interactive TLS ACKs (`0:160` bytes) as `DSCP EF` (CAKE Voice tier).
- Optional `--reject-ipv6-cidr` installs instant `icmp6-adm-prohibited` / `tcp-reset` rules so dual-stack WebRTC/QUIC fails over to IPv4 in `<1 ms` instead of stalling 25 seconds.

### 4. Headless Memory & OOM Survival ([`scripts/zram-swap-setup.sh`](scripts/zram-swap-setup.sh), [`scripts/oom-shield.sh`](scripts/oom-shield.sh), [`sysctl/99-headless-resilience.conf`](sysctl/99-headless-resilience.conf))
- Parameterized `zstd` compressed `zram` swap (`prio=100`, `vm.swappiness=100`, `vm.page-cluster=0`) + tiered `oom_score_adj` immunity (`sshd -1000`, `tailscaled -900`, proxy/tunnel `-500`) + `kernel.panic=10` auto-reboot + TCP BBR.

## Quick Verification & Usage

```bash
# Run full zero-dependency unit & live localhost integration tests (SSRF + TunnelGuard + ProxyReactor)
python3 -m unittest discover -s tests -v

# Lint all shell scripts
shellcheck -s bash scripts/*.sh

# Start the tunnel guard or proxy reactor with your config
cp config.example.json config.json
python3 -m guardian.tunnel_guard --config config.json
python3 -m guardian.proxy_reactor --config config.json
```
