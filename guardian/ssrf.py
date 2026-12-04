"""SSRF-hardened public host validation for reverse-tunnel & egress proxies.

Defends against:
- Loopback, RFC1918 private, link-local (169.254.0.0/16 / fe80::/10), multicast, reserved, unspecified IPs
- CGNAT / Tailscale overlay space (100.64.0.0/10)
- IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1, ::ffff:10.0.0.1)
- Obfuscated integer / hex / octal IPv4 notations (e.g., 2130706433, 0x7f.1, 0177.0.0.1)
- Local / internal DNS suffixes (.local, .localhost, .internal, .lan, .home.arpa)
- Optional compatibility with Clash/Mihomo Fake-IP pools (198.18.0.0/15) for resolved domain names only
"""
from __future__ import annotations

import ipaddress
import re
import socket

FORBIDDEN_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")
INT_OR_HEX_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$", re.I)
FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")
CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


def ip_is_forbidden(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_fake_ip: bool = False,
) -> bool:
    """Return True if an IP address belongs to a private, loopback, link-local, or overlay range."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return ip_is_forbidden(addr.ipv4_mapped, allow_fake_ip=allow_fake_ip)
    if isinstance(addr, ipaddress.IPv4Address):
        if allow_fake_ip and addr in FAKE_IP_NET:
            return False
        if addr in CGNAT_NET:
            return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def host_is_public(
    raw_host: str,
    *,
    resolve_dns: bool = True,
    allow_fake_ip_for_domains: bool = True,
) -> bool:
    """Return True iff `raw_host` is a safe public IP or public domain name."""
    host = (raw_host or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.split("%", 1)[0]
    if not host:
        return False
    if host == "localhost" or host.endswith(FORBIDDEN_SUFFIXES):
        return False

    # Reject obfuscated integer, octal, or hexadecimal IPv4 literals (e.g. 2130706433, 0x7f.1)
    parts = host.split(".")
    if all(INT_OR_HEX_HOST_RE.match(p) for p in parts):
        try:
            packed = socket.inet_aton(host)
            addr = ipaddress.IPv4Address(packed)
            return not ip_is_forbidden(addr, allow_fake_ip=False)
        except OSError:
            return False

    # Reject direct private/local IP literals (never allow Fake-IP as a raw IP literal)
    try:
        addr = ipaddress.ip_address(host)
        return not ip_is_forbidden(addr, allow_fake_ip=False)
    except ValueError:
        pass

    # Single-label hostnames are treated as local/internal
    if "." not in host:
        return False

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            for item in infos:
                ip_str = item[4][0].split("%", 1)[0]
                try:
                    addr = ipaddress.ip_address(ip_str)
                    if ip_is_forbidden(addr, allow_fake_ip=allow_fake_ip_for_domains):
                        return False
                except ValueError:
                    return False
        except socket.gaierror:
            # Allow unresolved public domains when upstream proxy performs remote DNS
            pass
    return True
