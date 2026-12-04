#!/usr/bin/env python3
"""Zero-Trust Dual-Port Reverse-Tunnel Security Guard (pure Python stdlib).

Exposes two hardened localhost listeners designed to sit behind SSH reverse tunnels:
  1. HTTP Allowlist Gate: forwards ONLY explicitly allowlisted (Method, Path) endpoints
     with per-route payload caps and timeouts; all other methods/paths receive 403 Forbidden.
  2. SSRF-Safe Egress Proxy Gate: forwards HTTP/CONNECT traffic to an upstream proxy
     while blocking loopback, RFC1918 LAN, link-local, Tailscale/CGNAT, IPv4-mapped IPv6,
     and obfuscated integer/hex/octal IPs, AND rewriting `Connection: close` on plain HTTP
     requests to eliminate HTTP/1.1 keep-alive host-check smuggling.
"""
from __future__ import annotations

import argparse
import http.client
import json
import socket
import socketserver
import sys
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .ssrf import host_is_public


@dataclass
class RoutePolicy:
    max_bytes: int = 2 * 1024 * 1024
    timeout: int = 60


@dataclass
class TunnelGuardConfig:
    api_listen: tuple[str, int] = ("127.0.0.1", 18765)
    api_upstream: tuple[str, int] = ("127.0.0.1", 8765)
    allowed_get_paths: dict[str, int] = field(default_factory=lambda: {"/v1/models": 15, "/health": 10})
    allowed_post_paths: dict[str, RoutePolicy] = field(
        default_factory=lambda: {
            "/v1/images/generations": RoutePolicy(max_bytes=4 * 1024 * 1024, timeout=180),
        }
    )
    proxy_listen: tuple[str, int] = ("127.0.0.1", 17897)
    proxy_upstream: tuple[str, int] = ("127.0.0.1", 7897)
    resolve_dns: bool = True
    allow_fake_ip_for_domains: bool = True

    @classmethod
    def from_json(cls, path: str | Path) -> "TunnelGuardConfig":
        raw = json.loads(Path(path).read_text(encoding="utf-8")).get("tunnel_guard", {})
        post_map = {
            k: RoutePolicy(max_bytes=int(v.get("max_bytes", 2 * 1024 * 1024)), timeout=int(v.get("timeout", 60)))
            for k, v in (raw.get("allowed_post_paths") or {}).items()
        }
        return cls(
            api_listen=(str(raw.get("api_listen_host", "127.0.0.1")), int(raw.get("api_listen_port", 18765))),
            api_upstream=(str(raw.get("api_upstream_host", "127.0.0.1")), int(raw.get("api_upstream_port", 8765))),
            allowed_get_paths={k: int(v) for k, v in (raw.get("allowed_get_paths") or {"/health": 10}).items()},
            allowed_post_paths=post_map,
            proxy_listen=(str(raw.get("proxy_listen_host", "127.0.0.1")), int(raw.get("proxy_listen_port", 17897))),
            proxy_upstream=(str(raw.get("proxy_upstream_host", "127.0.0.1")), int(raw.get("proxy_upstream_port", 7897))),
            resolve_dns=bool(raw.get("resolve_dns", True)),
            allow_fake_ip_for_domains=bool(raw.get("allow_fake_ip_for_domains", True)),
        )


def make_api_handler(cfg: TunnelGuardConfig):
    class ApiGuardHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args) -> None:
            sys.stderr.write(f"[api-guard] {self.address_string()} - {fmt % args}\n")

        def _deny(self, code: int = 403, msg: str = "Forbidden") -> None:
            body = (msg + "\n").encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _forward(self, method: str, path_only: str, body: bytes, timeout: int) -> None:
            host, port = cfg.api_upstream
            fwd_headers = {
                "Host": f"{host}:{port}",
                "Content-Length": str(len(body)),
            }
            if method == "POST":
                fwd_headers["Content-Type"] = self.headers.get("Content-Type", "application/json")
            auth = self.headers.get("Authorization")
            if auth:
                fwd_headers["Authorization"] = auth
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            try:
                conn.request(method, path_only, body=body if method == "POST" else None, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                self.send_response(resp.status, resp.reason)
                for k, v in resp.getheaders():
                    if k.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp_body)
            except Exception as e:
                self._deny(502, f"Upstream error: {type(e).__name__}")
            finally:
                conn.close()

        def do_GET(self) -> None:
            path_only = self.path.split("?", 1)[0]
            timeout = cfg.allowed_get_paths.get(path_only)
            if timeout is None:
                self._deny(403, "API guard: path not allowed")
                return
            self._forward("GET", path_only, b"", timeout)

        def do_POST(self) -> None:
            path_only = self.path.split("?", 1)[0]
            policy = cfg.allowed_post_paths.get(path_only)
            if policy is None:
                self._deny(403, "API guard: path not allowed")
                return
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._deny(400, "Bad Content-Length")
                return
            if length < 0 or length > policy.max_bytes:
                self._deny(413, "Payload too large")
                return
            body = self.rfile.read(length) if length > 0 else b""
            self._forward("POST", path_only, body, policy.timeout)

        def do_HEAD(self) -> None:
            self._deny(403, "API guard: method not allowed")

        def do_PUT(self) -> None:
            self._deny(403, "API guard: method not allowed")

        def do_DELETE(self) -> None:
            self._deny(403, "API guard: method not allowed")

        def do_PATCH(self) -> None:
            self._deny(403, "API guard: method not allowed")

    return ApiGuardHandler


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def make_proxy_handler(cfg: TunnelGuardConfig):
    class ProxyGuardHandler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            client: socket.socket = self.connection
            client.settimeout(30)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                try:
                    chunk = client.recv(8192)
                except OSError:
                    return
                if not chunk:
                    return
                buf += chunk
            header_end = buf.find(b"\r\n\r\n")
            if header_end == -1:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return
            head = buf[:header_end].decode("latin-1", errors="replace")
            first_line = head.split("\r\n", 1)[0]
            parts = first_line.split()
            if len(parts) < 3:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return
            method, target = parts[0].upper(), parts[1]
            if method == "CONNECT":
                host = target.split("]", 1)[0] + "]" if target.startswith("[") else target.rsplit(":", 1)[0]
            else:
                parsed = urlsplit(target)
                host = parsed.hostname or ""
                if not host:
                    for line in head.split("\r\n")[1:]:
                        if line.lower().startswith("host:"):
                            hval = line.split(":", 1)[1].strip()
                            host = hval.split("]", 1)[0] + "]" if hval.startswith("[") else hval.rsplit(":", 1)[0]
                            break

            if not host_is_public(
                host,
                resolve_dns=cfg.resolve_dns,
                allow_fake_ip_for_domains=cfg.allow_fake_ip_for_domains,
            ):
                sys.stderr.write(f"[proxy-guard] BLOCKED {method} {target} (host={host})\n")
                client.sendall(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                    b"Blocked: private/local target forbidden\n"
                )
                return

            # Force Connection: close on plain HTTP requests to prevent keep-alive host-check smuggling
            if method != "CONNECT":
                rest_body = buf[header_end + 4 :]
                hdr_lines = head.split("\r\n")
                filtered = [hdr_lines[0]]
                for line in hdr_lines[1:]:
                    low = line.lower()
                    if low.startswith("connection:") or low.startswith("proxy-connection:"):
                        continue
                    filtered.append(line)
                filtered.append("Connection: close")
                filtered.append("Proxy-Connection: close")
                buf = ("\r\n".join(filtered) + "\r\n\r\n").encode("latin-1") + rest_body

            try:
                upstream = socket.create_connection(cfg.proxy_upstream, timeout=15)
            except OSError:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                return

            client.settimeout(None)
            upstream.settimeout(None)
            try:
                upstream.sendall(buf)
                t1 = threading.Thread(target=_pipe, args=(client, upstream), daemon=True)
                t2 = threading.Thread(target=_pipe, args=(upstream, client), daemon=True)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
            finally:
                try:
                    upstream.close()
                except OSError:
                    pass

    return ProxyGuardHandler


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def build_servers(cfg: TunnelGuardConfig) -> tuple[ThreadingHTTPServer, ThreadedTCPServer]:
    api_srv = ThreadingHTTPServer(cfg.api_listen, make_api_handler(cfg))
    proxy_srv = ThreadedTCPServer(cfg.proxy_listen, make_proxy_handler(cfg))
    return api_srv, proxy_srv


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-Trust Dual-Port Reverse-Tunnel Security Guard")
    parser.add_argument("--config", type=str, default=None, help="Path to JSON configuration file")
    args = parser.parse_args()
    cfg = TunnelGuardConfig.from_json(args.config) if args.config else TunnelGuardConfig()
    api_srv, proxy_srv = build_servers(cfg)
    t_api = threading.Thread(target=api_srv.serve_forever, daemon=True)
    t_proxy = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
    t_api.start()
    t_proxy.start()
    print(f"[tunnel-guard] listening api={api_srv.server_address} proxy={proxy_srv.server_address}", flush=True)
    try:
        t_api.join()
        t_proxy.join()
    except KeyboardInterrupt:
        api_srv.shutdown()
        proxy_srv.shutdown()


if __name__ == "__main__":
    main()
