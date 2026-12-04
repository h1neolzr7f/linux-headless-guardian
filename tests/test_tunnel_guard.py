"""Live localhost integration tests for Zero-Trust TunnelGuard (API allowlist + SSRF proxy)."""
import http.client
import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from guardian.tunnel_guard import RoutePolicy, TunnelGuardConfig, build_servers


class _MockUpstream(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        body = json.dumps({"path": self.path, "ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(n)
        body = json.dumps({"echo": raw.decode(), "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _MockProxyRecorder(threading.Thread):
    """Captures raw forwarded HTTP bytes to verify Connection: close anti-smuggling rewrite."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(5)
        self.received: list[bytes] = []
        self._stop = False

    def run(self):
        self.sock.settimeout(0.5)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            data = conn.recv(8192)
            self.received.append(data)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            conn.close()

    def close(self):
        self._stop = True
        self.sock.close()


class TestTunnelGuardIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream = HTTPServer(("127.0.0.1", 0), _MockUpstream)
        cls.up_port = cls.upstream.server_address[1]
        threading.Thread(target=cls.upstream.serve_forever, daemon=True).start()

        cls.mock_proxy = _MockProxyRecorder()
        cls.mock_proxy.start()

        cfg = TunnelGuardConfig(
            api_listen=("127.0.0.1", 0),
            api_upstream=("127.0.0.1", cls.up_port),
            allowed_get_paths={"/v1/models": 10},
            allowed_post_paths={"/v1/images/generations": RoutePolicy(max_bytes=64, timeout=10)},
            proxy_listen=("127.0.0.1", 0),
            proxy_upstream=("127.0.0.1", cls.mock_proxy.port),
            resolve_dns=False,
        )
        cls.api_srv, cls.proxy_srv = build_servers(cfg)
        cls.api_port = cls.api_srv.server_address[1]
        cls.proxy_port = cls.proxy_srv.server_address[1]
        threading.Thread(target=cls.api_srv.serve_forever, daemon=True).start()
        threading.Thread(target=cls.proxy_srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.api_srv.shutdown()
        cls.api_srv.server_close()
        cls.proxy_srv.shutdown()
        cls.proxy_srv.server_close()
        cls.upstream.shutdown()
        cls.upstream.server_close()
        cls.mock_proxy.close()

    def test_api_allowlist_and_blocks(self) -> None:
        # Allowed GET
        conn = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=5)
        conn.request("GET", "/v1/models")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(resp.read())["path"], "/v1/models")
        conn.close()

        # Disallowed admin GET -> 403
        conn = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=5)
        conn.request("GET", "/admin/secrets")
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()

        # Allowed POST within cap -> 200
        conn = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=5)
        conn.request("POST", "/v1/images/generations", body=b'{"prompt":"cat"}')
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertIn("cat", resp.read().decode())
        conn.close()

        # POST exceeding max_bytes (64) -> 413
        conn = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=5)
        conn.request("POST", "/v1/images/generations", body=b"x" * 128)
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()

        # DELETE method -> 403
        conn = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=5)
        conn.request("DELETE", "/v1/models")
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()

    def test_proxy_blocks_ssrf_and_rewrites_connection_close(self) -> None:
        # SSRF CONNECT to loopback -> 403
        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=5) as s:
            s.sendall(b"CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n")
            resp = s.recv(4096)
            self.assertIn(b"403 Forbidden", resp)

        # SSRF obfuscated hex IP -> 403
        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=5) as s:
            s.sendall(b"GET http://0x7f.1/admin HTTP/1.1\r\nHost: 0x7f.1\r\n\r\n")
            resp = s.recv(4096)
            self.assertIn(b"403 Forbidden", resp)

        # Public plain HTTP with keep-alive -> allowed AND rewritten to Connection: close
        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=5) as s:
            s.sendall(
                b"GET http://example.com/test HTTP/1.1\r\n"
                b"Host: example.com\r\n"
                b"Proxy-Connection: keep-alive\r\n"
                b"Connection: keep-alive\r\n\r\n"
            )
            resp = s.recv(4096)
            self.assertIn(b"200 OK", resp)
        self.assertTrue(self.mock_proxy.received)
        forwarded = self.mock_proxy.received[-1].decode("latin-1")
        self.assertIn("Connection: close", forwarded)
        self.assertIn("Proxy-Connection: close", forwarded)
        self.assertNotIn("keep-alive", forwarded.lower())


if __name__ == "__main__":
    unittest.main()
