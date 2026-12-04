"""Live mock Clash/Mihomo controller tests for guardian.proxy_reactor."""
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from guardian.proxy_reactor import ProxyReactor, ReactorConfig


class _MockControllerState:
    def __init__(self) -> None:
        self.deleted_ids: list[str] = []
        self.healthchecks: list[str] = []


def _make_mock_controller(state: _MockControllerState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send_json(self, obj: dict, status: int = 200):
            raw = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/proxies":
                self._send_json(
                    {
                        "proxies": {
                            "node-dead": {"alive": False},
                            "node-healthy": {"alive": True},
                            "VIP-Group": {"now": "node-healthy"},
                        }
                    }
                )
            elif self.path == "/connections":
                self._send_json(
                    {
                        "connections": [
                            {"id": "conn-dead-1", "chains": ["node-dead", "VIP-Group"], "metadata": {"host": "a.example.com"}},
                            {"id": "conn-ok-2", "chains": ["node-healthy", "VIP-Group"], "metadata": {"host": "b.example.com"}},
                            {"id": "conn-ctrl-3", "chains": ["node-healthy"], "metadata": {"host": "rpc.control.example.com"}},
                        ]
                    }
                )
            elif self.path.startswith("/providers/proxies/") and self.path.endswith("/healthcheck"):
                prov = self.path.split("/")[3]
                state.healthchecks.append(prov)
                self._send_json({"ok": True})
            else:
                self._send_json({}, status=404)

        def do_DELETE(self):
            if self.path.startswith("/connections/"):
                cid = self.path.split("/", 2)[2]
                state.deleted_ids.append(cid)
                self._send_json({"deleted": cid})
            else:
                self._send_json({}, status=404)

    return Handler


class TestProxyReactor(unittest.TestCase):
    def test_surgical_pruning_and_atomic_state(self) -> None:
        st = _MockControllerState()
        srv = HTTPServer(("127.0.0.1", 0), _make_mock_controller(st))
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                state_path = Path(td) / "reactor-state.json"
                cfg = ReactorConfig(
                    api_base=f"http://127.0.0.1:{port}",
                    providers=["prov-main"],
                    control_plane_hosts=["control.example.com"],
                    state_file=state_path,
                    healthcheck_debounce_sec=60.0,
                )
                reactor = ProxyReactor(cfg)

                # Non-fault log line -> ignored
                self.assertFalse(reactor.handle_log_line('{"type":"info","payload":"normal heartbeat"}'))
                self.assertEqual(st.deleted_ids, [])

                # Fault log line -> triggers debounced healthcheck + prunes ONLY dead-leaf conn-dead-1
                self.assertTrue(reactor.handle_log_line('{"type":"warning","payload":"dial tcp: i/o timeout"}'))
                self.assertEqual(st.healthchecks, ["prov-main"])
                self.assertEqual(st.deleted_ids, ["conn-dead-1"])

                # Second immediate fault -> healthcheck debounced (still only 1), healthy conn untouched!
                self.assertTrue(reactor.handle_log_line('{"type":"warning","payload":"connect error"}'))
                self.assertEqual(st.healthchecks, ["prov-main"])

                # Surgical control-plane host reset -> closes ONLY conn-ctrl-3
                pruned = reactor.client.prune_host_connections(["control.example.com"])
                self.assertEqual(pruned, 1)
                self.assertIn("conn-ctrl-3", st.deleted_ids)
                self.assertNotIn("conn-ok-2", st.deleted_ids)

                # Atomic telemetry JSON exists and parses cleanly
                snap = json.loads(state_path.read_text(encoding="utf-8"))
                self.assertEqual(snap["stats"]["fault_events"], 2)
                self.assertEqual(snap["stats"]["healthchecks_triggered"], 1)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
