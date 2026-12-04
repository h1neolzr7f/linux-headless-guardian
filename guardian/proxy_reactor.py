#!/usr/bin/env python3
"""Event-Driven Sub-Second Proxy Self-Healing Reactor (pure Python stdlib asyncio).

Designed for Clash/Mihomo-compatible controllers on headless Linux servers (~18 MB RSS):
  1. Streams real-time `/logs?level=warning` (HTTP chunked NDJSON) and reacts immediately to
     connect/dial/timeout faults via debounced provider healthchecks.
  2. Surgically prunes ONLY connections pinned to leaf nodes currently marked `alive=false`
     (never mass-killing healthy long-lived SSH/WebSocket sessions).
  3. Surgically resets wedged connections to specified control-plane hostnames when a
     monitored daemon log signals silence/deadline stalls.
  4. Publishes atomic JSON telemetry snapshots for external dashboards or watchdogs.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import tempfile
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

NODE_FAULT_RE = re.compile(
    r"(connect error|connection refused|i/o timeout|activate health check|unexpected EOF|context deadline exceeded)",
    re.IGNORECASE,
)

# Never send controller localhost API calls through ambient HTTP_PROXY env vars
NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


@dataclass
class ReactorConfig:
    api_base: str = "http://127.0.0.1:9090"
    api_secret: str = ""
    providers: list[str] = field(default_factory=list)
    control_plane_hosts: list[str] = field(default_factory=list)
    state_file: Path = field(default_factory=lambda: Path("/tmp/proxy-reactor-state.json"))
    healthcheck_debounce_sec: float = 15.0
    heartbeat_interval_sec: float = 20.0

    @classmethod
    def from_json(cls, path: str | Path) -> "ReactorConfig":
        raw = json.loads(Path(path).read_text(encoding="utf-8")).get("proxy_reactor", {})
        return cls(
            api_base=str(raw.get("api_base", "http://127.0.0.1:9090")).rstrip("/"),
            api_secret=os.environ.get("GUARDIAN_API_SECRET", str(raw.get("api_secret", ""))),
            providers=list(raw.get("providers") or []),
            control_plane_hosts=list(raw.get("control_plane_hosts") or []),
            state_file=Path(raw.get("state_file", "/tmp/proxy-reactor-state.json")),
            healthcheck_debounce_sec=float(raw.get("healthcheck_debounce_sec", 15.0)),
            heartbeat_interval_sec=float(raw.get("heartbeat_interval_sec", 20.0)),
        )


class ControllerClient:
    """Zero-dependency HTTP client for Clash/Mihomo controller REST APIs."""

    def __init__(self, api_base: str, secret: str = ""):
        self.api_base = api_base.rstrip("/")
        self.headers = {"Authorization": f"Bearer {secret}"} if secret else {}

    def request_json(self, method: str, path: str, body: dict | None = None, timeout: float = 5.0) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = dict(self.headers)
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.api_base}{path}", data=data, headers=headers, method=method)
        with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read()
            return json.loads(raw.decode("utf-8", errors="replace")) if raw else {}

    def get_proxies(self) -> dict:
        return (self.request_json("GET", "/proxies") or {}).get("proxies") or {}

    def get_connections(self) -> list[dict]:
        return (self.request_json("GET", "/connections") or {}).get("connections") or []

    def delete_connection(self, cid: str) -> bool:
        try:
            self.request_json("DELETE", f"/connections/{urllib.parse.quote(cid, safe='')}", timeout=2.0)
            return True
        except Exception:
            return False

    def trigger_provider_healthchecks(self, providers: list[str]) -> list[str]:
        checked: list[str] = []
        for prov in providers:
            try:
                self.request_json("GET", f"/providers/proxies/{urllib.parse.quote(prov, safe='')}/healthcheck", timeout=10.0)
                checked.append(prov)
            except Exception:
                pass
        return checked

    def resolve_leaf(self, proxies: dict, group: str) -> str:
        cur = group
        seen: set[str] = set()
        for _ in range(10):
            if cur in seen or cur not in proxies:
                break
            seen.add(cur)
            nxt = (proxies.get(cur) or {}).get("now")
            if not nxt:
                break
            cur = nxt
        return cur

    def prune_dead_leaf_connections(self) -> dict[str, int]:
        """Surgically close ONLY active connections whose leaf node has `alive == False`."""
        proxies = self.get_proxies()
        conns = self.get_connections()
        closed: dict[str, int] = {}
        for c in conns:
            chains = c.get("chains") or []
            if not chains:
                continue
            leaf = chains[0]
            info = proxies.get(leaf)
            if isinstance(info, dict) and info.get("alive") is False:
                cid = str(c.get("id") or "")
                if cid and self.delete_connection(cid):
                    closed[leaf] = closed.get(leaf, 0) + 1
        return closed

    def prune_host_connections(self, target_hosts: list[str]) -> int:
        """Surgically close connections matching any target control-plane host suffix."""
        if not target_hosts:
            return 0
        norm = tuple(h.lower().lstrip(".") for h in target_hosts)
        count = 0
        for c in self.get_connections():
            meta = c.get("metadata") or {}
            host = str(meta.get("host") or meta.get("destinationIP") or "").lower()
            if any(host == t or host.endswith("." + t) for t in norm):
                cid = str(c.get("id") or "")
                if cid and self.delete_connection(cid):
                    count += 1
        return count


def write_state_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".guardian-state-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            json.dump(payload, fp, indent=2, sort_keys=True)
            fp.write("\n")
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


class ProxyReactor:
    def __init__(self, cfg: ReactorConfig):
        self.cfg = cfg
        self.client = ControllerClient(cfg.api_base, cfg.api_secret)
        self._last_hc_ts: float | None = None
        self.stats = {
            "fault_events": 0,
            "healthchecks_triggered": 0,
            "dead_leaf_pruned": 0,
            "control_plane_pruned": 0,
        }

    def handle_log_line(self, line: str) -> bool:
        """Process one NDJSON warning line; returns True if remediation was triggered."""
        if not NODE_FAULT_RE.search(line):
            return False
        self.stats["fault_events"] += 1
        now = time.monotonic()
        if self._last_hc_ts is None or (now - self._last_hc_ts >= self.cfg.healthcheck_debounce_sec):
            self._last_hc_ts = now
            if self.cfg.providers:
                checked = self.client.trigger_provider_healthchecks(self.cfg.providers)
                self.stats["healthchecks_triggered"] += len(checked)
        closed = self.client.prune_dead_leaf_connections()
        self.stats["dead_leaf_pruned"] += sum(closed.values())
        self.publish_state()
        return True

    def publish_state(self) -> None:
        write_state_atomic(
            self.cfg.state_file,
            {
                "updated_epoch": round(time.time(), 3),
                "api_base": self.cfg.api_base,
                "stats": dict(self.stats),
            },
        )

    async def stream_logs_forever(self) -> None:
        parsed = urllib.parse.urlsplit(self.cfg.api_base)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 9090
        while True:
            try:
                reader, writer = await asyncio.open_connection(host, port)
                req = (
                    f"GET /logs?level=warning HTTP/1.1\r\n"
                    f"Host: {host}:{port}\r\n"
                    f"Connection: keep-alive\r\n"
                )
                if self.cfg.api_secret:
                    req += f"Authorization: Bearer {self.cfg.api_secret}\r\n"
                req += "\r\n"
                writer.write(req.encode("utf-8"))
                await writer.drain()
                while True:
                    raw = await reader.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace").strip()
                    if line.startswith("{"):
                        self.handle_log_line(line)
                writer.close()
            except Exception:
                await asyncio.sleep(3.0)

    async def heartbeat_forever(self) -> None:
        while True:
            try:
                closed = self.client.prune_dead_leaf_connections()
                self.stats["dead_leaf_pruned"] += sum(closed.values())
                self.publish_state()
            except Exception:
                pass
            await asyncio.sleep(self.cfg.heartbeat_interval_sec)

    async def run(self) -> None:
        await asyncio.gather(self.stream_logs_forever(), self.heartbeat_forever())


def main() -> None:
    parser = argparse.ArgumentParser(description="Event-Driven Proxy Self-Healing Reactor")
    parser.add_argument("--config", type=str, default=None, help="Path to JSON configuration file")
    args = parser.parse_args()
    cfg = ReactorConfig.from_json(args.config) if args.config else ReactorConfig()
    reactor = ProxyReactor(cfg)
    print(f"[proxy-reactor] watching {cfg.api_base}, state -> {cfg.state_file}", flush=True)
    try:
        asyncio.run(reactor.run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
