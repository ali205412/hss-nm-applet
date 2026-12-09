#!/usr/bin/python3 -I
"""Tiny control endpoint for the wg-obfuscator relay.

  POST /<token>/target   JSON {"target": "<ip>:<port>"}   -> repoint + restart
  GET  /<token>/health                                    -> {"ok": true, ...}

Only reachable through the reverse proxy (or the Docker bridge), so the
token is the sole credential. It is compared in constant time.
"""

import hmac
import json
import os
import pathlib
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

COMPOSE_DIR = pathlib.Path("/home/yui/rclone-gmedia/docker")
ENV_FILE = COMPOSE_DIR / ".env"
TOKEN_FILE = pathlib.Path("/home/yui/.config/hss-nm/relay-control-token")
LISTEN = os.environ.get("RELAY_CONTROL_BIND", "172.18.0.1:18445")


def token():
    return TOKEN_FILE.read_text().strip()


def set_target(target: str):
    host, _, port = target.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError(f"bad target {target!r}")
    lines = ENV_FILE.read_text().splitlines() if ENV_FILE.exists() else []
    new = [l for l in lines if not l.startswith("WG_OBFS_TARGET=")]
    new.append(f"WG_OBFS_TARGET={target}")
    ENV_FILE.write_text("\n".join(new) + "\n")
    subprocess.run(["docker", "compose", "up", "-d", "--force-recreate", "wg-obfs"],
                   cwd=COMPOSE_DIR, capture_output=True, timeout=120)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self, path):
        parts = [p for p in path.split("?")[0].split("/") if p]
        return bool(parts) and hmac.compare_digest(parts[0], token())

    def do_GET(self):
        if not self._authorized(self.path):
            return self._send(401, {"ok": False, "error": "unauthorized"})
        env = ENV_FILE.read_text() if ENV_FILE.exists() else ""
        target = next((l.split("=", 1)[1] for l in env.splitlines()
                       if l.startswith("WG_OBFS_TARGET=")), None)
        return self._send(200, {"ok": True, "target": target})

    def do_POST(self):
        if not self._authorized(self.path):
            return self._send(401, {"ok": False, "error": "unauthorized"})
        length = int(self.headers.get("Content-Length") or 0)
        try:
            target = json.loads(self.rfile.read(length) or b"{}")["target"]
            set_target(target)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})
        return self._send(200, {"ok": True, "target": target})


if __name__ == "__main__":
    host, _, port = LISTEN.rpartition(":")
    if not TOKEN_FILE.exists():
        raise SystemExit(f"missing {TOKEN_FILE}")
    server = ThreadingHTTPServer((host, int(port)), Handler)
    print(f"relay control listening on {LISTEN}", flush=True)
    server.serve_forever()
