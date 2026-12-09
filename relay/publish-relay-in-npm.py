#!/usr/bin/python3 -I
"""Add the two secret relay locations to an Nginx Proxy Manager host.

  publish-relay-in-npm.py HOST_ID NPM_API_TOKEN

Creates
  /<relay-prefix>       -> 172.18.0.1:18444  (wstunnel, WebSocket)
  /<token>/target       -> 172.18.0.1:18445  (control endpoint)

and enables WebSocket upgrades on the host. Idempotent.
"""

import json
import pathlib
import sys
import urllib.request

API = "https://nginx.kotegawa.org/api"


def call(method, path, token, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        API + path, data=data, method=method,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read() or b"{}")


def main():
    host_id, token = int(sys.argv[1]), sys.argv[2]
    relay_prefix = pathlib.Path.home().joinpath(
        ".config/hss-nm/relay-prefix").read_text().strip()
    control = pathlib.Path.home().joinpath(
        ".config/hss-nm/relay-control-token").read_text().strip()

    host = call("GET", f"/nginx/proxy-hosts/{host_id}", token)
    locations = [l for l in (host.get("locations") or [])
                 if int(l.get("forward_port") or 0) not in (18444, 18445)]
    locations += [
        {"path": "/" + relay_prefix,
         "advanced_config": "proxy_buffering off;\nproxy_read_timeout 3600s;\nproxy_send_timeout 3600s;",
         "forward_scheme": "http", "forward_host": "172.18.0.1", "forward_port": 18444},
        {"path": f"/{control}/target",
         "advanced_config": "proxy_buffering off;",
         "forward_scheme": "http", "forward_host": "172.18.0.1", "forward_port": 18445},
    ]
    updated = call("PUT", f"/nginx/proxy-hosts/{host_id}", token,
                   {"allow_websocket_upgrade": True, "locations": locations})
    print("host", host_id, "locations:", [l["path"] for l in updated["locations"]])
    print("domains:", updated["domain_names"])


if __name__ == "__main__":
    main()
