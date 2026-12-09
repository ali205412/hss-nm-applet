#!/usr/bin/python3 -I
"""
hss-nm — manage the Hotspot Shield NetworkManager connection.

  hss-nm setup [--email X] [--location L] [--engine auto|wireguard|proxy]
               [--bridge-tailscale NODE]
  hss-nm up [LOCATION] | down | status | locations [--refresh]
  hss-nm set-location LOCATION [--reconnect]

The account password is taken from the login keyring
(secret-tool service=hss-nm) when present, otherwise prompted.
It is stored as a system-owned NM secret on the profile.
"""

import argparse
import getpass
import json
import os
import subprocess
import sys
from pathlib import Path

CON_NAME = "HotspotShield"
SERVICE = "org.freedesktop.NetworkManager.hotspotshield"
CACHE = Path.home() / ".cache/hss-nm/locations.json"
STATUS_FILE = Path("/run/nm-hotspotshield/status.json")

sys.path.insert(0, "/usr/libexec/nm-hotspotshield")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def nmcli(args, timeout=60, quiet=False):
    r = subprocess.run(["nmcli"] + args, capture_output=True, text=True, timeout=timeout)
    if not quiet and (r.stdout or r.stderr):
        print((r.stdout + r.stderr).strip())
    return r


def connection_exists(name=CON_NAME):
    return nmcli(["-t", "-f", "NAME", "connection", "show"], quiet=True).stdout.find(name + "\n") >= 0 \
        or name in nmcli(["-t", "-f", "NAME", "connection", "show"], quiet=True).stdout.splitlines()


def get_password(email):
    try:
        pw = subprocess.run(["secret-tool", "lookup", "service", "hss-nm", "username", email],
                            capture_output=True, text=True, timeout=8).stdout
        if pw:
            return pw
    except Exception:
        pass
    return getpass.getpass(f"Hotspot Shield password for {email}: ")


def store_password(email, pw):
    try:
        subprocess.run(["secret-tool", "store", "--label=Hotspot Shield (hss-nm)",
                        "service", "hss-nm", "username", email],
                       input=pw, capture_output=True, text=True, timeout=8)
    except Exception:
        pass


def get_relay_prefix(args):
    if getattr(args, "relay_prefix_file", None):
        return Path(args.relay_prefix_file).read_text().strip()
    if os.environ.get("HSS_RELAY_PREFIX"):
        return os.environ["HSS_RELAY_PREFIX"].strip()
    try:
        value = subprocess.run(
            ["secret-tool", "lookup", "service", "hss-nm-relay", "username", "relay"],
            capture_output=True, text=True, timeout=8).stdout.strip()
        if value:
            return value
    except Exception:
        pass
    value = getpass.getpass("wstunnel relay path prefix (blank for none): ").strip()
    if value:
        try:
            subprocess.run(
                ["secret-tool", "store", "--label=Hotspot Shield relay (hss-nm)",
                 "service", "hss-nm-relay", "username", "relay"],
                input=value, capture_output=True, text=True, timeout=8)
        except Exception:
            pass
    return value


def cmd_setup(args):
    email = (args.email or "").strip() or input("Hotspot Shield email: ").strip()
    pw = get_password(email)
    store_password(email, pw)
    data = {"location": args.location, "engine": args.engine}
    if args.bridge_tailscale:
        data["bridge"] = f"tailscale:{args.bridge_tailscale}"
    secrets = {"password": pw}
    if args.relay:
        data["relay"] = args.relay
        prefix = get_relay_prefix(args)
        if prefix:
            secrets["relay-prefix"] = prefix
    if args.obfuscator:
        data["obfuscator"] = args.obfuscator
        key = Path(args.obfuscator_key_file).read_text().strip()
        if key:
            secrets["obfuscator-key"] = key
        if args.obfuscator_control:
            secrets["obfuscator-control"] = args.obfuscator_control
    data_str = ", ".join(f"{k}={v}" for k, v in data.items())
    secrets_str = ", ".join(f"{k}={v}" for k, v in secrets.items())
    if connection_exists(args.name):
        nmcli(["connection", "delete", args.name], quiet=True)
    r = nmcli([
        "connection", "add", "type", "vpn", "con-name", args.name, "ifname", "hss0",
        "vpn.service-type", SERVICE,
        "vpn.user-name", email,
        "vpn.data", data_str,
        "vpn.secrets", secrets_str,
        "vpn.timeout", "120",
        "ipv4.method", "auto", "ipv4.dns-priority", "-100", "ipv4.ignore-auto-dns", "no",
        "ipv6.method", "auto", "ipv6.dns-priority", "-100",
        "connection.autoconnect", "yes" if args.autoconnect else "no",
    ], quiet=True)
    if r.returncode != 0:
        print("nmcli failed:", (r.stdout + r.stderr).strip()[:600], file=sys.stderr)
        return 1
    extras = ""
    if args.obfuscator:
        extras += f", obfuscator={args.obfuscator}"
    if args.relay:
        extras += f", relay={args.relay}"
    if args.bridge_tailscale:
        extras += f", bridge=tailscale:{args.bridge_tailscale}"
    print(f"Created NM connection '{args.name}' (location={args.location}, engine={args.engine}{extras})")
    print("Connect with: hss-nm up    (or nm-applet / Waybar)")
    return 0


def is_active(name=CON_NAME):
    out = nmcli(["-t", "-f", "NAME", "connection", "show", "--active"], quiet=True).stdout
    return name in out.splitlines()


def cmd_up(args):
    if args.location:
        set_location(args.name, args.location)
    return 0 if nmcli(["connection", "up", args.name], timeout=150).returncode == 0 else 1


def cmd_down(args):
    return 0 if nmcli(["connection", "down", args.name]).returncode == 0 else 1


def cmd_status(args):
    active = is_active(args.name)
    info = {"connection": args.name, "active": active}
    if active and STATUS_FILE.exists():
        try:
            info.update(json.loads(STATUS_FILE.read_text()))
        except Exception:
            pass
    if args.json:
        print(json.dumps(info))
    elif not active:
        print(f"{args.name}: disconnected")
    else:
        loc = ", ".join(x for x in [info.get("city"), info.get("country")] if x) or "?"
        via = info.get("engine", "?")
        if info.get("transport") and info.get("transport") != via:
            via += f"/{info['transport']}"
        print(f"{args.name}: connected via {via} — {loc} ({info.get('server', '?')})")
    return 0


def fetch_locations():
    import hss_api
    client = hss_api.HssClient()
    email = client.state.data.get("email")
    if client.state.account_token is None:
        client.ensure_anonymous_token()
    if email:
        try:
            pw = subprocess.run(["secret-tool", "lookup", "service", "hss-nm", "username", email],
                                capture_output=True, text=True, timeout=8).stdout
            if pw:
                client.signin(email, pw)
        except Exception:
            pass
    locs = client.locations()
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    CACHE.write_text(json.dumps(locs))
    return locs


def cmd_locations(args):
    locs = None
    if not args.refresh and CACHE.exists():
        try:
            locs = json.loads(CACHE.read_text())
        except Exception:
            locs = None
    if locs is None:
        locs = fetch_locations()
    if args.json:
        print(json.dumps(locs))
        return 0
    current = current_location(args.name)
    print(f"{'* ' if current == 'optimal' else '  '}optimal\tOptimal (fastest)")
    for loc in locs:
        labels = loc.get("labels") or {}
        desc = loc.get("description") or loc["name"]
        mark = "* " if loc["name"] == current else "  "
        print(f"{mark}{loc['name']}\t{desc} [{labels.get('country', '')}]")
    return 0


def current_location(name=CON_NAME):
    out = nmcli(["-t", "-f", "vpn.data", "connection", "show", name], quiet=True).stdout
    for part in out.replace("vpn.data:", "").split(","):
        part = part.strip()
        if part.startswith("location"):
            return part.split("=", 1)[-1].strip()
    return "optimal"


def set_location(name, location):
    data_out = nmcli(["-t", "-f", "vpn.data", "connection", "show", name], quiet=True).stdout
    items = {}
    for part in data_out.replace("vpn.data:", "").split(","):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            items[k.strip()] = v.strip()
    items["location"] = location
    data_str = ", ".join(f"{k}={v}" for k, v in items.items())
    return nmcli(["connection", "modify", name, "vpn.data", data_str], quiet=True)


def cmd_set_location(args):
    set_location(args.name, args.location)
    print(f"Location set to {args.location}")
    if args.reconnect and is_active(args.name):
        nmcli(["connection", "down", args.name], quiet=True)
        return cmd_up(argparse.Namespace(name=args.name, location=None))
    return 0


def main():
    p = argparse.ArgumentParser(prog="hss-nm", description=__doc__)
    p.add_argument("--name", default=CON_NAME, help="NM connection name")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("setup")
    s.add_argument("--email")
    s.add_argument("--location", default="optimal")
    s.add_argument("--engine", default="auto", choices=["auto", "wireguard", "proxy"])
    s.add_argument("--bridge-tailscale", metavar="NODE", help="Tailscale exit node to bridge WG over")
    s.add_argument("--relay", metavar="WSS_URL", help="wstunnel relay URL for blocked direct WG")
    s.add_argument("--obfuscator", metavar="URL", help="wg-obfuscator relay base URL")
    s.add_argument("--obfuscator-key-file", metavar="PATH", help="file with the relay obfuscation key")
    s.add_argument("--obfuscator-control", metavar="URL", help="relay control URL ending in /<token>")
    s.add_argument("--relay-prefix-file", metavar="PATH", help="file containing the wstunnel path-prefix secret")
    s.add_argument("--autoconnect", action="store_true")
    s.set_defaults(fn=cmd_setup)

    s = sub.add_parser("up")
    s.add_argument("location", nargs="?")
    s.set_defaults(fn=cmd_up)

    s = sub.add_parser("down")
    s.set_defaults(fn=cmd_down)

    s = sub.add_parser("status")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_status)

    s = sub.add_parser("locations")
    s.add_argument("--refresh", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_locations)

    s = sub.add_parser("set-location")
    s.add_argument("location")
    s.add_argument("--reconnect", action="store_true")
    s.set_defaults(fn=cmd_set_location)

    args = p.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
