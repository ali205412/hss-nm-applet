#!/usr/bin/python3 -I
"""
NetworkManager VPN service plugin for Hotspot Shield.

Service type: org.freedesktop.NetworkManager.hotspotshield

VPN profile data items (vpn.data):
  location   Pango location name ("optimal" or e.g. "united-kingdom-london")
  engine     auto | wireguard | proxy        (default auto)
  bridge     "" | tailscale:<exit-node>       (optional DPI bridge for WG)

Username = Hotspot Shield account email (vpn.user-name).
Secret "password" = account password.

Data planes:
  wireguard  Elite+Pango provision + node /wireguard/connect, kernel WG
             interface created by this daemon; NM adopts it via tundev.
  proxy      Pango proxy credentials + stunnel TLS bridge (127.0.0.1) +
             tun2proxy (virtual DNS) on a TUN device NM adopts.
  auto       wireguard, falling back to proxy if no WG handshake
             (e.g. ISPs that block UDP VPN protocols).

Routing is installed by the daemon (never-default towards NM): the WG
interface gets a fwmark + a snapshot routing table of the pre-tunnel
default route (which is the bridge, when configured), and main-table
0.0.0.0/1 + 128.0.0.0/1 (+ v6 halves) via the tunnel.
"""

import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, "/usr/libexec/nm-hotspotshield")

import gi

gi.require_version("NM", "1.0")
gi.require_version("GLib", "2.0")
from gi.repository import Gio, GLib, NM  # noqa: E402

import hss_api  # noqa: E402

SERVICE = "org.freedesktop.NetworkManager.hotspotshield"
RUNTIME_DIR = "/run/nm-hotspotshield"
STATUS_FILE = "/run/nm-hotspotshield/status.json"
# Mark/table base. Each connection takes a distinct slot (_slot) so several
# tunnels can run side by side without clobbering each other's routes; the
# base is offset by the interface number (hss0 -> slot 0, hss1 -> slot 1).
FWMARK_BASE = 0x4853  # "HS"
BASE_PROFILE = "HotspotShield"
RT_TABLE_BASE = 0x4853
TAILSCALE_FWMARK = "0x80000/0xff0000"
TUN2PROXY = os.environ.get("HSS_TUN2PROXY", "/usr/libexec/nm-hotspotshield/tun2proxy-bin")
STUNNEL = os.environ.get("HSS_STUNNEL", "/usr/libexec/nm-hotspotshield/stunnel")
WSTUNNEL = os.environ.get("HSS_WSTUNNEL", "/usr/libexec/nm-hotspotshield/wstunnel")
WGOBFS = os.environ.get("HSS_WGOBFS", "/usr/libexec/nm-hotspotshield/wg-obfuscator")


def log(msg):
    print(f"nm-hotspotshield: {msg}", file=sys.stderr, flush=True)


def _ip4_u(ip: str) -> int:
    """IPv4 as NM expects it: uint32 holding the address in network order."""
    return int.from_bytes(socket.inet_aton(ip), sys.byteorder)


def _run(args, check=False, timeout=15):
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{args[0]} failed: {(r.stdout + r.stderr).strip()[:300]}")
    return r


def _default_route():
    """(gateway, dev, src) of the current IPv4 default, or (None, dev, src)."""
    out = _run(["ip", "-4", "route", "show", "default"]).stdout.strip().splitlines()
    if not out:
        return None, None, None
    toks = out[0].split()
    gw = toks[2] if toks[1] == "via" else None
    dev = toks[toks.index("dev") + 1]
    src = toks[toks.index("src") + 1] if "src" in toks else None
    return gw, dev, src



def _other_tunnel_ifaces(mine):
    """Other active HSS tunnels (hss<N>) besides `mine`."""
    out = _run(["ip", "-4", "-o", "addr", "show"]).stdout
    found = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[1].rstrip(":")
        if name != mine and re.fullmatch(r"hss\d+", name):
            found.append(name)
    return found


def nm_device_for(connection):
    """Physical device this VPN connection was activated against, if any.

    For a VPN profile connection.interface-name names the *tunnel* interface,
    so ask NetworkManager which device the active connection is bound to.
    """
    try:
        cid = connection.get_setting_connection().get_id()
    except Exception:
        return None
    out = _run(["nmcli", "-t", "-f", "NAME,DEVICE,TYPE", "connection",
                "show", "--active"]).stdout
    for line in out.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[0] == cid and not parts[1].startswith("hss"):
            return parts[1] or None
    return None


class Engine:
    """Common bits for the data-plane engines."""

    def __init__(self, plugin):
        self.plugin = plugin
        self.iface = plugin.iface
        self.cancelled = threading.Event()

    def cleanup(self):
        pass


class WireguardEngine(Engine):
    def __init__(self, plugin):
        super().__init__(plugin)
        self.provide = None
        self.session = None
        self.keepalive_source = 0
        self.relay_process = None
        self._relay_log = None
        self.relay = None  # {"kind": "obfs"|"wstunnel", ...}

    def connect(self, client, location):
        """Provision + create iface + wait for handshake. Returns config info dict."""
        self.provide = client.provide("wireguard", location)
        priv, pub = client.new_wg_keypair()
        self.session = client.wg_connect(self.provide, pub)
        s = self.session
        log(f"wg session on {s.get('_server_name')} endpoint {s['connect_ip']}:{s['connect_port']} "
            f"internal {s['internal_ip']} ttl={s.get('ttl')}")

        conf = os.path.join(RUNTIME_DIR, "wg.conf")
        with open(conf, "w") as f:
            f.write("[Interface]\n")
            f.write(f"PrivateKey = {priv}\n")
            f.write(f"FwMark = {self.plugin.fwmark}\n")
            f.write("[Peer]\n")
            f.write(f"PublicKey = {s['server_public_key']}\n")
            f.write(f"Endpoint = {s['connect_ip']}:{s['connect_port']}\n")
            f.write("AllowedIPs = 0.0.0.0/0, ::/0\n")
            f.write(f"PersistentKeepalive = {s.get('persistent_keepalive') or s.get('persistent_keepalive_interval') or 10}\n")
        os.chmod(conf, 0o600)

        _run(["ip", "link", "del", self.iface])
        _run(["ip", "link", "add", self.iface, "type", "wireguard"], check=True)
        _run(["wg", "setconf", self.iface, conf], check=True)
        mtu = int(s.get("mtu") or 1420)
        _run(["ip", "link", "set", self.iface, "mtu", str(mtu), "up"], check=True)
        os.unlink(conf)

        info = {
            "engine": "wireguard",
            "mtu": mtu,
            "ip4_addr": s["internal_ip"],
            "ip4_prefix": int(s.get("internal_ip_len") or 32),
            "ip4_dns": [s["dns"]] if s.get("dns") else [],
            "ip6_addr": s.get("internal_ip6"),
            "ip6_prefix": int(s.get("internal_ip6_len") or 128),
            "ip6_dns": [s["dns6"]] if s.get("dns6") else [],
            "endpoint_ip4": s.get("_node_ipv4") or s["connect_ip"],
            "location": (s.get("_labels") or {}),
            "server": s.get("_server_name"),
            "ttl": int(s.get("ttl") or 900),
        }
        return info

    @staticmethod
    def _free_udp_port():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def enable_relay(self, info, relay_url, relay_prefix=""):
        """Repoint this session's peer at a local wstunnel UDP listener.

        The wstunnel server on the relay host forwards the de-encapsulated
        UDP datagrams to the already-provisioned HSS WireGuard endpoint.
        The HSS session/keypair does not change; WireGuard roaming handles
        the new source path.
        """
        from urllib.parse import urlparse

        local_port = self._free_udp_port()
        target = f"{self.session['connect_ip']}:{self.session['connect_port']}"
        args = [
            WSTUNNEL, "client",
            "-L", f"udp://127.0.0.1:{local_port}:{target}?timeout_sec=0",
        ]
        if relay_prefix:
            args += ["-P", relay_prefix]
        args.append(relay_url)
        self._relay_log = open(os.path.join(RUNTIME_DIR, "wstunnel.log"), "ab")
        log(f"starting wstunnel relay via {urlparse(relay_url).hostname or relay_url} to {target}")
        self.relay_process = subprocess.Popen(
            args, stdout=self._relay_log, stderr=self._relay_log)
        time.sleep(1.5)
        if self.relay_process.poll() is not None:
            raise RuntimeError("wstunnel client exited early; see wstunnel.log")
        _run(["wg", "set", self.iface, "peer", self.session["server_public_key"],
              "endpoint", f"127.0.0.1:{local_port}"], check=True)
        # WebSocket + TLS + the relay's own underlay add overhead.
        _run(["ip", "link", "set", self.iface, "mtu", "1280"], check=True)
        info["mtu"] = 1280
        info["transport"] = "wstunnel"
        info["relay_host"] = urlparse(relay_url).hostname or ""
        return info

    def enable_obfuscator(self, info, url, key, _target=None):
        """Carry the WireGuard datagrams through wg-obfuscator (UDP, STUN
        masked). Much faster than the WebSocket relay; the far end needs the
        same key and must be pointed at this session's node first.
        """
        from urllib.parse import urlparse

        parsed = urlparse(url if "://" in url else f"wss://{url}")
        port = parsed.port or int(os.environ.get("HSS_OBFS_PORT", "60010"))
        # Pass an IPv4 literal: the bundled static binary occasionally divides
        # by zero inside glibc's getaddrinfo while loading an NSS module.
        host = parsed.hostname or ""
        try:
            socket.inet_aton(host)
        except OSError:
            host = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0][4][0]
        target = f"{host}:{port}"
        local_port = self._free_udp_port()
        self._relay_log = open(os.path.join(RUNTIME_DIR, "wg-obfuscator.log"), "ab")
        log(f"starting wg-obfuscator to relay {target}")
        self.relay_process = subprocess.Popen(
            [WGOBFS, f"--source-lport={local_port}", f"--target={target}",
             f"--key={key}", "--masking=STUN", "--max-dummy=0", "--verbose=WARN"],
            stdout=self._relay_log, stderr=self._relay_log)
        time.sleep(1.0)
        if self.relay_process.poll() is not None:
            raise RuntimeError("wg-obfuscator exited early; see wg-obfuscator.log")
        _run(["wg", "set", self.iface, "peer", self.session["server_public_key"],
              "endpoint", f"127.0.0.1:{local_port}"], check=True)
        # STUN headers plus the relay's own underlay add per-packet overhead.
        _run(["ip", "link", "set", self.iface, "mtu", "1280"], check=True)
        info["mtu"] = 1280
        info["transport"] = "stun-obfuscated"
        # The obfuscator's own socket is unmarked, so it must bypass the
        # tunnel or its packets loop back in through hss0.
        info["relay_host"] = host
        return info

    def wait_handshake(self, timeout=12):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.cancelled.is_set():
                return False
            out = _run(["wg", "show", self.iface, "latest-handshakes"]).stdout.strip()
            for line in out.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit() and int(parts[1]) > 0:
                    return True
            time.sleep(0.7)
        return False

    def start_keepalive(self, client, ttl):
        interval = max(30, ttl - 30)

        def tick():
            try:
                client.wg_update(self.provide, self.session)
                log("wg session keepalive (update) ok")
            except Exception as e:
                log(f"wg session update failed: {e}")
            return True

        # run network call off the main loop thread pool of one
        def tick_async():
            threading.Thread(target=tick, daemon=True).start()
            return True

        self.keepalive_source = GLib.timeout_add_seconds(interval, tick_async)

    def cleanup(self):
        if self.keepalive_source:
            GLib.source_remove(self.keepalive_source)
            self.keepalive_source = 0
        self.cancelled.set()
        if self.relay_process and self.relay_process.poll() is None:
            self.relay_process.terminate()
            try:
                self.relay_process.wait(timeout=4)
            except Exception:
                self.relay_process.kill()
        if self._relay_log:
            try:
                self._relay_log.close()
            except Exception:
                pass
            self._relay_log = None
        _run(["ip", "link", "del", self.iface])
        if self.provide and self.session:
            try:
                self.plugin.client.wg_disconnect(self.provide, self.session)
            except Exception:
                pass


class ProxyEngine(Engine):
    """TUN -> tun2proxy -> (plain HTTP CONNECT) -> stunnel -> TLS -> HSS proxy."""

    LOCAL_ADDR = "10.0.0.33"

    def __init__(self, plugin):
        super().__init__(plugin)
        self.bridge = None
        self.tun2proxy = None
        self.provide = None

    @staticmethod
    def _free_port():
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def connect(self, client, location):
        self.provide = client.provide("proxy", location)
        last_err = None
        for srv in self.provide["servers"]:
            port = self._free_port()
            # stunnel is one threaded process. (socat's fork-per-connection
            # children get orphaned in CLOSE-WAIT when the listener dies.)
            conf = os.path.join(RUNTIME_DIR, "stunnel.conf")
            with open(conf, "w") as f:
                f.write(
                    "foreground = yes\n"
                    "pid =\n"
                    f"output = {os.path.join(RUNTIME_DIR, 'stunnel.log')}\n"
                    "[hss]\n"
                    "client = yes\n"
                    f"accept = 127.0.0.1:{port}\n"
                    f"connect = {srv['address']}:{srv.get('port') or 443}\n"
                    f"checkHost = {srv['address']}\n"
                    "verifyChain = yes\n"
                    "CAfile = /etc/pki/tls/certs/ca-bundle.crt\n"
                )
            os.chmod(conf, 0o600)
            self.bridge = subprocess.Popen(
                [STUNNEL, conf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.7)
            if self.bridge.poll() is None and self._probe(port):
                server = srv
                break
            self.bridge.terminate()
            try:
                self.bridge.wait(timeout=3)
            except Exception:
                self.bridge.kill()
            self.bridge = None
            last_err = srv.get("address")
        else:
            raise RuntimeError(f"no reachable proxy node (last: {last_err})")

        _run(["ip", "link", "del", self.iface])
        # Create a *persistent* TUN ourselves, then let tun2proxy attach by
        # name. Creating it through `ip tuntap` (ifconfig_t) makes SELinux
        # deny tun2proxy (our NetworkManager_t context) the tun_socket
        # relabelfrom; a device created by this process is already labelled
        # with our context. (--tun-fd would be nicer but tun2proxy 0.8.7 has
        # a validator bug: on Linux it demands --tun even with --tun-fd.)
        import fcntl
        import struct
        tun_fd = os.open("/dev/net/tun", os.O_RDWR)
        try:
            ifreq = struct.pack("16sH", self.iface.encode(), 0x0001 | 0x1000)  # IFF_TUN | IFF_NO_PI
            fcntl.ioctl(tun_fd, 0x400454CA, ifreq)        # TUNSETIFF
            fcntl.ioctl(tun_fd, 0x400454CB, struct.pack("i", 1))  # TUNSETPERSIST
        finally:
            os.close(tun_fd)
        _run(["ip", "addr", "add", self.LOCAL_ADDR, "peer", "10.0.0.1/24", "dev", self.iface], check=True)
        _run(["ip", "link", "set", self.iface, "mtu", "1400", "up"], check=True)

        proxy_url = (f"http://{self.provide['username']}:{self.provide['password']}"
                     f"@127.0.0.1:{port}")
        log_file = open(os.path.join(RUNTIME_DIR, "tun2proxy.log"), "ab")
        self.tun2proxy = subprocess.Popen(
            [TUN2PROXY, "--tun", self.iface, "--proxy", proxy_url,
             "--dns", "virtual", "--mtu", "1400", "--tcp-mss", "1360",
             "--max-sessions", "4000", "--verbosity", os.environ.get("HSS_TUN_VERBOSITY", "info")],
            stdout=log_file, stderr=log_file)
        time.sleep(1.5)
        if self.tun2proxy.poll() is not None:
            raise RuntimeError("tun2proxy exited early; see tun2proxy.log")

        return {
            "engine": "proxy",
            "mtu": 1400,
            "ip4_addr": self.LOCAL_ADDR,
            "ip4_prefix": 24,
            "ip4_dns": ["198.18.0.1"],
            "ip6_addr": None,
            "endpoint_ip4": server.get("ipv4"),
            "location": (server.get("labels") or {}),
            "server": server.get("name"),
            "ttl": 0,
        }

    def _probe(self, port):
        """CONNECT through the local bridge to a well-known host."""
        proxy = (f"http://{self.provide['username']}:{self.provide['password']}"
                 f"@127.0.0.1:{port}")
        r = _run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                  "--max-time", "10", "--proxy", proxy, "https://ipinfo.io/"], timeout=15)
        return r.returncode == 0 and r.stdout.strip().startswith("2")

    def cleanup(self):
        self.cancelled.set()
        for proc in (self.tun2proxy, self.bridge):
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except Exception:
                    proc.kill()
        _run(["ip", "link", "del", self.iface])


class HssPlugin(NM.VpnServicePlugin):
    __gtype_name__ = "HssVpnServicePlugin"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.client = hss_api.HssClient(log=lambda *a: log(" ".join(str(x) for x in a)))
        self.iface = "hss0"
        self._set_slot(0)
        self.engine = None
        self.worker = None
        self.bridge = ""
        self.underlay_dev = ""
        self.relay = ""
        self.relay_prefix = ""
        self.obfuscator = ""
        self.obfuscator_key = ""
        self.obfuscator_control = ""
        self._routes_snapshot = []
        os.makedirs(RUNTIME_DIR, mode=0o755, exist_ok=True)
        try:
            os.chmod(RUNTIME_DIR, 0o755)
        except OSError:
            pass
        self.connect("quit", lambda *_: _mainloop.quit())

    def _set_slot(self, slot):
        """Per-connection mark and routing tables, derived from the interface."""
        self.slot = slot
        self.fwmark = FWMARK_BASE + slot
        self.rt_table = RT_TABLE_BASE + slot * 4
        self.rt_table_rule = self.rt_table + 1
        self.rt_table_main = self.rt_table + 2
        self.rule_prio = 5180 + slot * 4

    # ---------------- vfuncs ----------------

    def do_connect(self, connection):
        return self._start(connection)

    def do_connect_interactive(self, connection, details):
        return self._start(connection)

    def do_new_secrets(self, connection):
        return self._start(connection)

    def do_disconnect(self):
        log("disconnect requested")
        self._teardown()
        return True

    # ---------------- connect flow ----------------

    def _start(self, connection):
        s_vpn = connection.get_setting_vpn()
        s_con = connection.get_setting_connection()
        if not s_vpn:
            raise GLib.Error.new_literal(
                NM.VpnPluginError.quark(), "connection has no VPN setting",
                NM.VpnPluginError.INVALIDCONNECTION)
        email = s_vpn.get_user_name() or s_vpn.get_data_item("username") or ""
        password = s_vpn.get_secret("password") or ""
        location = s_vpn.get_data_item("location") or "optimal"
        engine_name = (s_vpn.get_data_item("engine") or "auto").strip().lower()
        self.bridge = (s_vpn.get_data_item("bridge") or "").strip()
        self.relay = (s_vpn.get_data_item("relay") or "").strip()
        self.relay_prefix = (
            s_vpn.get_secret("relay-prefix")
            or s_vpn.get_data_item("relay-prefix")
            or ""
        ).strip()
        self.obfuscator = (s_vpn.get_data_item("obfuscator") or "").strip()
        self.obfuscator_key = (s_vpn.get_secret("obfuscator-key") or "").strip()
        self.obfuscator_control = (s_vpn.get_secret("obfuscator-control") or "").strip()
        slot_txt = (s_vpn.get_data_item("slot") or "").strip()
        self._set_slot(int(slot_txt) if slot_txt.isdigit() else 0)
        self.iface = f"hss{self.slot}"
        if not email or not password:
            raise GLib.Error.new_literal(
                NM.VpnPluginError.quark(),
                "Hotspot Shield email/password not set in the connection",
                NM.VpnPluginError.INVALIDCONNECTION)
        # Each tunnel leaves by its own link. The uplink is encoded in the
        # profile name (HotspotShield-<uplink>); NetworkManager reports an
        # arbitrary device for VPN profiles so it cannot be asked directly.
        cid_now = s_con.get_id() if s_con else ""
        self.underlay_dev = ""
        if "-" in cid_now:
            candidate = cid_now.split("-", 1)[1]
            if _run(["ip", "link", "show", candidate]).returncode == 0:
                self.underlay_dev = candidate
        log(f"connect: location={location} engine={engine_name} "
            f"underlay={self.underlay_dev or '-'} "
            f"relay={'obfs' if self.obfuscator else ('wstunnel' if self.relay else '-')} "
            f"bridge={self.bridge or '-'} iface={self.iface}")

        self.worker = threading.Thread(
            target=self._connect_worker, args=(email, password, location, engine_name),
            daemon=True)
        self.worker.start()
        return True

    def _connect_worker(self, email, password, location, engine_name):
        try:
            info = self._connect_inner(email, password, location, engine_name)
        except Exception as e:
            log(f"connect failed: {e}")
            self._teardown()
            reason = (NM.VpnPluginFailure.LOGIN_FAILED
                      if isinstance(e, hss_api.ApiError) and e.code == 403
                      else NM.VpnPluginFailure.CONNECT_FAILED)
            GLib.idle_add(self._fail, reason)
            return
        GLib.idle_add(self._announce, info)

    def _connect_inner(self, email, password, location, engine_name):
        client = self.client
        summary = client._account_summary(client.status())
        if not summary["authorized"] or summary.get("login") != email.strip().lower():
            summary = client.signin(email, password)
        log(f"signed in as {summary.get('login')} elite={summary.get('elite')}")

        bridge_active = False
        # A configured wstunnel relay uses Tailscale (if at all) only as the
        # underlay to the relay host; it does not need an exit node.
        if self.bridge.startswith("tailscale:") and not self.relay:
            node = self.bridge.split(":", 1)[1]
            log(f"enabling tailscale exit node {node} as bridge")
            self._tailscale_set([f"--exit-node={node}", "--exit-node-allow-lan-access=true"])
            bridge_active = True
            self._routes_snapshot = [("bridge", node)]
            time.sleep(3)

        info = None
        if engine_name in ("auto", "wireguard"):
            eng = WireguardEngine(self)
            try:
                info = eng.connect(client, location)
                info["transport"] = "direct"
                relayed = self.obfuscator or self.relay
                direct_timeout = 6 if relayed else (14 if engine_name == "wireguard" or bridge_active else 8)
                if eng.wait_handshake(timeout=direct_timeout):
                    self.engine = eng
                    log("wireguard handshake ok (direct)")
                elif self.obfuscator:
                    target = f"{info['endpoint_ip4']}:{eng.session['connect_port']}"
                    if self.obfuscator_control:
                        try:
                            self._set_obfuscator_target(target)
                        except Exception as e:
                            log(f"relay control failed ({e}); continuing with existing target")
                    log("no direct wireguard handshake; trying wg-obfuscator")
                    eng.enable_obfuscator(info, self.obfuscator, self.obfuscator_key, target)
                    if eng.wait_handshake(timeout=16):
                        self.engine = eng
                        log("wireguard handshake ok (wg-obfuscator)")
                    else:
                        log("no handshake via wg-obfuscator either")
                        eng.cleanup()
                        info = None
                        if not self.relay and engine_name == "wireguard":
                            raise RuntimeError("WireGuard handshake timed out direct and via relay")
                        if not self.relay:
                            raise RuntimeError("WireGuard handshake timed out direct and via obfuscator")
                elif self.relay:
                    log("no direct wireguard handshake; trying wstunnel relay")
                    eng.enable_relay(info, self.relay, self.relay_prefix)
                    if eng.wait_handshake(timeout=16):
                        self.engine = eng
                        log("wireguard handshake ok (wstunnel relay)")
                    else:
                        log("no wireguard handshake via relay either, tearing down wg engine")
                        eng.cleanup()
                        info = None
                        if engine_name == "wireguard":
                            raise RuntimeError("WireGuard handshake timed out direct and via relay")
                else:
                    log("no wireguard handshake (blocked network?), tearing down wg engine")
                    eng.cleanup()
                    info = None
                    if engine_name == "wireguard":
                        raise RuntimeError("WireGuard handshake timed out (UDP blocked?)")
            except Exception:
                eng.cleanup()
                if engine_name == "wireguard":
                    raise
                info = None

        if info is None:
            eng = ProxyEngine(self)
            info = eng.connect(client, location)
            self.engine = eng
            log(f"proxy engine up via {info.get('server')}")

        self._install_routes(info)
        return info

    def _set_obfuscator_target(self, target):
        """Tell the relay which Hotspot node this session belongs to."""
        url = self.obfuscator_control.rstrip("/") + "/target"
        body = json.dumps({"target": target}).encode()
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            log(f"relay target set to {target} ({r.status})")

    @staticmethod
    def _tailscale_set(args):
        """Run `tailscale set ...`. As NetworkManager_t we may not write to
        tailscaled.sock under SELinux, so fall back to a transient systemd
        unit, which executes in init's context."""
        r = _run(["tailscale", "set"] + args, timeout=30)
        if r.returncode == 0:
            return
        log(f"direct tailscale set failed ({(r.stdout + r.stderr)[:160].strip()}); trying systemd-run")
        r = _run(["systemd-run", "--quiet", "--collect", "--wait",
                  "/usr/bin/tailscale", "set"] + args, timeout=40)
        if r.returncode != 0:
            raise RuntimeError(f"tailscale set {args} failed: {(r.stdout + r.stderr).strip()[:200]}")

    # ---------------- routing ----------------

    def _copy_main_routes(self, family_args, table):
        """Copy non-default main-table routes (LAN, tether, ...) into a table."""
        out = _run(["ip"] + family_args + ["-o", "route", "show", "table", "main"]).stdout
        for line in out.splitlines():
            toks = line.split()
            if not toks or toks[0] in ("default", "local", "broadcast", "multicast", "unreachable", "throw"):
                continue
            if "dev" not in toks:
                continue
            prefix = toks[0]
            dev = toks[toks.index("dev") + 1]
            if dev == self.iface:
                continue
            args = ["ip"] + family_args + ["route", "replace", prefix]
            if "via" in toks:
                args += ["via", toks[toks.index("via") + 1]]
            args += ["dev", dev, "table", str(table)]
            _run(args)

    def _install_routes(self, info):
        """Snapshot pre-tunnel default into a fwmark table (WG) or add a host
        route to the proxy node (proxy), then steer everything else into the
        tunnel with split-default routes."""
        gw, dev, src = _default_route()
        if self.underlay_dev:
            # underlay must leave by the bound uplink, not by whatever the
            # main table happens to prefer for that destination
            u = _run(["ip", "-4", "route", "show", "default", "dev", self.underlay_dev]).stdout.split()
            if u:
                dev = self.underlay_dev
                gw = u[2] if len(u) > 1 and u[1] == "via" else None
        if info["engine"] == "wireguard":
            _run(["ip", "route", "flush", "table", str(self.rt_table)])
            if gw and dev:
                _run(["ip", "route", "add", "default", "via", gw, "dev", dev, "table", str(self.rt_table)])
            elif dev:
                _run(["ip", "route", "add", "default", "dev", dev, "table", str(self.rt_table)])
            _run(["ip", "rule", "add", "priority", str(self.rule_prio), "fwmark", hex(self.fwmark), "table", str(self.rt_table)], check=False)
            _run(["ip", "-6", "rule", "add", "priority", str(self.rule_prio), "fwmark", hex(self.fwmark), "table", str(self.rt_table)], check=False)
        elif info.get("endpoint_ip4") and gw and dev:
            self._routes_snapshot = getattr(self, "_routes_snapshot", []) + [("hostroute", info["endpoint_ip4"])]
            _run(["ip", "route", "replace", info["endpoint_ip4"], "via", gw, "dev", dev])
        if info["engine"] == "proxy":
            # HTTP CONNECT cannot carry UDP. Drop non-DNS UDP before it
            # reaches the TUN so apps fall back to TCP instead of creating
            # thousands of doomed tun2proxy UDP sessions (QUIC/WebRTC/STUN).
            _run(["nft", "add", "table", "inet", "nm-hotspotshield"])
            _run(["nft", "add", "chain", "inet", "nm-hotspotshield", "output",
                  "{", "type", "filter", "hook", "output", "priority", "0", ";", "policy", "accept", ";", "}"])
            _run(["nft", "add", "rule", "inet", "nm-hotspotshield", "output",
                  "oifname", self.iface, "udp", "dport", "!=", "53", "drop"])
        if info.get("relay_host") and gw and dev:
            relay_ip = None
            try:
                relay_ip = ipaddress.ip_address(info["relay_host"])
            except ValueError:
                try:
                    infos = socket.getaddrinfo(info["relay_host"], 443, type=socket.SOCK_STREAM)
                    relay_ip = ipaddress.ip_address(infos[0][4][0])
                except Exception:
                    relay_ip = None
            if relay_ip and relay_ip.version == 4 and not relay_ip.is_private:
                self._routes_snapshot = getattr(self, "_routes_snapshot", []) + [("hostroute", str(relay_ip))]
                _run(["ip", "route", "replace", str(relay_ip), "via", gw, "dev", dev])
        _run(["ip", "addr", "replace", f"{info['ip4_addr']}/{info['ip4_prefix']}", "dev", self.iface])
        if info.get("ip6_addr"):
            _run(["ip", "-6", "addr", "replace", f"{info['ip6_addr']}/{info['ip6_prefix']}", "dev", self.iface])
        # Split-default routes go into this connection's own table and are
        # selected by source address. Several tunnels can then coexist: with
        # routes in the main table the last one installed would claim every
        # packet and the others would dead-end.
        # Only tunnel when no other tunnel is up: with several, main-table
        # split routes would let the last one claim everything, so those are
        # reached by the source rule instead.
        others = [i for i in _other_tunnel_ifaces(self.iface)]
        for prefix in ("0.0.0.0/1", "128.0.0.0/1"):
            _run(["ip", "route", "replace", prefix, "dev", self.iface, "table", str(self.rt_table_rule)])
            if not others:
                _run(["ip", "route", "replace", prefix, "dev", self.iface])
        _run(["ip", "rule", "add", "priority", str(self.rule_prio + 2),
              "from", info["ip4_addr"], "lookup", str(self.rt_table_rule)], check=False)
        if info.get("ip6_addr"):
            for prefix in ("::/1", "8000::/1"):
                _run(["ip", "-6", "route", "replace", prefix, "dev", self.iface, "table", str(self.rt_table_rule)])
                if not others:
                    _run(["ip", "-6", "route", "replace", prefix, "dev", self.iface])
            _run(["ip", "-6", "rule", "add", "priority", str(self.rule_prio + 2),
                  "from", info["ip6_addr"], "lookup", str(self.rt_table_rule)], check=False)
        if self.bridge.startswith("tailscale:"):
            # Tailscale's exit-node default lives in its own table (52),
            # consulted before main, so our main-table tunnel routes would
            # lose. Give unmarked traffic a higher-priority lookup into an
            # HSS table; Tailscale's marked underlay traffic (fwmark
            # 0x80000/0xff0000) and our WG sockets (rule 5180) are exempt.
            for fam in ([], ["-6"]):
                _run(["ip"] + fam + ["route", "flush", "table", str(self.rt_table_main)])
                self._copy_main_routes(fam, self.rt_table_main)
            _run(["ip", "route", "replace", "100.64.0.0/10", "dev", "tailscale0", "table", str(self.rt_table_main)])
            _run(["ip", "-6", "route", "replace", "fd7a:115c:a1e0::/48", "dev", "tailscale0", "table", str(self.rt_table_main)])
            _run(["ip", "route", "replace", "default", "dev", self.iface, "table", str(self.rt_table_main)])
            _run(["ip", "rule", "add", "priority", str(self.rule_prio + 1), "not", "fwmark", TAILSCALE_FWMARK,
                  "lookup", str(self.rt_table_main)], check=False)
            if info.get("ip6_addr"):
                _run(["ip", "-6", "route", "replace", "default", "dev", self.iface, "table", str(self.rt_table_main)])
                _run(["ip", "-6", "rule", "add", "priority", str(self.rule_prio + 1), "not", "fwmark", TAILSCALE_FWMARK,
                      "lookup", str(self.rt_table_main)], check=False)

    def _remove_routes(self):
        _run(["nft", "delete", "table", "inet", "nm-hotspotshield"])
        for prefix in ("0.0.0.0/1", "128.0.0.0/1"):
            _run(["ip", "route", "del", prefix, "dev", self.iface])
            _run(["ip", "route", "flush", "table", str(self.rt_table_rule)])
        for prefix in ("::/1", "8000::/1"):
            _run(["ip", "-6", "route", "del", prefix, "dev", self.iface])
            _run(["ip", "-6", "route", "flush", "table", str(self.rt_table_rule)])
        # a remaining tunnel must become the default one again
        remaining = _other_tunnel_ifaces(self.iface)
        if len(remaining) == 1:
            for prefix in ("0.0.0.0/1", "128.0.0.0/1"):
                _run(["ip", "route", "replace", prefix, "dev", remaining[0]])
        _run(["ip", "rule", "del", "priority", str(self.rule_prio + 2)])
        _run(["ip", "-6", "rule", "del", "priority", str(self.rule_prio + 2)])
        _run(["ip", "rule", "del", "priority", str(self.rule_prio + 1)])
        _run(["ip", "-6", "rule", "del", "priority", str(self.rule_prio + 1)])
        _run(["ip", "route", "flush", "table", str(self.rt_table_main)])
        _run(["ip", "-6", "route", "flush", "table", str(self.rt_table_main)])
        _run(["ip", "rule", "del", "priority", str(self.rule_prio)])
        _run(["ip", "-6", "rule", "del", "priority", str(self.rule_prio)])
        _run(["ip", "route", "flush", "table", str(self.rt_table)])
        _run(["ip", "-6", "route", "flush", "table", str(self.rt_table)])
        for kind, value in getattr(self, "_routes_snapshot", []):
            if kind == "hostroute":
                _run(["ip", "route", "del", value])
        self._routes_snapshot = []

    # ---------------- NM announcements ----------------

    def _announce(self, info):
        config = {
            NM.VPN_PLUGIN_CONFIG_TUNDEV: GLib.Variant("s", self.iface),
            NM.VPN_PLUGIN_CONFIG_MTU: GLib.Variant("u", int(info["mtu"])),
            NM.VPN_PLUGIN_CONFIG_HAS_IP4: GLib.Variant("b", True),
            NM.VPN_PLUGIN_CONFIG_HAS_IP6: GLib.Variant("b", bool(info.get("ip6_addr"))),
        }
        if info.get("endpoint_ip4"):
            config[NM.VPN_PLUGIN_CONFIG_EXT_GATEWAY] = GLib.Variant("u", _ip4_u(info["endpoint_ip4"]))
        self.set_config(GLib.Variant("a{sv}", config))

        ip4 = {
            NM.VPN_PLUGIN_IP4_CONFIG_ADDRESS: GLib.Variant("u", _ip4_u(info["ip4_addr"])),
            NM.VPN_PLUGIN_IP4_CONFIG_PREFIX: GLib.Variant("u", int(info["ip4_prefix"])),
            NM.VPN_PLUGIN_IP4_CONFIG_NEVER_DEFAULT: GLib.Variant("b", True),
        }
        if info.get("ip4_dns"):
            ip4[NM.VPN_PLUGIN_IP4_CONFIG_DNS] = GLib.Variant(
                "au", [_ip4_u(d) for d in info["ip4_dns"]])
        self.set_ip4_config(GLib.Variant("a{sv}", ip4))

        if info.get("ip6_addr"):
            ip6 = {
                NM.VPN_PLUGIN_IP6_CONFIG_ADDRESS: GLib.Variant(
                    "ay", list(ipaddress.IPv6Address(info["ip6_addr"]).packed)),
                NM.VPN_PLUGIN_IP6_CONFIG_PREFIX: GLib.Variant("u", int(info["ip6_prefix"])),
                NM.VPN_PLUGIN_IP6_CONFIG_NEVER_DEFAULT: GLib.Variant("b", True),
            }
            if info.get("ip6_dns"):
                ip6[NM.VPN_PLUGIN_IP6_CONFIG_DNS] = GLib.Variant(
                    "aay", [list(ipaddress.IPv6Address(d).packed) for d in info["ip6_dns"]])
            self.set_ip6_config(GLib.Variant("a{sv}", ip6))

        if isinstance(self.engine, WireguardEngine) and info.get("ttl"):
            self.engine.start_keepalive(self.client, info["ttl"])
        try:
            import json as _json
            from pathlib import Path as _Path
            labels = info.get("location") or {}
            _Path(STATUS_FILE).write_text(_json.dumps({
                "engine": info["engine"], "transport": info.get("transport"), "server": info.get("server"),
                "city": labels.get("server_city"), "country": labels.get("server_country"),
                "since": int(time.time()),
            }))
            os.chmod(STATUS_FILE, 0o644)
        except Exception:
            pass
        return False

    def _fail(self, reason):
        self.failure(reason)
        return False

    # ---------------- teardown ----------------

    def _teardown(self):
        if getattr(self, "engine", None) is not None:
            try:
                self.engine.cleanup()
            except Exception as e:
                log(f"engine cleanup error: {e}")
            self.engine = None
        else:
            _run(["ip", "link", "del", self.iface])
        self._remove_routes()
        if self.bridge.startswith("tailscale:"):
            try:
                self._tailscale_set(["--exit-node="])
            except Exception as e:
                log(f"could not clear tailscale exit node: {e}")
        try:
            os.unlink(STATUS_FILE)
        except OSError:
            pass


def main():
    global _mainloop
    # With supports-multiple-connections NetworkManager starts one process per
    # connection and passes its unique bus name; every process must claim that
    # name instead of the shared one or they collide.
    service = SERVICE
    if "--bus-name" in sys.argv:
        idx = sys.argv.index("--bus-name")
        if len(sys.argv) > idx + 1:
            service = sys.argv[idx + 1]
    plugin = HssPlugin(service_name=service)
    try:
        plugin.init(None)
    except Exception as e:
        log(f"cannot claim D-Bus name {service}: {e}")
        return 1
    log("service started")
    signal.signal(signal.SIGTERM, lambda *_: _mainloop.quit())
    _mainloop.run()
    try:
        plugin._teardown()
    except Exception:
        pass
    return 0


_mainloop = GLib.MainLoop()

if __name__ == "__main__":
    sys.exit(main())
