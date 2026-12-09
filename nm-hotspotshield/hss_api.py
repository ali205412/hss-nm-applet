#!/usr/bin/python3 -I
"""
Hotspot Shield control-plane client for the NetworkManager plugin.

Clean-room implementation from the publicly documented schemas in the
unofficial Firefox port (hss-firefox-0.2.2) plus the node's
/wireguard/connect|update|disconnect provisioning API:

  Elite   https://{elite-proxy.protected.net|api.hsselite.com}/1/plain/
          protobuf: status, signin, signout, vpn-auth -> JWT
  Pango   https://api.pango-cloud.com/user
          /login (JWT) -> session, /locations, /provide?type=proxy|wireguard|...
  Node    https://<node-address>/wireguard/connect
          {client_public_key, username, password} ->
          {session_id, server_public_key, internal_ip(6), connect_ip(6),
           connect_port, dns(6), mtu, persistent_keepalive*, ttl, rx_timeout}

Note: "api.hsselite.com" is SNI-filtered on some ISPs (observed TE/EG);
its canonical DNS target elite-proxy.protected.net serves the same API,
so that host is tried first.

State (device hash + account token) is kept in a 0600 JSON file in the
state directory: /var/lib/nm-hotspotshield when root, otherwise
~/.local/state/hss-nm (or $HSS_STATE_DIR).
"""

import base64
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ELITE_HOSTS = (
    "https://elite-proxy.protected.net/1/plain/",
    "https://api.hsselite.com/1/plain/",
)
PANGO_URLS = (
    "https://api.pango-cloud.com/user",
)
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

PREMIUM_PACKAGE_IDS = (1, 10, 11, 15)


class ApiError(RuntimeError):
    def __init__(self, message, code=None, http_status=None, auth_failed=False):
        super().__init__(message)
        self.code = code
        self.http_status = http_status
        self.auth_failed = auth_failed


# ------------------------- minimal protobuf -------------------------

def _varint(v: int) -> bytes:
    if v < 0:
        v += 1 << 64
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def _read_varint(buf: bytes, pos: int):
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _fvar(num, v):
    return _varint((num << 3) | 0) + _varint(v)


def _fbytes(num, data: bytes):
    return _varint((num << 3) | 2) + _varint(len(data)) + data


def _fstr(num, s):
    return _fbytes(num, s.encode())


def _decode(buf: bytes):
    out = {}
    pos = 0
    while pos < len(buf):
        key, pos = _read_varint(buf, pos)
        num, wire = key >> 3, key & 7
        if wire == 0:
            val, pos = _read_varint(buf, pos)
        elif wire == 2:
            ln, pos = _read_varint(buf, pos)
            raw = buf[pos:pos + ln]
            pos += ln
            try:
                s = raw.decode()
                val = s if s.isprintable() else raw
            except UnicodeDecodeError:
                val = raw
        elif wire == 1:
            val = buf[pos:pos + 8]
            pos += 8
        elif wire == 5:
            val = buf[pos:pos + 4]
            pos += 4
        else:
            raise ValueError(f"bad wire type {wire}")
        out.setdefault(num, []).append(val)
    return out


def _first(dec, num, default=None):
    vals = dec.get(num)
    return vals[0] if vals else default


def _parse_user_status(raw):
    if not isinstance(raw, (bytes, bytearray)):
        return None
    d = _decode(bytes(raw))
    packages = []
    for p in d.get(2, []):
        if isinstance(p, (bytes, bytearray)):
            pd = _decode(bytes(p))
            packages.append({
                "id": _first(pd, 1),
                "is_active": bool(_first(pd, 2, 0)),
                "expires": _first(pd, 3),
                "lifetime": bool(_first(pd, 4, 0)),
            })
    return {
        "packages_list": d.get(1, []),
        "packages": packages,
        "login": _first(d, 3),
        "devices_max": _first(d, 4),
        "devices_used": _first(d, 5),
        "is_anonymous": (bool(_first(d, 6, 0)) if 6 in d else None),
    }


def _parse_response_status(raw):
    if not isinstance(raw, (bytes, bytearray)):
        return None
    d = _decode(bytes(raw))
    return {
        "success": bool(_first(d, 1, 0)),
        "error_code": _first(d, 2),
        "error_message": _first(d, 3),
        "server_time": _first(d, 5),
    }


def _jwt_expiry_ms(jwt):
    try:
        payload = jwt.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        obj = json.loads(base64.urlsafe_b64decode(payload))
        return int(obj["exp"]) * 1000
    except Exception:
        return 0


# ------------------------------ state ------------------------------

def default_state_dir() -> Path:
    env = os.environ.get("HSS_STATE_DIR")
    if env:
        return Path(env)
    if os.geteuid() == 0:
        return Path("/var/lib/nm-hotspotshield")
    return Path.home() / ".local/state/hss-nm"


class State:
    def __init__(self, state_dir=None):
        self.dir = Path(state_dir) if state_dir else default_state_dir()
        self.path = self.dir / "state.json"
        self.data = {}
        try:
            self.data = json.loads(self.path.read_text())
        except Exception:
            self.data = {}

    def save(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data))
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def device_hash(self):
        h = self.data.get("hash")
        if not h:
            h = "HC" + secrets.token_hex(16)
            self.data["hash"] = h
            self.save()
        return h

    @property
    def account_token(self):
        return self.data.get("account_token")

    @account_token.setter
    def account_token(self, value):
        if value:
            self.data["account_token"] = value
            self.save()


# ------------------------------ client ------------------------------

class HssClient:
    """One device identity + (optional) signed-in account."""

    def __init__(self, state=None, platform=7, timeout=20, log=lambda *a: None):
        self.state = state or State()
        self.platform = platform
        self.timeout = timeout
        self.log = log
        self._jwt_cache = None          # (jwt, method, expires_ms, token_type)
        self._pango_session = None
        self._pango_identity = None

    # ----- device info -----
    def _device_info(self, token=None):
        parts = [
            _fvar(1, self.platform),                 # EXTENSION_FFOX
            _fstr(2, self.state.device_hash()),
            _fstr(3, "com.anchorfree.extchrome"),
            _fvar(4, 50212),                          # upstream 5.2.12
            _fstr(5, "Linux"),
            _fstr(6, "Linux"),
            _fstr(7, "X11"),
            _fstr(8, "en"),
        ]
        if token:
            parts.append(_fstr(10, token))
        return b"".join(parts)

    @property
    def device_id(self):
        return f"hss_unified_{self.state.device_hash()}"

    # ----- http helpers -----
    def _elite_call(self, endpoint, body: bytes):
        last = None
        for base in ELITE_HOSTS:
            req = urllib.request.Request(base + endpoint, data=body, method="POST", headers={
                "User-Agent": UA, "Content-Type": "application/octet-stream"})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    code, raw = r.status, r.read()
            except urllib.error.HTTPError as e:
                code, raw = e.code, e.read()
            except Exception as e:  # SNI filter / network: try next host
                last = e
                continue
            dec = _decode(raw) if raw else {}
            rs = _parse_response_status(_first(dec, 1)) or {}
            if not rs.get("success"):
                raise ApiError(rs.get("error_message") or f"{endpoint} failed",
                               code=rs.get("error_code"), http_status=code)
            return dec
        raise ApiError(f"network error calling {endpoint}: {last}")

    def _pango(self, path, method="GET", query=None, form=None):
        last = None
        for base in PANGO_URLS:
            url = base + path
            if query:
                url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
            data = urllib.parse.urlencode(form).encode() if form else None
            headers = {"User-Agent": UA}
            if data:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    code, text = r.status, r.read().decode(errors="replace")
            except urllib.error.HTTPError as e:
                code, text = e.code, e.read().decode(errors="replace")
            except Exception as e:
                last = e
                continue
            try:
                obj = json.loads(text)
            except Exception:
                raise ApiError(f"{path}: non-JSON response (HTTP {code})", http_status=code)
            if str(obj.get("result")).lower() != "ok":
                raise ApiError(f"{path}: {obj.get('result')} {obj.get('error', '')}".strip(),
                               http_status=code, auth_failed=(code == 401))
            return obj
        raise ApiError(f"network error calling {path}: {last}")

    def _json_post(self, url, payload: dict):
        body = json.dumps(payload).encode()
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json", "User-Agent": "okhttp/4.12.0"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                code, text = r.status, r.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            code, text = e.code, e.read().decode(errors="replace")
        try:
            obj = json.loads(text)
        except Exception:
            raise ApiError(f"{url}: non-JSON response (HTTP {code})", http_status=code)
        if code != 200 or str(obj.get("result", "ok")).lower() != "ok":
            raise ApiError(f"{url}: HTTP {code} {text[:200]}", http_status=code)
        return obj

    # ----- Elite account -----
    def status(self, jwt=None):
        body = _fbytes(1, self._device_info(self.state.account_token))
        if jwt:
            body += _fstr(2, jwt)
        dec = self._elite_call("status", body)
        us = _parse_user_status(_first(dec, 2))
        if _first(dec, 3):
            self.state.account_token = _first(dec, 3)
        return us

    def ensure_anonymous_token(self):
        if not self.state.account_token:
            try:
                self.status()
            except ApiError:
                pass

    @staticmethod
    def _account_summary(us):
        login = (us or {}).get("login")
        authorized = bool(us and not us.get("is_anonymous") and login and login != "_AFFREE_")
        elite = any(p.get("is_active") or p.get("id") == 1 for p in (us or {}).get("packages", [])) \
            or any(i in PREMIUM_PACKAGE_IDS for i in (us or {}).get("packages_list", []))
        return {
            "authorized": authorized,
            "login": login if authorized else None,
            "elite": bool(elite),
            "devices_max": (us or {}).get("devices_max"),
            "devices_used": (us or {}).get("devices_used"),
        }

    def signin(self, email, password):
        login = (email or "").strip().lower()
        secret = (password or "").strip()
        if not login or not secret:
            raise ApiError("empty Hotspot Shield credentials")
        body = _fbytes(1, self._device_info(None)) + _fstr(2, login) + _fstr(3, secret)
        try:
            dec = self._elite_call("signin", body)
        except ApiError as e:
            if e.code == 403:
                raise ApiError("Hotspot Shield sign-in rejected (bad credentials)", code=403) from e
            raise
        us = _parse_user_status(_first(dec, 2))
        if _first(dec, 3):
            self.state.account_token = _first(dec, 3)
        try:
            us = self.status(jwt=_first(dec, 4)) or us
        except ApiError:
            pass
        summary = self._account_summary(us)
        if not summary["authorized"]:
            raise ApiError("sign-in was not accepted for this device")
        self.state.data["email"] = login
        self.state.save()
        self._jwt_cache = None
        self._pango_session = None
        return summary

    def vpn_auth(self, token_type=2):
        """Return (jwt, auth_method_int, user_status)."""
        cache = self._jwt_cache
        if cache and cache[3] == token_type and cache[2] - 60_000 > time.time() * 1000:
            return cache[0], cache[1], None
        self.ensure_anonymous_token()
        body = _fbytes(1, self._device_info(self.state.account_token)) + _fvar(2, token_type)
        dec = self._elite_call("vpn-auth", body)
        jwt = _first(dec, 2)
        method = _first(dec, 3, 1)
        if not jwt:
            raise ApiError("vpn-auth returned no JWT")
        exp = _jwt_expiry_ms(jwt)
        self._jwt_cache = (jwt, method, exp, token_type) if exp else None
        return jwt, method, _parse_user_status(_first(dec, 4))

    # ----- Pango provisioning -----
    def _pango_login(self):
        jwt, method, _us = self.vpn_auth(token_type=2)
        method_str = {1: "wireguard", 2: "elite", 3: "elite_anonymous"}.get(method, str(method))
        obj = self._pango("/login", method="POST", form={
            "access_token": jwt, "auth_method": method_str,
            "device_id": self.device_id, "device_type": "linux_extension",
            "carrier_id": "hss_unified"})
        self._pango_session = obj.get("access_token")
        self._pango_identity = self.state.account_token or "anonymous"
        if not self._pango_session:
            raise ApiError("pango login returned no session")
        return self._pango_session

    def _pango_authed(self, fn):
        identity = self.state.account_token or "anonymous"
        if self._pango_session and self._pango_identity != identity:
            self._pango_session = None
        if self._pango_session:
            try:
                return fn(self._pango_session)
            except ApiError as e:
                if not e.auth_failed:
                    raise
                self._pango_session = None
        session = self._pango_login()
        return fn(session)

    def locations(self, ptype="wireguard"):
        def go(session):
            obj = self._pango("/locations", query={"access_token": session, "type": ptype})
            return obj.get("locations") or []
        return self._pango_authed(go)

    def provide(self, ptype="wireguard", location=None):
        """Servers + ephemeral username/password for a protocol."""
        def go(session):
            return self._pango("/provide", method="POST", query={
                "access_token": session, "type": ptype,
                "location": None if (not location or location == "optimal") else location})
        obj = self._pango_authed(go)
        if not obj.get("servers"):
            raise ApiError(f"provide[{ptype}] returned no servers")
        return obj

    # ----- WireGuard node session -----
    @staticmethod
    def new_wg_keypair():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        priv = X25519PrivateKey.generate()
        priv_b64 = base64.b64encode(priv.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption())).decode()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        return priv_b64, pub_b64

    def wg_connect(self, provide_obj, client_public_key):
        """Try each provided node until one provisions a session."""
        errors = []
        for srv in provide_obj["servers"]:
            url = f"https://{srv['address']}/wireguard/connect"
            try:
                resp = self._json_post(url, {
                    "client_public_key": client_public_key,
                    "username": provide_obj["username"],
                    "password": provide_obj["password"],
                })
            except Exception as e:
                errors.append(f"{srv.get('address')}: {e}")
                continue
            cfg = resp.get("data") or resp
            missing = [k for k in ("session_id", "server_public_key", "internal_ip", "connect_ip", "connect_port") if not cfg.get(k)]
            if missing:
                errors.append(f"{srv.get('address')}: missing {missing}")
                continue
            cfg = dict(cfg)
            cfg["_node_address"] = srv["address"]
            cfg["_node_ipv4"] = srv.get("ipv4") or cfg.get("connect_ip")
            cfg["_server_name"] = srv.get("name")
            cfg["_labels"] = srv.get("labels") or {}
            cfg["_base_url"] = f"https://{srv['address']}"
            return cfg
        raise ApiError("wireguard/connect failed on all nodes: " + "; ".join(errors[:3]))

    def wg_update(self, provide_obj, session_cfg):
        return self._json_post(session_cfg["_base_url"] + "/wireguard/update", {
            "username": provide_obj["username"],
            "password": provide_obj["password"],
            "session_id": session_cfg.get("session_id"),
        })

    def wg_disconnect(self, provide_obj, session_cfg):
        try:
            return self._json_post(session_cfg["_base_url"] + "/wireguard/disconnect", {
                "username": provide_obj["username"],
                "password": provide_obj["password"],
                "session_id": session_cfg.get("session_id"),
            })
        except Exception:
            return None
