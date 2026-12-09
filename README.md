# hss-nm-applet

A native **NetworkManager VPN service plugin** for Hotspot Shield on
Fedora/Sway, plus a Waybar module. Unofficial; built for one Elite account
on one machine. There is no manual WireGuard/OpenVPN config download from
Hotspot Shield, so the plugin speaks the same control-plane APIs as the
official apps and the unofficial Firefox port:

- Elite (`elite-proxy.protected.net`, falling back to
  `api.hsselite.com`, whose SNI is filtered on some ISPs): sign-in,
  account status, `vpn-auth` JWT.
- Pango (`api.pango-cloud.com/user`): locations and per-protocol
  `/provide` server/credential provisioning.

## Engines

| Engine | Data plane | Notes |
|---|---|---|
| `wireguard` | Node `POST /wireguard/connect` → kernel WireGuard interface | Preferred. Full UDP/etc. Will not handshake on networks that DPI-block WireGuard. |
| `proxy` | TUN → tun2proxy → local stunnel TLS bridge → HSS HTTPS CONNECT proxy | TCP/443 fallback for restrictive networks. TCP only: non-DNS UDP is dropped so apps fall back to TCP; DNS uses tun2proxy virtual DNS. |
| `auto` | Direct WG → optional wstunnel relay → TCP proxy | Installed default. Uses the first tier that handshakes. |

The proxy engine uses a persistent TUN created by the daemon itself.
That detail matters under SELinux: a TUN created via `ip tuntap`
(`ifconfig_t`) cannot be taken over by the plugin
(`NetworkManager_t`, `tun_socket relabelfrom` denial). The daemon also
copies `/usr/bin/stunnel` into its libexec dir so it is `bin_t` rather
than `stunnel_exec_t`, which `NetworkManager_t` cannot execute into.

> About “just use sudo”: interactive sudo lands in `unconfined_t`, but an
> NM VPN plugin is already root **and confined** as
> `NetworkManager_t`; its children inherit that context. Root ≠ SELinux
> bypass. The fixes here are labels, in-context creation, and one narrow
> optional policy module — not `setenforce 0`.

## Install

Dependencies (Fedora): `wireguard-tools stunnel
python3-gobject python3-cryptography curl rofi`. The installer downloads
the pinned upstream tun2proxy v0.8.7 release for x86_64 and verifies its
SHA-256 (or set `TUN2PROXY_BIN=/path/to/tun2proxy-bin` to supply your own).

```bash
sudo bash nm-hotspotshield/install.sh
sudo systemctl restart NetworkManager
hss-nm setup            # prompts for email/password once
hss-nm up
```

`hss-nm setup` stores the password as an NM secret on the profile and in
the login keyring (`secret-tool service=hss-nm`) so later location
refreshes do not prompt.

## Usage

```bash
hss-nm status
hss-nm locations [--refresh]
hss-nm up [LOCATION]        # e.g. united-kingdom-london
hss-nm down
hss-nm set-location netherlands-amsterdam
```

Or use nm-applet’s VPN menu, `nmcli connection up HotspotShield`, or
Waybar: left-click toggles, right-click opens a rofi location picker.
Waybar snippets are in `waybar/`.

Profile options live in `vpn.data`:

- `location`: Pango location name or `optimal`
- `engine`: `auto` | `wireguard` | `proxy`
- `relay`: (optional) wstunnel WebSocket URL, e.g.
  `wss://wireguard.example.com`; its path-prefix secret is stored as the
  `relay-prefix` NM secret
- `bridge`: (legacy/optional) `tailscale:<node-ip-or-name>`

## Optional: use every uplink at once (net-merge)

**Off by default.** Enable with `HSS_NET_MERGE=1 sudo -E bash nm-hotspotshield/install.sh`.

With [net-merge](https://github.com/net-merge/net-merge) installed, the plugin
keeps a merge running exactly while **two or more physical uplinks** are up,
and an HSS connection is active. It starts on link events (NetworkManager
dispatcher) and a 90 s fallback timer, and stops itself as soon as the count
drops below two.

net-merge skips tunnel interfaces by name; the wrapper passes `-include`
"hss0,<links>", so the tunnel is treated as one more uplink. Apps then spread
their connections over Wi-Fi, Ethernet, tethers and the HSS tunnel together.

Two things to know:

- net-merge balances **per connection**, so many-connection work (browsers,
  torrents, game/Steam downloads, `aria2c -x8`) gets the summed speed. A
  single flow — Mosh, `scp`, one big file — still uses one link.
- One tunnel is shared: traffic over `wlp0s20f3` and `enp0s20f0u1` enters the
  same `hss0`. That is fine for speed and keeps one exit IP everywhere.

```bash
sudo dnf config-manager addrepo --from-repofile=https://pkg.net-merge.org/rpm/net-merge.repo
sudo dnf install net-merge
sudo bash nm-hotspotshield/install.sh   # installs the watcher + dispatcher hook
```

Then it is automatic: plug anything in, the merge comes on; unplug, it goes
away. `journalctl -u hss-merge.service` shows the live per-link numbers.

## Optional obfuscator relay (DPI bypass, fast path)

Where direct WireGuard is filtered, the best option is a
[wg-obfuscator](https://github.com/ClusterM/wg-obfuscator) relay: the
WireGuard datagrams stay UDP but are STUN-masked and forwarded by a host
outside the restrictive network to the provisioned Hotspot node. This keeps
ICMP and all UDP (Mosh included) and is several times faster than any
TCP-based tunnel. As with wstunnel, the far end has to undo the wrapping,
because Hotspot's server only speaks plain WireGuard.

```bash
RELAY_BIND=172.18.0.1 RELAY_SCHEME=ws RELAY_PORT=18444 bash relay/install-relay.sh
python3 relay/publish-relay-in-npm.py <PROXY_HOST_ID> <NPM_API_TOKEN>
```

The relay publishes a UDP port, a wstunnel endpoint and a tiny control
endpoint that repoints the obfuscator at whichever Hotspot node the client
just provisioned (Hotspot hands out different nodes per session). Both
paths are covered by a generated URL secret.

Two settings make the difference between ~1 Mbit/s and ~25 Mbit/s:
`--max-dummy=0` (random padding kills GRO) and raised
`net.core.{r,w}mem_max` on both ends. Both installers set the latter.

```bash
hss-nm setup --engine auto \
  --obfuscator wss://relay.example.com \
  --obfuscator-key-file ~/.config/hss-nm/obfs-relay-key \
  --obfuscator-control "https://relay.example.com/<control-token>" \
  --relay wss://relay.example.com \
  --relay-prefix-file ~/.config/hss-nm/relay-prefix
```

Fallback order with `engine=auto`: direct → obfuscator → wstunnel → proxy.

## Optional wstunnel relay (DPI bypass)

If direct WireGuard is blocked, a self-hosted [wstunnel](https://github.com/erebe/wstunnel)
server outside the restrictive network can carry the WireGuard UDP session
inside WebSocket/TLS and forward it to the provisioned Hotspot node. This
needs a cooperating far end — Hotspot's server expects vanilla WireGuard,
so client-only obfuscation direct to Hotspot cannot work.

On the relay host:

```bash
RELAY_BIND=127.0.0.1 RELAY_SCHEME=ws RELAY_PORT=18444 bash relay/install-relay.sh
```

Then publish it on HTTPS — for example an Nginx Proxy Manager custom
location `/<WST_PREFIX>` on an existing host, forwarding to the Docker
host gateway on port 18444 with WebSockets enabled — and configure the
laptop profile:

```bash
hss-nm setup --engine auto \
  --relay wss://wireguard.example.com \
  --relay-prefix-file ~/.config/hss-nm/relay-prefix
```

With `engine=auto` the order is: direct WireGuard, wstunnel-relayed
WireGuard (full UDP/ICMP, so Mosh and ping work), then the TCP proxy.

## Optional Tailscale bridge

On networks that block WireGuard, the WireGuard handshake can be routed
through one of your own Tailscale exit nodes, then general traffic is
steered into the HSS tunnel with a dedicated routing table (Tailscale
underlay/tailnet destinations are exempted).

```bash
sudo bash nm-hotspotshield/selinux/install-bridge-policy.sh  # tailscaled.sock access
hss-nm setup --engine wireguard --bridge-tailscale <exit-node-ip-or-name>
hss-nm up
```

The exit node is set on connect and cleared on disconnect.

## Verification performed on the development machine

- WireGuard: NM activation, handshake, Dallas/London exits, exclusive
  DNS on `hss0`, clean disconnect and route restoration.
- Proxy (DPI-restrictive Wi-Fi): NM activation, New York exit, Wikimedia 200,
  45 s soak, no helper-process leakage after disconnect.
- Auto (DPI-restrictive Wi-Fi): WireGuard times out under DPI, falls back
  to proxy, connected in ~15 s.
- Wstunnel relay: WireGuard over public WSS through an Nginx Proxy
  Manager location; handshake, ICMP ping, HTTPS and SSH verified.
- Bridge: WireGuard over a London Tailscale exit node; general traffic
  exits via HSS while the tailnet stays reachable.
- Waybar: status/toggle cycle through `/usr/bin/hss-waybar`.
- Runtime dir: deleted `/run/nm-hotspotshield`, recreated it with
  `systemd-tmpfiles`, and connected successfully (boot-path check).

## Limitations / honesty box

- **No GNOME/nm-connection-editor editor plugin yet.** Profiles are
  created by `hss-nm setup`; nm-applet can start/stop them, and
  `nmcli connection modify` can edit `vpn.data`, but the graphical
  editor has no HSS properties page. That is the main missing piece of
  a “distro-grade” plugin.
- **No persistent kill switch.** While connected, traffic uses the
  tunnel; disconnecting (or an engine failure that deactivates the
  connection) restores normal direct routing.
- **Proxy mode is TCP-only.** QUIC/WebRTC/STUN and other UDP will not
  work through it; some sites that only work well over UDP may be slow
  or broken. Prefer WireGuard (or bridge) where available.
- **Unofficial APIs can change or be blocked.** The device presents the
  Chrome extension’s package name to the Elite API, like the Firefox
  port. Account/device-slot and ToS consequences are the account
  holder’s risk.
- Hydra was not reimplemented: `libhydra.so` contains a whole
  userspace lwIP/viper NAT stack; that is a separate multi-week
  reverse-engineering project.
- If credentials were ever pasted into a chat log, rotate the Hotspot
  Shield password afterwards and re-run `hss-nm setup`.

## Files installed

- `/usr/libexec/nm-hotspotshield-service` → `/usr/libexec/nm-hotspotshield/`
  (`nm-hotspotshield-service.py`, `hss_api.py`, `tun2proxy-bin`, `stunnel`, `wstunnel`)
- `/usr/lib/NetworkManager/VPN/nm-hotspotshield-service.name`
- `/usr/share/dbus-1/system.d/nm-hotspotshield-service.conf`
- `/usr/lib/tmpfiles.d/nm-hotspotshield.conf`
- `/usr/bin/hss-nm`, `/usr/bin/hss-waybar`
- state: `/var/lib/nm-hotspotshield/state.json` (0600; device hash +
  account token), runtime: `/run/nm-hotspotshield/`

Uninstall with `sudo bash nm-hotspotshield/uninstall.sh`.
