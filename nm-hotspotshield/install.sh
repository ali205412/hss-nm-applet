#!/bin/bash
# Install the Hotspot Shield NetworkManager plugin. Run with sudo.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(dirname "$SRC")"
LIBEXEC=/usr/libexec/nm-hotspotshield

if [ "$(id -u)" != 0 ]; then
    echo "run with sudo" >&2
    exit 1
fi

# --- dependency checks (dnf names in the message for Fedora) ---
missing=()
for bin in /usr/bin/python3 /usr/bin/wg /usr/sbin/ip /usr/bin/stunnel /usr/bin/curl; do
    [ -x "$bin" ] || missing+=("$bin")
done
/usr/bin/python3 -I -c 'import gi, cryptography' 2>/dev/null || missing+=("python3-gobject/python3-cryptography")
if [ "${#missing[@]}" -gt 0 ]; then
    echo "missing dependencies: ${missing[*]}" >&2
    echo "Fedora: sudo dnf install wireguard-tools stunnel python3-gobject python3-cryptography" >&2
    exit 1
fi

# tun2proxy is not redistributed in this repo. Use a local override if one
# is supplied, otherwise download the pinned upstream release and verify it.
TUN2PROXY_VERSION="v0.8.7"
TUN2PROXY_BIN="${TUN2PROXY_BIN:-}"
DOWNLOAD_TMP=""
cleanup_download() {
    if [ -n "$DOWNLOAD_TMP" ]; then
        rm -rf "$DOWNLOAD_TMP"
    fi
}
trap cleanup_download EXIT
if [ -z "$TUN2PROXY_BIN" ] && [ -x "$REPO/tools/tun2proxy/tun2proxy-bin" ]; then
    TUN2PROXY_BIN="$REPO/tools/tun2proxy/tun2proxy-bin"
fi
if [ -z "$TUN2PROXY_BIN" ]; then
    case "$(uname -m)" in
        x86_64)
            TUN2PROXY_ASSET="tun2proxy-x86_64-unknown-linux-gnu.zip"
            TUN2PROXY_SHA256="b6c4c68cb5e639f779665295286797cdc6f01c506452bc629a17288e210f77d4"
            ;;
        *)
            echo "automatic tun2proxy download is currently pinned for x86_64 only;" >&2
            echo "download a release for your architecture and rerun with TUN2PROXY_BIN=/path/to/tun2proxy-bin" >&2
            exit 1
            ;;
    esac
    DOWNLOAD_TMP="$(mktemp -d)"
    echo "downloading tun2proxy $TUN2PROXY_VERSION..."
    curl -fL --retry 3 -o "$DOWNLOAD_TMP/tun2proxy.zip" \
        "https://github.com/tun2proxy/tun2proxy/releases/download/$TUN2PROXY_VERSION/$TUN2PROXY_ASSET"
    printf '%s  %s\n' "$TUN2PROXY_SHA256" "$DOWNLOAD_TMP/tun2proxy.zip" | sha256sum -c - >/dev/null
    /usr/bin/python3 -m zipfile -e "$DOWNLOAD_TMP/tun2proxy.zip" "$DOWNLOAD_TMP/extracted"
    TUN2PROXY_BIN="$DOWNLOAD_TMP/extracted/tun2proxy-bin"
fi
[ -x "$TUN2PROXY_BIN" ] || { echo "tun2proxy binary is not executable: $TUN2PROXY_BIN" >&2; exit 1; }

# wstunnel is likewise downloaded (pinned + verified) unless overridden.
WSTUNNEL_VERSION="v11.1.0"
WSTUNNEL_BIN="${WSTUNNEL_BIN:-}"
if [ -z "$WSTUNNEL_BIN" ] && [ -x "$REPO/tools/wstunnel/wstunnel" ]; then
    WSTUNNEL_BIN="$REPO/tools/wstunnel/wstunnel"
fi
if [ -z "$WSTUNNEL_BIN" ]; then
    case "$(uname -m)" in
        x86_64)
            WSTUNNEL_ASSET="wstunnel_11.1.0_linux_amd64.tar.gz"
            WSTUNNEL_SHA256="512edf4e7bb64fc133522220123514868fae75b5bae4124b53e396787276aa23"
            ;;
        *)
            echo "automatic wstunnel download is currently pinned for x86_64 only;" >&2
            echo "download a release for your architecture and rerun with WSTUNNEL_BIN=/path/to/wstunnel" >&2
            exit 1
            ;;
    esac
    [ -n "$DOWNLOAD_TMP" ] || DOWNLOAD_TMP="$(mktemp -d)"
    echo "downloading wstunnel $WSTUNNEL_VERSION..."
    curl -fL --retry 3 -o "$DOWNLOAD_TMP/wstunnel.tar.gz" \
        "https://github.com/erebe/wstunnel/releases/download/$WSTUNNEL_VERSION/$WSTUNNEL_ASSET"
    printf '%s  %s\n' "$WSTUNNEL_SHA256" "$DOWNLOAD_TMP/wstunnel.tar.gz" | sha256sum -c - >/dev/null
    mkdir -p "$DOWNLOAD_TMP/wstunnel"
    tar -xzf "$DOWNLOAD_TMP/wstunnel.tar.gz" -C "$DOWNLOAD_TMP/wstunnel"
    WSTUNNEL_BIN="$DOWNLOAD_TMP/wstunnel/wstunnel"
fi
[ -x "$WSTUNNEL_BIN" ] || { echo "wstunnel binary is not executable: $WSTUNNEL_BIN" >&2; exit 1; }

install -d -m 0755 "$LIBEXEC" /var/lib/nm-hotspotshield /run/nm-hotspotshield
install -m 0644 "$SRC/hss_api.py" "$LIBEXEC/hss_api.py"
install -m 0755 "$SRC/nm-hotspotshield-service.py" "$LIBEXEC/nm-hotspotshield-service.py"
ln -sf "$LIBEXEC/nm-hotspotshield-service.py" /usr/libexec/nm-hotspotshield-service
install -m 0755 "$TUN2PROXY_BIN" "$LIBEXEC/tun2proxy-bin"
install -m 0755 "$WSTUNNEL_BIN" "$LIBEXEC/wstunnel"

# wg-obfuscator powers the fast relayed path (UDP, STUN-masked).
WGOBFS_VERSION="v1.6"
WGOBFS_ASSET="wg-obfuscator-v1.6-linux-x64.tar.gz"
WGOBFS_SHA256="${WGOBFS_SHA256:-af30264278c70c2e53ad3234e8050686b3bef4f6564edc9fb068ea8c885b8354}"
WGOBFS_BIN="${WGOBFS_BIN:-}"
if [ -z "$WGOBFS_BIN" ] && [ -x "$REPO/tools/wg-obfuscator/wg-obfuscator/wg-obfuscator" ]; then
    WGOBFS_BIN="$REPO/tools/wg-obfuscator/wg-obfuscator/wg-obfuscator"
fi
if [ -z "$WGOBFS_BIN" ]; then
    [ "$(uname -m)" = x86_64 ] || { echo "pinned wg-obfuscator download is x86_64 only" >&2; exit 1; }
    [ -n "$DOWNLOAD_TMP" ] || DOWNLOAD_TMP="$(mktemp -d)"
    echo "downloading wg-obfuscator $WGOBFS_VERSION..."
    curl -fL --retry 3 -o "$DOWNLOAD_TMP/obfs.tgz" \
        "https://github.com/ClusterM/wg-obfuscator/releases/download/$WGOBFS_VERSION/$WGOBFS_ASSET"
    if [ -n "$WGOBFS_SHA256" ]; then
        printf '%s  %s\n' "$WGOBFS_SHA256" "$DOWNLOAD_TMP/obfs.tgz" | sha256sum -c - >/dev/null
    fi
    mkdir -p "$DOWNLOAD_TMP/obfs"
    tar -xzf "$DOWNLOAD_TMP/obfs.tgz" -C "$DOWNLOAD_TMP/obfs"
    WGOBFS_BIN="$DOWNLOAD_TMP/obfs/wg-obfuscator/wg-obfuscator"
fi
[ -x "$WGOBFS_BIN" ] || { echo "wg-obfuscator binary not executable: $WGOBFS_BIN" >&2; exit 1; }
install -m 0755 "$WGOBFS_BIN" "$LIBEXEC/wg-obfuscator"
# Copy (not symlink) stunnel: /usr/bin/stunnel is stunnel_exec_t, which
# NetworkManager_t may not execute/transition into. A bin_t copy here runs
# in the plugin's own context, like tun2proxy-bin.
install -m 0755 /usr/bin/stunnel "$LIBEXEC/stunnel"
install -m 0644 "$SRC/nm-hotspotshield-service.name" /usr/lib/NetworkManager/VPN/nm-hotspotshield-service.name
install -m 0644 "$SRC/nm-hotspotshield-service.conf" /usr/share/dbus-1/system.d/nm-hotspotshield-service.conf
install -m 0755 "$SRC/hss-nm.py" /usr/bin/hss-nm

# net-merge multi-uplink merging is opt-in: set HSS_NET_MERGE=1 to enable.
# It adds one tunnel profile per uplink plus a dispatcher hook and timer.
if [ "${HSS_NET_MERGE:-0}" = 1 ] && command -v net-merge >/dev/null; then
    install -m 0755 "$SRC/hss-merge-watch" "$LIBEXEC/hss-merge-watch"
    install -m 0755 "$SRC/nm-hotspotshield-tunnels" "$LIBEXEC/nm-hotspotshield-tunnels"
    install -m 0755 "$SRC/hss-merge-run" "$LIBEXEC/hss-merge-run"
    install -m 0755 /usr/bin/net-merge "$LIBEXEC/net-merge"
    install -m 0755 "$SRC/90-nm-hotspotshield-merge" /etc/NetworkManager/dispatcher.d/90-nm-hotspotshield-merge
    install -m 0644 "$SRC/hss-merge.service" /etc/systemd/system/hss-merge.service
    install -m 0644 "$SRC/hss-merge-watch.service" /etc/systemd/system/hss-merge-watch.service
    install -m 0644 "$SRC/hss-merge-watch.timer" /etc/systemd/system/hss-merge-watch.timer
    systemctl daemon-reload
    systemctl enable --now hss-merge-watch.timer
fi
install -m 0644 "$SRC/nm-hotspotshield.tmpfiles" /usr/lib/tmpfiles.d/nm-hotspotshield.conf
install -m 0644 "$SRC/nm-hotspotshield.sysctl" /usr/lib/sysctl.d/90-nm-hotspotshield.conf
sysctl -q -p /usr/lib/sysctl.d/90-nm-hotspotshield.conf || true
install -d -m 0755 /usr/share/nm-hotspotshield/selinux
install -m 0644 "$SRC/selinux/nm_hotspotshield_bridge.te" /usr/share/nm-hotspotshield/selinux/
install -m 0755 "$SRC/selinux/install-bridge-policy.sh" /usr/share/nm-hotspotshield/selinux/

# Waybar helper (user-level script; harmless system-wide)
if [ -f "$REPO/waybar/hss-waybar" ]; then
    install -m 0755 "$REPO/waybar/hss-waybar" /usr/bin/hss-waybar
fi

# Seed device identity from any existing user-local state so the daemon
# (root) reuses the same device hash instead of burning a device slot.
INVOKER="${SUDO_USER:-}"
if [ -n "$INVOKER" ]; then
    UHOME="$(getent passwd "$INVOKER" | cut -d: -f6)"
    if [ -f "$UHOME/.local/state/hss-nm/state.json" ] && [ ! -f /var/lib/nm-hotspotshield/state.json ]; then
        install -m 0600 "$UHOME/.local/state/hss-nm/state.json" /var/lib/nm-hotspotshield/state.json
        echo "seeded device identity from $UHOME/.local/state/hss-nm/state.json"
    fi
    if [ -f "$UHOME/.cache/hss-nm/locations.json" ]; then
        install -m 0644 "$UHOME/.cache/hss-nm/locations.json" /var/lib/nm-hotspotshield/locations.json || true
    fi
fi
chmod 0700 /var/lib/nm-hotspotshield

# SELinux: the plugin runs as NetworkManager_t, which cannot touch
# generically-labelled state/runtime dirs.
if command -v semanage >/dev/null && [ "$(getenforce 2>/dev/null)" != Disabled ]; then
    semanage fcontext -a -t NetworkManager_var_lib_t "/var/lib/nm-hotspotshield(/.*)?" 2>/dev/null \
        || semanage fcontext -m -t NetworkManager_var_lib_t "/var/lib/nm-hotspotshield(/.*)?" || true
    semanage fcontext -a -t NetworkManager_var_run_t "/run/nm-hotspotshield(/.*)?" 2>/dev/null \
        || semanage fcontext -m -t NetworkManager_var_run_t "/run/nm-hotspotshield(/.*)?" || true
    restorecon -R /var/lib/nm-hotspotshield || true
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/nm-hotspotshield.conf || true
    restorecon -R /run/nm-hotspotshield || true
fi

echo
echo "installed. Next steps:"
echo "  1) sudo systemctl restart NetworkManager   # picks up the new VPN type"
echo "  2) hss-nm setup                              # creates the 'HotspotShield' profile"
echo "  3) hss-nm up                                 # or use nm-applet / Waybar"
