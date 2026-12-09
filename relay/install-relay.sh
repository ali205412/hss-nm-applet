#!/bin/bash
# Install the Hotspot Shield relay on this host (normally a small VPS).
# Run as the login user, not with sudo.
#
#   RELAY_BIND=172.18.0.1 RELAY_SCHEME=ws RELAY_PORT=18444 bash relay/install-relay.sh
#
# The relay has two parts:
#   * wg-obfuscator container: obfuscates the laptop's WireGuard UDP
#   * control endpoint: repoints the obfuscator at the current Hotspot node
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$HOME/.local/bin"
CFG_DIR="$HOME/.config/hss-nm"
UNIT_DIR="$HOME/.config/systemd/user"
RELAY_BIND="${RELAY_BIND:-127.0.0.1}"
RELAY_SCHEME="${RELAY_SCHEME:-ws}"
RELAY_PORT="${RELAY_PORT:-18444}"
CONTROL_PORT="${CONTROL_PORT:-18445}"

mkdir -p "$BIN_DIR" "$CFG_DIR" "$UNIT_DIR"
chmod 700 "$CFG_DIR"

# --- wstunnel (secondary transport) ---
WSTUNNEL_VERSION="v11.1.0"
WSTUNNEL_SHA256="512edf4e7bb64fc133522220123514868fae75b5bae4124b53e396787276aa23"
if [ ! -x "$BIN_DIR/wstunnel" ]; then
    [ "$(uname -m)" = x86_64 ] || { echo "pinned download is x86_64 only" >&2; exit 1; }
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    curl -fL --retry 3 -o "$tmp/w.tgz" \
        "https://github.com/erebe/wstunnel/releases/download/$WSTUNNEL_VERSION/wstunnel_11.1.0_linux_amd64.tar.gz"
    printf '%s  %s\n' "$WSTUNNEL_SHA256" "$tmp/w.tgz" | sha256sum -c - >/dev/null
    tar -xzf "$tmp/w.tgz" -C "$tmp"
    install -m 0755 "$tmp/wstunnel" "$BIN_DIR/wstunnel"
fi

# --- secrets (generated once, never printed) ---
secret() {
    local file="$1"
    if [ ! -f "$file" ]; then
        umask 077
        python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$file"
    fi
    chmod 600 "$file"
}
secret "$CFG_DIR/relay-prefix"
secret "$CFG_DIR/relay-control-token"
secret "$CFG_DIR/obfs-relay-key"

# --- wstunnel unit ---
ENV_FILE="$CFG_DIR/relay.env"
set_env() {
    local key="$1" value="$2"
    touch "$ENV_FILE"
    if grep -q "^${key}=" "$ENV_FILE"; then
        sed -i "s|^${key}=.*|${key}=${value}|" "$ENV_FILE"
    else
        printf '%s=%s\n' "$key" "$value" >> "$ENV_FILE"
    fi
}
set_env RELAY_BIND "$RELAY_BIND"
set_env RELAY_SCHEME "$RELAY_SCHEME"
set_env RELAY_PORT "$RELAY_PORT"
set_env WST_PREFIX "$(cat "$CFG_DIR/relay-prefix")"
chmod 600 "$ENV_FILE"
install -m 0644 "$SRC/hss-wstunnel-relay.service" "$UNIT_DIR/hss-wstunnel-relay.service"

# --- control endpoint ---
install -m 0755 "$SRC/hss-relay-control.py" "$BIN_DIR/hss-relay-control.py"
install -m 0644 "$SRC/hss-relay-control.service" "$UNIT_DIR/hss-relay-control.service"
sed -i "s|172.18.0.1:18445|${RELAY_BIND}:${CONTROL_PORT}|" "$UNIT_DIR/hss-relay-control.service"

# Larger UDP buffers: the relayed path is high-RTT UDP and the defaults
# throttle it to about 1 Mbit/s per flow.
if [ "$(id -u)" = 0 ]; then
    install -m 0644 "$SRC/90-hss-relay.conf" /etc/sysctl.d/90-hss-relay.conf
    /sbin/sysctl -q -p /etc/sysctl.d/90-hss-relay.conf
else
    sudo install -m 0644 "$SRC/90-hss-relay.conf" /etc/sysctl.d/90-hss-relay.conf
    sudo /sbin/sysctl -q -p /etc/sysctl.d/90-hss-relay.conf
fi

systemctl --user daemon-reload
systemctl --user enable --now hss-wstunnel-relay.service hss-relay-control.service

echo
echo "relay installed. Next:"
echo "  1) publish the two secret locations in your HTTPS reverse proxy"
echo "       wstunnel:  /$(cat "$CFG_DIR/relay-prefix")  -> ${RELAY_BIND}:${RELAY_PORT}"
echo "       control:   /$(cat "$CFG_DIR/relay-control-token")/target -> ${RELAY_BIND}:${CONTROL_PORT}"
echo "  2) on the laptop:"
echo "       hss-nm setup --engine auto \\"
echo "         --obfuscator wss://YOUR.HOST \\"
echo "         --obfuscator-key-file ~/.config/hss-nm/obfs-relay-key \\"
echo "         --relay wss://YOUR.HOST --relay-prefix-file ~/.config/hss-nm/relay-prefix"
echo "     (key: $CFG_DIR/obfs-relay-key, control path token above)"
