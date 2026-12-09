#!/bin/bash
# Install the user-level wstunnel relay on the relay host (for example a
# small VPS reachable over Tailscale). Run as your normal user, not sudo.
#
#   RELAY_BIND=100.x.y.z bash relay/install-relay.sh
#
# RELAY_BIND should normally be the host's Tailscale IPv4 address so the
# relay is not exposed on the public Internet.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELAY_BIND="${RELAY_BIND:-}"
[ -n "$RELAY_BIND" ] || { echo "set RELAY_BIND to this host's Tailscale IP" >&2; exit 1; }

WSTUNNEL_VERSION="v11.1.0"
WSTUNNEL_SHA256="512edf4e7bb64fc133522220123514868fae75b5bae4124b53e396787276aa23"
BIN="$HOME/.local/bin/wstunnel"

if [ ! -x "$BIN" ]; then
    [ "$(uname -m)" = x86_64 ] || { echo "pinned download is x86_64 only; install wstunnel manually at $BIN" >&2; exit 1; }
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "$(dirname "$BIN")"
    curl -fL --retry 3 -o "$tmp/wstunnel.tar.gz" \
        "https://github.com/erebe/wstunnel/releases/download/$WSTUNNEL_VERSION/wstunnel_11.1.0_linux_amd64.tar.gz"
    printf '%s  %s\n' "$WSTUNNEL_SHA256" "$tmp/wstunnel.tar.gz" | sha256sum -c - >/dev/null
    tar -xzf "$tmp/wstunnel.tar.gz" -C "$tmp"
    install -m 0755 "$tmp/wstunnel" "$BIN"
fi

ENV_FILE="$HOME/.config/hss-nm-relay.env"
mkdir -p "$HOME/.config" "$HOME/.config/systemd/user"
relay_env_set() {
    local key="$1" value="$2"
    if grep -q "^${key}=" "$ENV_FILE" 2>/dev/null; then
        sed -i "s|^${key}=.*|${key}=${value}|" "$ENV_FILE"
    else
        printf '%s=%s\n' "$key" "$value" >> "$ENV_FILE"
    fi
}
if [ ! -f "$ENV_FILE" ]; then
    old_umask="$(umask)"
    umask 077
    {
        printf 'RELAY_BIND=%s\n' "$RELAY_BIND"
        printf 'RELAY_SCHEME=%s\n' "${RELAY_SCHEME:-wss}"
        printf 'RELAY_PORT=%s\n' "${RELAY_PORT:-18443}"
        printf 'WST_PREFIX=%s\n' "$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    } > "$ENV_FILE"
    umask "$old_umask"
else
    # Keep the existing prefix/secret; update bind settings when supplied.
    relay_env_set RELAY_BIND "$RELAY_BIND"
    [ -n "${RELAY_SCHEME:-}" ] && relay_env_set RELAY_SCHEME "$RELAY_SCHEME"
    [ -n "${RELAY_PORT:-}" ] && relay_env_set RELAY_PORT "$RELAY_PORT"
    grep -q '^RELAY_SCHEME=' "$ENV_FILE" || relay_env_set RELAY_SCHEME wss
    grep -q '^RELAY_PORT=' "$ENV_FILE" || relay_env_set RELAY_PORT 18443
fi
chmod 600 "$ENV_FILE"

install -m 0644 "$SRC/hss-wstunnel-relay.service" "$HOME/.config/systemd/user/hss-wstunnel-relay.service"
systemctl --user daemon-reload
systemctl --user enable --now hss-wstunnel-relay.service

echo
echo "Relay running. On the laptop, copy the WST_PREFIX value from:"
echo "  $ENV_FILE"
echo "into the keyring / a 0600 file, then run:"
echo "  hss-nm setup --engine auto --relay wss://$RELAY_BIND:18443 --relay-prefix-file <file>"
