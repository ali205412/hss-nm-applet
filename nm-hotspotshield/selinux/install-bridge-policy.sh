#!/bin/bash
# Optional: allow the NM plugin (NetworkManager_t) to set/clear a Tailscale
# exit node (needed only for profile option bridge=tailscale:<node>).
# Run with sudo. Remove later with: sudo semodule -r nm_hotspotshield_bridge
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }

for bin in checkmodule semodule_package semodule; do
    command -v "$bin" >/dev/null || { echo "missing $bin (Fedora: policycoreutils-devel/checkpolicy)" >&2; exit 1; }
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
checkmodule -M -m -o "$WORK/nm_hotspotshield_bridge.mod" "$SRC/nm_hotspotshield_bridge.te"
semodule_package -o "$WORK/nm_hotspotshield_bridge.pp" -m "$WORK/nm_hotspotshield_bridge.mod"
semodule -X 300 -i "$WORK/nm_hotspotshield_bridge.pp"
echo "loaded: $(semodule -l | grep nm_hotspotshield_bridge)"
