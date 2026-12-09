#!/bin/bash
# Remove the Hotspot Shield NetworkManager plugin. Run with sudo.
# Keeps /var/lib/nm-hotspotshield/state.json unless --purge-state is given.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }

nmcli connection down HotspotShield 2>/dev/null || true
nmcli connection delete HotspotShield 2>/dev/null || true

rm -f /usr/libexec/nm-hotspotshield-service
rm -rf /usr/libexec/nm-hotspotshield
rm -f /usr/lib/NetworkManager/VPN/nm-hotspotshield-service.name
rm -f /usr/share/dbus-1/system.d/nm-hotspotshield-service.conf
rm -f /usr/lib/tmpfiles.d/nm-hotspotshield.conf
rm -f /usr/lib/sysctl.d/90-nm-hotspotshield.conf
rm -f /usr/bin/hss-nm /usr/bin/hss-waybar
rm -f /etc/NetworkManager/dispatcher.d/90-nm-hotspotshield-merge
rm -f /etc/systemd/system/hss-merge.service /etc/systemd/system/hss-merge-watch.service /etc/systemd/system/hss-merge-watch.timer
systemctl disable --now hss-merge-watch.timer hss-merge.service 2>/dev/null || true
systemctl daemon-reload
rm -rf /usr/share/nm-hotspotshield
rm -rf /run/nm-hotspotshield

if [ "${1:-}" = "--purge-state" ]; then
    rm -rf /var/lib/nm-hotspotshield
fi

cat <<'EOF'
Removed the plugin files and the HotspotShield NM profile.
Not removed automatically:
  * Waybar config/style entries (remove "custom/hss" manually)
  * the optional SELinux bridge module:
      sudo semodule -r nm_hotspotshield_bridge
  * SELinux file contexts:
      sudo semanage fcontext -d "/var/lib/nm-hotspotshield(/.*)?"
      sudo semanage fcontext -d "/run/nm-hotspotshield(/.*)?"
Restart NetworkManager to forget the VPN type:
  sudo systemctl restart NetworkManager
EOF
