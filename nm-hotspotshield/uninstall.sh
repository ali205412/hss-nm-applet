#!/bin/bash
# Remove the Hotspot Shield NetworkManager plugin. Run with sudo.
# Keeps /var/lib/nm-hotspotshield/state.json unless --purge-state is given.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }

# every HotspotShield* profile (multi-uplink installs add one per uplink)
for c in $(nmcli -t -f NAME con show 2>/dev/null | grep -E '^HotspotShield' || true); do
    nmcli connection down "$c" 2>/dev/null || true
    nmcli connection delete "$c" 2>/dev/null || true
done
# stop helpers that may still hold a tunnel open
pkill -f 'nm-hotspotshield-service' 2>/dev/null || true
pkill -f 'wg-obfuscator' 2>/dev/null || true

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

# routing left behind by any tunnel that was still up
for n in 5180 5182 5184 5186 5188 5190 5192 5194; do
    ip rule del priority $n 2>/dev/null || true
    ip -6 rule del priority $n 2>/dev/null || true
done
for t in 18515 18516 18519 18520 18523 18524 18527 18528; do
    ip route flush table $t 2>/dev/null || true
    ip -6 route flush table $t 2>/dev/null || true
done
nft delete table inet nm-hotspotshield 2>/dev/null || true
ip link del net-merge 2>/dev/null || true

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
