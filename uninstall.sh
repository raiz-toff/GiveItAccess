#!/bin/bash
# Remove GiveItAccess. Your actions, secrets and log stay unless you pass --purge.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
systemctl disable --now giveitaccess.service 2>/dev/null || true
rm -f /etc/systemd/system/giveitaccess.service /usr/share/polkit-1/actions/io.github.giveitaccess.policy \
      /usr/share/applications/io.github.giveitaccess.Window.desktop \
      /etc/xdg/autostart/io.github.giveitaccess.Notify.desktop /usr/local/bin/gia
rm -rf /opt/giveitaccess
systemctl daemon-reload
if [ "${1:-}" = "--purge" ]; then
    rm -rf /etc/giveitaccess /var/lib/giveitaccess
    userdel giveitaccess 2>/dev/null || true
    echo "Removed, with the configuration, the secrets and the log."
else
    echo "Removed. /etc/giveitaccess and /var/lib/giveitaccess stay. Use --purge to delete them."
fi
