#!/bin/bash
# Install or update GiveItAccess. Run it from the repository:
#     sudo ./install.sh
# You can run it again. It keeps your actions, secrets, grants and log.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
[ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo "Run this with sudo from your own account."; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 or later is necessary."; exit 1; }
for tool in pkcheck systemctl; do
    command -v "$tool" >/dev/null || { echo "'$tool' is necessary (polkit and systemd)."; exit 1; }
done

echo "1. System user 'giveitaccess'"
id giveitaccess >/dev/null 2>&1 || useradd --system --home-dir /var/lib/giveitaccess --shell /usr/sbin/nologin giveitaccess

echo "2. Program in /opt/giveitaccess (owned by root)"
install -d -m 0755 /opt/giveitaccess
rm -rf /opt/giveitaccess/giveitaccess
cp -r "$HERE/giveitaccess" /opt/giveitaccess/
find /opt/giveitaccess -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root /opt/giveitaccess
chmod -R u=rwX,go=rX /opt/giveitaccess
printf '#!/bin/sh\nPYTHONPATH=/opt/giveitaccess exec /usr/bin/python3 -m giveitaccess.cli "$@"\n' > /usr/local/bin/gia
chmod 0755 /usr/local/bin/gia

echo "3. Configuration in /etc/giveitaccess (only root can change it)"
install -d -m 0755 /etc/giveitaccess /etc/giveitaccess/scripts
if [ ! -f /etc/giveitaccess/config.toml ]; then
    printf 'allowed_users = ["%s"]\napproval_minutes = 15\nmax_grant_minutes = 720\n' "$SUDO_USER" > /etc/giveitaccess/config.toml
fi
if [ ! -f /etc/giveitaccess/actions.toml ]; then
    install -m 0644 "$HERE/examples/actions.toml" /etc/giveitaccess/actions.toml
    echo "   example actions were copied: edit /etc/giveitaccess/actions.toml"
fi
chmod 0644 /etc/giveitaccess/config.toml /etc/giveitaccess/actions.toml

echo "4. Service, polkit action and menu entry"
install -m 0644 "$HERE/packaging/io.github.giveitaccess.policy" /usr/share/polkit-1/actions/
install -m 0644 "$HERE/packaging/giveitaccess.service" /etc/systemd/system/
install -m 0644 "$HERE/packaging/io.github.giveitaccess.Window.desktop" /usr/share/applications/
install -m 0644 "$HERE/packaging/io.github.giveitaccess.Notify.desktop" /etc/xdg/autostart/
systemctl daemon-reload
systemctl enable --quiet giveitaccess.service
systemctl restart giveitaccess.service
sleep 2
systemctl --no-pager --lines=4 status giveitaccess.service | head -9 || true

cat <<'NEXT'

Done.
  1. Write your actions:      sudoedit /etc/giveitaccess/actions.toml
  2. Open "GiveItAccess" from the applications menu to set secrets and give grants.
  3. Log out and in one time, so that the request notifier starts.
  4. Test:                    gia status --actions
NEXT
