#!/bin/sh
# Installs or updates Lanwatch as a systemd service. Your config and data are kept.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "This installer needs systemd." >&2; exit 1; }
/usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' ||
  { echo "Lanwatch needs Python 3.11 or newer at /usr/bin/python3 (Debian 12, Ubuntu 24.04, Fedora)." >&2; exit 1; }
here=$(cd "$(dirname "$0")/.." && pwd)
install -d /opt/lanwatch/lanwatch /opt/lanwatch/deploy
install -m 644 "$here"/lanwatch/*.py "$here"/lanwatch/*.html /opt/lanwatch/lanwatch/
install -m 755 "$here"/deploy/*.sh /opt/lanwatch/deploy/
if [ ! -e /etc/lanwatch/config.toml ]; then
  install -d -m 700 /etc/lanwatch
  iface=$(ip route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
  sed "s/\"eth0\"/\"${iface:-eth0}\"/" "$here/deploy/config.example.toml" > /etc/lanwatch/config.toml
  chmod 600 /etc/lanwatch/config.toml
  echo "Created /etc/lanwatch/config.toml, watching ${iface:-eth0}."
fi
install -m 644 "$here/deploy/lanwatch.service" /etc/systemd/system/lanwatch.service
systemctl daemon-reload
systemctl enable lanwatch
systemctl restart lanwatch
echo "Installed. Follow it with: journalctl -u lanwatch -f"
