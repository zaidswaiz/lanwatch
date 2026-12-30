#!/bin/sh
# Removes the service and program. Add --purge to delete the config and data too.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }
systemctl disable --now lanwatch || true
rm -f /etc/systemd/system/lanwatch.service
rm -rf /opt/lanwatch
[ "${1:-}" != --purge ] || rm -rf /etc/lanwatch /var/lib/lanwatch /var/lib/private/lanwatch
systemctl daemon-reload
echo "Removed."
