#!/bin/bash
set -e

if [ "$EUID" -ne 0 ]; then
    echo "Please run as root or with sudo: sudo ./uninstall.sh"
    exit 1
fi

rm -rf /opt/firewallrulereview
rm -f /usr/local/bin/firewallrulereview
rm -f /usr/share/applications/firewallrulereview.desktop
rm -f /usr/share/icons/hicolor/256x256/apps/firewallrulereview.png

echo "Firewall Rule Review has been uninstalled."
