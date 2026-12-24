#!/bin/bash
set -euo pipefail

APP_NAME="Firewall Rule Review"
APP_ID="firewallrulereview"
BINARY_NAME="FirewallRuleReview"
SYSTEM_INSTALL_DIR="/opt/firewallrulereview"
# The installer empties this folder. Settings and logs live elsewhere (~/.config/FirewallRuleReview).
USER_INSTALL_DIR="$HOME/.local/share/firewall-rule-review"

usage() {
    echo "Usage: ./install.sh [--system]"
    echo "  Default: installs for the current user under ~/.local (no root required)."
    echo "  --system: installs system-wide under /opt and /usr/local/bin (requires root/sudo)."
}

USE_SYSTEM=0
for arg in "$@"; do
    case "$arg" in
        --system)
            USE_SYSTEM=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [ "$EUID" -eq 0 ]; then
    USE_SYSTEM=1
fi

if [ "$USE_SYSTEM" -eq 1 ]; then
    if [ "$EUID" -ne 0 ]; then
        echo "System-wide installation requires root. Run: sudo ./install.sh --system" >&2
        exit 1
    fi
    INSTALL_DIR="$SYSTEM_INSTALL_DIR"
    BIN_DIR="/usr/local/bin"
    DESKTOP_DIR="/usr/share/applications"
    ICON_DIR="/usr/share/icons/hicolor/256x256/apps"
else
    INSTALL_DIR="$USER_INSTALL_DIR"
    BIN_DIR="$HOME/.local/bin"
    DESKTOP_DIR="$HOME/.local/share/applications"
    ICON_DIR="$HOME/.local/share/icons/hicolor/256x256/apps"
fi

BIN_LINK="$BIN_DIR/$APP_ID"
DESKTOP_FILE="$DESKTOP_DIR/$APP_ID.desktop"
ICON_FILE="$ICON_DIR/$APP_ID.png"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

if [ ! -f "$SCRIPT_DIR/$BINARY_NAME" ]; then
    echo "Error: '$BINARY_NAME' was not found in '$SCRIPT_DIR'." >&2
    exit 1
fi

echo "=========================================================="
echo " Installing $APP_NAME..."
echo "=========================================================="

mkdir -p "$INSTALL_DIR" "$BIN_DIR" "$DESKTOP_DIR" "$ICON_DIR"

TARGET_DIR="$(cd "$INSTALL_DIR" && pwd -P)"
if [ "$SCRIPT_DIR" != "$TARGET_DIR" ]; then
    case "$SCRIPT_DIR/" in
        "$TARGET_DIR"/*)
            echo "Error: extract the archive outside '$INSTALL_DIR', which the installer empties." >&2
            exit 1
            ;;
    esac
    # Removing the old files first also lets an update run while the app is open.
    rm -rf "$INSTALL_DIR"
    mkdir -p "$INSTALL_DIR"
    cp -R "$SCRIPT_DIR/." "$INSTALL_DIR/"
fi

chmod 0755 "$INSTALL_DIR/$BINARY_NAME"
for script in install.sh uninstall.sh; do
    if [ -f "$INSTALL_DIR/$script" ]; then
        chmod 0755 "$INSTALL_DIR/$script"
    fi
done

ln -sf "$INSTALL_DIR/$BINARY_NAME" "$BIN_LINK"

if [ -f "$INSTALL_DIR/app.png" ]; then
    cp -f "$INSTALL_DIR/app.png" "$ICON_FILE"
    chmod 0644 "$ICON_FILE"
fi

ESCAPED_EXEC="$(printf '%s' "$BIN_LINK" | sed 's/[\\"$`]/\\&/g')"

cat <<EOF > "$DESKTOP_FILE"
[Desktop Entry]
Name=$APP_NAME
Comment=Enterprise Firewall Policy & Security Compliance Workbench
Exec="$ESCAPED_EXEC"
Icon=$APP_ID
Terminal=false
Type=Application
Categories=Network;Security;Utility;
StartupNotify=true
EOF

chmod 0644 "$DESKTOP_FILE"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
fi

echo ""
echo "Installation complete!"
echo "Installed to: $INSTALL_DIR"

case ":$PATH:" in
    *":$BIN_DIR:"*|*":$BIN_DIR/:"*)
        echo "Start $APP_NAME by running '$APP_ID' or from your applications menu."
        ;;
    *)
        echo "Start $APP_NAME from your applications menu or run:"
        echo "  \"$BIN_LINK\""
        echo ""
        echo "Note: $BIN_DIR is not in your PATH."
        ;;
esac
