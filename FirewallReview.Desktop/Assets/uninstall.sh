#!/bin/bash
set -euo pipefail

APP_NAME="Firewall Rule Review"
APP_ID="firewallrulereview"

usage() {
    echo "Usage: ./uninstall.sh [--system]"
    echo "  Default: removes the user installation under ~/.local (no root required)."
    echo "  --system: removes the system-wide installation under /opt and /usr/local/bin (requires root/sudo)."
}

# All in one function: this script may delete the folder it is running from.
main() {
    local use_system=0 arg
    for arg in "$@"; do
        case "$arg" in
            --system)
                use_system=1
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
        use_system=1
    fi

    local install_dir bin_link desktop_file icon_file
    if [ "$use_system" -eq 1 ]; then
        if [ "$EUID" -ne 0 ]; then
            echo "System-wide removal requires root. Run: sudo ./uninstall.sh --system" >&2
            exit 1
        fi
        install_dir="/opt/firewallrulereview"
        bin_link="/usr/local/bin/$APP_ID"
        desktop_file="/usr/share/applications/$APP_ID.desktop"
        icon_file="/usr/share/icons/hicolor/256x256/apps/$APP_ID.png"
    else
        install_dir="$HOME/.local/share/firewall-rule-review"
        bin_link="$HOME/.local/bin/$APP_ID"
        desktop_file="$HOME/.local/share/applications/$APP_ID.desktop"
        icon_file="$HOME/.local/share/icons/hicolor/256x256/apps/$APP_ID.png"
    fi

    rm -f "$bin_link" "$desktop_file" "$icon_file"
    rm -rf "$install_dir"

    local desktop_dir
    desktop_dir="$(dirname "$desktop_file")"
    if [ -d "$desktop_dir" ] && command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$desktop_dir" >/dev/null 2>&1 || true
    fi

    echo "$APP_NAME has been uninstalled."
    echo "Settings and logs were left in ${XDG_CONFIG_HOME:-$HOME/.config}/FirewallRuleReview"
}

main "$@"
