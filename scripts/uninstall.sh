#!/usr/bin/env bash
# Uninstall XFinger LaunchAgent, LaunchDaemon, and application binaries.
# Pass --purge to also remove enrolled templates under /var/db/xfinger.
set -euo pipefail

AGENT_PLIST="$HOME/Library/LaunchAgents/io.xstation.xfinger.agent.plist"
DAEMON_PLIST="/Library/LaunchDaemons/io.xstation.xfingerd.plist"

launchctl bootout "gui/$(id -u)/io.xstation.xfinger.agent" 2>/dev/null || true
rm -f "$AGENT_PLIST"
pkill -x XFinger 2>/dev/null || true

sudo launchctl bootout system/io.xstation.xfingerd 2>/dev/null || true
sudo rm -f "$DAEMON_PLIST" /var/run/xfingerd.sock /usr/local/bin/xfingerctl
sudo rm -rf "/Library/Application Support/XFinger" /usr/local/libexec/xfinger /Applications/XFinger.app

if [[ "${1:-}" == "--purge" ]]; then
    sudo rm -rf /var/db/xfinger
    echo "==> Purged /var/db/xfinger templates"
fi

echo "==> XFinger uninstalled"
