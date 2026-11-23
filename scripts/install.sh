#!/usr/bin/env bash
# Install XFinger suite (firmware, libfte3600core.dylib, xfingerd LaunchDaemon,
# XFinger.app LaunchAgent, and xfingerctl) on X-STATION V2.
# Run as your normal admin user (will prompt for sudo once when installing root files).
set -euo pipefail
cd "$(dirname "$0")/.."

bash scripts/create-dev-cert.sh
bash scripts/build-app.sh

SUPPORT_DIR="/Library/Application Support/XFinger"
FW_DIR="$SUPPORT_DIR/firmware"
CLI_DIR="/usr/local/libexec/xfinger"
DAEMON_PLIST="/Library/LaunchDaemons/io.xstation.xfingerd.plist"
AGENT_PLIST="$HOME/Library/LaunchAgents/io.xstation.xfinger.agent.plist"

echo "==> Installing root daemon, core library, and verified OEM firmware"
sudo mkdir -p "$FW_DIR" "$CLI_DIR" /var/db/xfinger
sudo chmod 0755 "$SUPPORT_DIR" "$FW_DIR" "$CLI_DIR"
sudo chmod 0700 /var/db/xfinger
sudo chown -R root:wheel "$SUPPORT_DIR" "$CLI_DIR" /var/db/xfinger

sudo python3 scripts/extract-firmware.py --destdir "$FW_DIR" --if-needed
sudo install -m 0755 -o root -g wheel build/libfte3600core.dylib "$SUPPORT_DIR/libfte3600core.dylib"
sudo install -m 0755 -o root -g wheel build/xfingerd "$SUPPORT_DIR/xfingerd"
sudo install -m 0755 -o root -g wheel build/libfte3600core.dylib "$CLI_DIR/libfte3600core.dylib"
sudo install -m 0755 -o root -g wheel build/xfingerctl "$CLI_DIR/xfingerctl"
sudo ln -sfn "$CLI_DIR/xfingerctl" /usr/local/bin/xfingerctl

sudo install -m 0644 -o root -g wheel Resources/io.xstation.xfingerd.plist "$DAEMON_PLIST"
sudo launchctl bootout system/io.xstation.xfingerd 2>/dev/null || true
for _ in $(seq 1 20); do
    sudo launchctl print system/io.xstation.xfingerd >/dev/null 2>&1 || break
    sleep 0.1
done
sudo launchctl bootstrap system "$DAEMON_PLIST"

echo "==> Installing /Applications/XFinger.app and user LaunchAgent"
launchctl bootout "gui/$(id -u)/io.xstation.xfinger.agent" 2>/dev/null || true
for _ in $(seq 1 20); do
    launchctl print "gui/$(id -u)/io.xstation.xfinger.agent" >/dev/null 2>&1 || break
    sleep 0.1
done
pkill -x XFinger 2>/dev/null || true
sudo rm -rf /Applications/XFinger.app
sudo cp -R build/XFinger.app /Applications/XFinger.app
sudo chown -R root:wheel /Applications/XFinger.app

mkdir -p "$HOME/Library/LaunchAgents"
cp Resources/io.xstation.xfinger.agent.plist "$AGENT_PLIST"
if launchctl print "gui/$(id -u)" >/dev/null 2>&1; then
    launchctl bootstrap "gui/$(id -u)" "$AGENT_PLIST"
fi

POWERKEY_INSTALL_SH="${POWERKEY_INSTALL_SH:-}"
if [[ -z "$POWERKEY_INSTALL_SH" ]]; then
    for cand in "$(pwd)/../../xstation-v2-hackintosh/tools/powerkey/install.sh" \
                "$(pwd)/../xstation-v2-hackintosh/tools/powerkey/install.sh"; do
        if [[ -f "$cand" ]]; then
            POWERKEY_INSTALL_SH="$cand"
            break
        fi
    done
fi
if [[ -n "$POWERKEY_INSTALL_SH" && -f "$POWERKEY_INSTALL_SH" ]]; then
    echo "==> Updating PowerKeyDialog suppression hook ($POWERKEY_INSTALL_SH)"
    bash "$POWERKEY_INSTALL_SH"
else
    echo "==> Note: ensure updated tools/powerkey/install.sh from xstation-v2-hackintosh is also installed."
fi

echo "==> XFinger installed. Grant Accessibility to /Applications/XFinger.app in System Settings -> Privacy & Security -> Accessibility."
