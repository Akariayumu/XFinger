#!/usr/bin/env bash
# Build libfte3600core.dylib, xfingerctl, xfingerd, and signed build/XFinger.app on macOS.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(git describe --tags --always 2>/dev/null || echo 0.1.0)"
CERT_NAME="XFinger Dev Signing"
TARGET="x86_64-apple-macos14.0"
APP="build/XFinger.app"

bash scripts/build-core.sh

echo "==> Building build/xfingerd"
clang -O2 -Wall -Wextra -Werror -target "$TARGET" -c Sources/Daemon/SysKeychain.c -o build/SysKeychain.o
swiftc -O -warnings-as-errors -target "$TARGET" \
    -I vendor/fte3600 \
    -import-objc-header Sources/Daemon/SysKeychain.h \
    Sources/Shared/XFingerIPC.swift \
    Sources/Daemon/TemplateStore.swift \
    Sources/Daemon/SecretStore.swift \
    Sources/Daemon/PeerValidator.swift \
    Sources/Daemon/DaemonServer.swift \
    Sources/Daemon/main.swift \
    build/SysKeychain.o \
    -framework Security \
    -L build -lfte3600core -Xlinker -rpath -Xlinker @loader_path \
    -o build/xfingerd

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "==> Building $APP"
swiftc -O -warnings-as-errors -parse-as-library -target "$TARGET" \
    Sources/Shared/XFingerIPC.swift \
    Sources/App/Settings.swift \
    Sources/App/PasswordInjector.swift \
    Sources/App/UnlockCoordinator.swift \
    Sources/App/DaemonClient.swift \
    Sources/App/StatusWindow.swift \
    Sources/App/App.swift \
    -framework AppKit \
    -framework ApplicationServices \
    -framework Carbon \
    -framework CoreGraphics \
    -o "$APP/Contents/MacOS/XFinger"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>io.xstation.xfinger</string>
    <key>CFBundleName</key>
    <string>XFinger</string>
    <key>CFBundleDisplayName</key>
    <string>XFinger</string>
    <key>CFBundleExecutable</key>
    <string>XFinger</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

KEYCHAIN="$HOME/Library/Keychains/login.keychain-db"
if [[ -n "${KEYCHAIN_PASSWORD:-}" && -f "$KEYCHAIN" ]]; then
    security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
fi

SIGN_IDENTITY="${SIGN_IDENTITY:-}"
if [[ -z "$SIGN_IDENTITY" ]]; then
    if security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null | grep -q "\"$CERT_NAME\""; then
        SIGN_IDENTITY="$CERT_NAME"
    elif [[ -n "${KEYCHAIN_PASSWORD:-}" ]]; then
        KEYCHAIN_PASSWORD="$KEYCHAIN_PASSWORD" bash scripts/create-dev-cert.sh
        SIGN_IDENTITY="$CERT_NAME"
    else
        SIGN_IDENTITY="-"
        echo "==> Note: \"$CERT_NAME\" not yet in keychain; using ad-hoc signature (-) for build check"
    fi
fi

if [[ "$SIGN_IDENTITY" != "-" && -f "$KEYCHAIN" ]]; then
    codesign --force --identifier io.xstation.xfingerd --keychain "$KEYCHAIN" --sign "$SIGN_IDENTITY" build/xfingerd
    codesign --force --keychain "$KEYCHAIN" --sign "$SIGN_IDENTITY" "$APP"
else
    codesign --force --identifier io.xstation.xfingerd --sign "$SIGN_IDENTITY" build/xfingerd
    codesign --force --sign "$SIGN_IDENTITY" "$APP"
fi
codesign -dv build/xfingerd 2>&1 | head -n 4 || true
codesign -dv "$APP" 2>&1 | head -n 6 || true
echo "==> Built build/xfingerd and $APP (signed with: $SIGN_IDENTITY)"
