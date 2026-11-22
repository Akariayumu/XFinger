#!/usr/bin/env bash
# Build core + compile and run all xfinger unit tests on target Mac.
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p build

echo "==> [1/3] Core C library & Python tests"
bash scripts/build-core.sh --test
python3 -m unittest Tests/test_extract_firmware.py Tests/test_xfingerctl.py Tests/test_install_script.py

echo "==> [2/3] DaemonCoreTests (Swift)"
clang -O2 -Wall -Wextra -Werror -c Sources/Daemon/SysKeychain.c -o build/SysKeychain.o
swiftc -O -warnings-as-errors \
    -I vendor/fte3600 \
    -import-objc-header Sources/Daemon/SysKeychain.h \
    Sources/Shared/XFingerIPC.swift \
    Sources/Daemon/TemplateStore.swift \
    Sources/Daemon/SecretStore.swift \
    Sources/Daemon/PeerValidator.swift \
    Sources/Daemon/DaemonServer.swift \
    Tests/DaemonCoreTests.swift \
    build/SysKeychain.o \
    -framework Security \
    -L build -lfte3600core -Xlinker -rpath -Xlinker @loader_path \
    -o build/DaemonCoreTests
./build/DaemonCoreTests

echo "==> [3/3] Building build/xfingerd"
swiftc -O -warnings-as-errors \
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

if [[ -f Tests/AppCoreTests.swift ]]; then
    echo "==> [4/4] AppCoreTests (Swift)"
    swiftc -O -warnings-as-errors \
        Sources/Shared/XFingerIPC.swift \
        Sources/App/Settings.swift \
        Sources/App/PasswordInjector.swift \
        Sources/App/UnlockCoordinator.swift \
        Sources/App/DaemonClient.swift \
        Tests/AppCoreTests.swift \
        -framework Carbon -framework CoreGraphics \
        -o build/AppCoreTests
    ./build/AppCoreTests
fi
