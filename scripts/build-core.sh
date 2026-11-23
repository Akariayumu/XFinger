#!/usr/bin/env bash
# Build standalone libfte3600core.{dylib,so} (LGPL-2.1) and optional core tests / CLI.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT_DIR="build"
mkdir -p "$OUT_DIR"

UNAME_S="$(uname -s)"
CC_BIN="${CC:-clang}"
if ! command -v "$CC_BIN" >/dev/null 2>&1; then
    CC_BIN="clang-18"
fi

VDIR="vendor/fte3600"
CORE_SRCS=(
    "$VDIR/device_session.c"
    "$VDIR/factory_integration.c"
    "$VDIR/factory_byte_startup.c"
    "$VDIR/factory_legacy_startup.c"
    "$VDIR/factory_startup.c"
    "$VDIR/ft9368_boot.c"
    "$VDIR/ft9368_lifecycle.c"
    "$VDIR/ft9368.c"
    "$VDIR/ft93xx.c"
    "$VDIR/ft93xx_wire.c"
    "$VDIR/ft93xx_registers.c"
    "$VDIR/fw9369_startup.c"
    "$VDIR/fw9369_fdt.c"
    "$VDIR/fw9369_grayscale.c"
    "$VDIR/fw9369_release.c"
    "$VDIR/ft93xx_image_pipeline.c"
    "$VDIR/capture.c"
    "$VDIR/calibration.c"
    "$VDIR/image.c"
    "$VDIR/discovery.c"
    "$VDIR/identity.c"
    "$VDIR/legacy_boot.c"
    "$VDIR/legacy_lifecycle.c"
    "$VDIR/legacy.c"
    "$VDIR/recovery.c"
    "$VDIR/auth.c"
    "$VDIR/auth_profiles.c"
    "$VDIR/sam7-brisk/libfprint/matchers/brisk/brisk.c"
    "$VDIR/sam7-brisk/libfprint/drivers/fte3600-brisk.c"
    "$VDIR/xf_core.c"
)

COMMON_CFLAGS=(
    -std=c11 -O2 -fPIC
    -Wall -Wextra -Wno-unused-parameter
    -DFTE3600_ENABLE_PERSONAL_AUTH=1
    -fno-fast-math -ffp-contract=off
    -I"$VDIR/glib_shim"
    -I"$VDIR/include"
    -I"$VDIR"
    -I"$VDIR/sam7-brisk/libfprint/drivers"
)

if [[ "$UNAME_S" == "Darwin" ]]; then
    LIB_OUT="$OUT_DIR/libfte3600core.dylib"
else
    LIB_OUT="$OUT_DIR/libfte3600core.so"
fi

NEED_BUILD=0
if [[ ! -f "$LIB_OUT" || "${1:-}" == "--force" ]]; then
    NEED_BUILD=1
else
    for src in "${CORE_SRCS[@]}" "$VDIR/xf_core.h" "$VDIR/glib_shim.h" "$VDIR/FocalTechSPIProtocol.h" \
               "$VDIR/include/fte3600_auth.h" "$VDIR/include/fte3600_device_session.h"; do
        if [[ "$src" -nt "$LIB_OUT" ]]; then
            NEED_BUILD=1
            break
        fi
    done
fi

if [[ "$NEED_BUILD" -eq 1 ]]; then
    if [[ "$UNAME_S" == "Darwin" ]]; then
        "$CC_BIN" -arch x86_64 -mmacosx-version-min=14.0 -dynamiclib \
            -install_name "@rpath/libfte3600core.dylib" \
            "${COMMON_CFLAGS[@]}" "${CORE_SRCS[@]}" \
            -framework IOKit -framework CoreFoundation -lm \
            -o "$LIB_OUT"
    else
        "$CC_BIN" -shared "${COMMON_CFLAGS[@]}" "${CORE_SRCS[@]}" -lm -o "$LIB_OUT"
    fi
    echo "==> Built $LIB_OUT"
else
    echo "==> Up-to-date: $LIB_OUT"
fi

if [[ -f Sources/CLI/xfingerctl.c ]]; then
    if [[ "$UNAME_S" == "Darwin" ]]; then
        "$CC_BIN" -arch x86_64 -mmacosx-version-min=14.0 -std=c11 -O2 -Wall -Wextra \
            -I"$VDIR" Sources/CLI/xfingerctl.c \
            -L"$OUT_DIR" -lfte3600core -Wl,-rpath,@loader_path \
            -framework IOKit -framework CoreFoundation \
            -o "$OUT_DIR/xfingerctl"
    else
        "$CC_BIN" -std=c11 -O2 -Wall -Wextra \
            -I"$VDIR" Sources/CLI/xfingerctl.c \
            -L"$OUT_DIR" -lfte3600core -Wl,-rpath,"$(pwd)/$OUT_DIR" \
            -o "$OUT_DIR/xfingerctl"
    fi
    echo "==> Built $OUT_DIR/xfingerctl"
fi

if [[ "${1:-}" == "--test" ]]; then
    if [[ "$UNAME_S" == "Darwin" ]]; then
        "$CC_BIN" -arch x86_64 -mmacosx-version-min=14.0 -std=c11 -O2 -Wall -Wextra \
            -I"$VDIR" Tests/test_xf_core.c \
            -L"$OUT_DIR" -lfte3600core -Wl,-rpath,@loader_path -lm \
            -o "$OUT_DIR/test_xf_core"
    else
        "$CC_BIN" -std=c11 -O2 -Wall -Wextra \
            -I"$VDIR" Tests/test_xf_core.c \
            -L"$OUT_DIR" -lfte3600core -Wl,-rpath,"$(pwd)/$OUT_DIR" -lm \
            -o "$OUT_DIR/test_xf_core"
    fi
    "$OUT_DIR/test_xf_core"
fi
