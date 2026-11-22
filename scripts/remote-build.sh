#!/usr/bin/env bash
# Sync xfinger sources to X-STATION V2 and build or run tests.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ! -f .testmac.env ]]; then
    echo "Error: missing .testmac.env" >&2
    exit 1
fi

set -a
# shellcheck disable=SC1091
. ./.testmac.env
set +a
export SSHPASS="$MAC_PASSWORD"
REMOTE_DIR="${MAC_XFINGER_DIR:-xfinger}"
SSH_BASE_OPTS=(-o StrictHostKeyChecking=accept-new)

TARGET_HOST="$MAC_HOST"
PING_HOST="${TARGET_HOST#*@}"
PING_HOST="${PING_HOST#[}"
PING_HOST="${PING_HOST%]}"

SSH_OPTS=("${SSH_BASE_OPTS[@]}" -o ConnectTimeout=10)
RSYNC_EXTRA=()

if [[ "$PING_HOST" == *:* ]]; then
    ping -6 -c 1 -W 1 "$PING_HOST" >/dev/null 2>&1 || true
    SSH_OPTS=(-6 "${SSH_BASE_OPTS[@]}" -o ConnectTimeout=10)
    RSYNC_EXTRA=(--ipv6)
else
    ping -c 1 -W 1 -I wlp4s0 "$PING_HOST" >/dev/null 2>&1 || true
    WLP_IPV4=$(ip -4 -o addr show dev wlp4s0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || true)
    PROBE_OPTS=("${SSH_BASE_OPTS[@]}" -o ConnectTimeout=3)
    if [[ -n "$WLP_IPV4" ]]; then
        PROBE_OPTS+=(-o "BindAddress=$WLP_IPV4")
    fi
    if sshpass -e ssh "${PROBE_OPTS[@]}" "$TARGET_HOST" true >/dev/null 2>&1; then
        if [[ -n "$WLP_IPV4" ]]; then
            SSH_OPTS+=(-o "BindAddress=$WLP_IPV4")
        fi
    elif [[ -n "${MAC_IPV6_HOST:-}" ]]; then
        TARGET_HOST="$MAC_IPV6_HOST"
        SSH_OPTS=(-6 "${SSH_BASE_OPTS[@]}" -o ConnectTimeout=10)
        RSYNC_EXTRA=(--ipv6)
    fi
fi

if [[ "${TARGET_HOST#*@}" == *:* ]]; then
    RSYNC_USER="${TARGET_HOST%@*}"
    RSYNC_ADDR="${TARGET_HOST#*@}"
    RSYNC_ADDR="${RSYNC_ADDR#[}"
    RSYNC_ADDR="${RSYNC_ADDR%]}"
    RSYNC_DEST="${RSYNC_USER}@[${RSYNC_ADDR}]:${REMOTE_DIR}/"
else
    RSYNC_DEST="${TARGET_HOST}:${REMOTE_DIR}/"
fi

echo "==> Syncing to $TARGET_HOST:$REMOTE_DIR"
rsync -az "${RSYNC_EXTRA[@]}" --delete -e "sshpass -e ssh ${SSH_OPTS[*]}" \
    --exclude .git --exclude build --exclude .testmac.env --exclude .superpowers \
    ./ "$RSYNC_DEST"

MODE="${1:-}"
if [[ "$MODE" == "--test-core" ]]; then
    echo "==> Building libfte3600core.dylib, running test_xf_core, and dry-running firmware extraction on Mac"
    sshpass -e ssh "${SSH_OPTS[@]}" "$TARGET_HOST" "set -euo pipefail
cd $REMOTE_DIR
bash scripts/build-core.sh --test
python3 -m unittest Tests/test_extract_firmware.py Tests/test_xfingerctl.py
rm -rf /tmp/xfinger-fw-check
python3 scripts/extract-firmware.py --destdir /tmp/xfinger-fw-check
ls -la /tmp/xfinger-fw-check
"
elif [[ "$MODE" == "--test" ]]; then
    shift
    echo "==> Running full xfinger test suite on Mac"
    printf '%s\n' "$MAC_PASSWORD" | sshpass -e ssh "${SSH_OPTS[@]}" "$TARGET_HOST" \
        "read -r PW; security unlock-keychain -p \"\$PW\" login.keychain-db 2>/dev/null || true; cd $REMOTE_DIR && bash scripts/run-tests.sh $*"
else
    echo "==> Building xfinger suite on Mac"
    printf '%s\n' "$MAC_PASSWORD" | sshpass -e ssh "${SSH_OPTS[@]}" "$TARGET_HOST" \
        "read -r PW; security unlock-keychain -p \"\$PW\" login.keychain-db 2>/dev/null || true; cd $REMOTE_DIR && KEYCHAIN_PASSWORD=\"\$PW\" bash scripts/build-app.sh $*"
fi
