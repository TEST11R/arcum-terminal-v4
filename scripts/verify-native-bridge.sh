#!/bin/sh
# Run as a non-root user with the pinned engine and preinstalled UI dependencies.
set -eu
umask 077
cd "$(dirname "$0")/.."
case "$#:${1:-}" in
    0:) preflight_only=0 ;;
    1:--preflight-only) preflight_only=1 ;;
    *) echo 'usage: verify-native-bridge.sh [--preflight-only]' >&2; exit 2 ;;
esac
: "${ARCUM_FILE_BROWSER_CHROMIUM:?set the fixture Chromium executable}"
export ARCUM_FILE_BROWSER_PACKAGES="$PWD/ui/server-components"
export ARCUM_FILE_BROWSER_RUNNER="$ARCUM_FILE_BROWSER_PACKAGES/native-bridge-browser-test.mjs"
ARCUM_FILE_BROWSER_NODE=$(command -v node) || { echo 'missing native browser Node executable' >&2; exit 2; }
export ARCUM_FILE_BROWSER_NODE
"$ARCUM_FILE_BROWSER_NODE" "$ARCUM_FILE_BROWSER_PACKAGES/native-browser-preflight.mjs" \
    "$ARCUM_FILE_BROWSER_PACKAGES" "$ARCUM_FILE_BROWSER_CHROMIUM"
if [ "$preflight_only" = 1 ]; then
    echo 'Browser prerequisite observations only; native tests not run, no browser launch.'
    exit 0
fi
: "${ARCUM_MAP_LAB:?set an absolute disposable lab parent}"
: "${ARCUM_SSDB_BIN:?set the pinned engine path}"
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" = 0 ] || [ ! -x "$ARCUM_SSDB_BIN" ] || [ ! -x "$ARCUM_FILE_BROWSER_CHROMIUM" ]; then
    echo "Need Linux, a non-root user and executable engine and Chromium" >&2
    exit 2
fi
case "$ARCUM_MAP_LAB" in /*) ;; *) exit 2 ;; esac
lab=$(mktemp -d "$ARCUM_MAP_LAB/b.XXXXXX")
trap 'rm -rf -- "$lab"' EXIT
export ARCUM_MAP_LAB="$lab" ARCUM_SSDB_PACING_DIR="$lab/p"
export ARCUM_FILE_HTTP_CONFIG="$lab/r" ARCUM_FILE_HTTP_WRITE_CONFIG="$lab/w"
export ARCUM_TERMINAL_HTTP_CONFIG="$lab/t"
mkdir "$lab/p" "$lab/r" "$lab/w" "$lab/t"
cargo test --release --offline --locked -p arcum-connector --features live \
    --test native_file_fast_browser_flow -- --nocapture --test-threads=1
mkdir "$lab/browser-console"
export ARCUM_TERMINAL_HTTP_CONFIG="$lab/browser-console"
cargo test --release --offline --locked -p arcum-connector --features live \
    --test native_file_fast_browser_flow native_terminal_browser_flow -- --ignored --exact --nocapture

# Deliberately opt-in: the current local observer never supplies a native
# independent completion receipt. A failed/partial run is evidence, not pass.
if [ "${ARCUM_CONSOLE_REPEATED:-0}" = 1 ]; then
    mkdir "$lab/browser-console-repeated"
    export ARCUM_TERMINAL_HTTP_CONFIG="$lab/browser-console-repeated"
    cargo test --release --offline --locked -p arcum-connector --features live \
        --test native_file_fast_browser_flow native_terminal_browser_repeated -- --ignored --exact --nocapture
fi
