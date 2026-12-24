#!/bin/sh
# Run as a non-root user with the pinned engine and preinstalled UI dependencies.
set -eu
umask 077
cd "$(dirname "$0")/.."
: "${ARCUM_MAP_LAB:?set an absolute disposable lab parent}"
: "${ARCUM_SSDB_BIN:?set the pinned engine path}"
: "${ARCUM_FILE_BROWSER_CHROMIUM:?set the fixture Chromium executable}"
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
export ARCUM_FILE_BROWSER_PACKAGES="$PWD/ui/server-components"
export ARCUM_FILE_BROWSER_RUNNER="$ARCUM_FILE_BROWSER_PACKAGES/native-bridge-browser-test.mjs"
ARCUM_FILE_BROWSER_NODE=$(command -v node)
export ARCUM_FILE_BROWSER_NODE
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
