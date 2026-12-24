#!/bin/sh
# Run as a non-root user with the pinned engine and preinstalled UI dependencies.
set -eu
umask 077
vendor=
if [ "${1:-}" = --vendor ]; then
    [ "$#" -ge 3 ] && [ -n "$2" ] && [ -n "$3" ] || exit 2
    engine=$(CDPATH= cd -- "$2" && pwd -P)
    vendor=$(CDPATH= cd -- "$3" && pwd -P)
    shift 3
fi
build_receipt=
if [ "${1:-}" = --build-receipt ]; then
    [ -n "$vendor" ] && [ "$#" -ge 2 ] || exit 2
    case "$2" in /*) build_receipt=$2 ;; *) exit 2 ;; esac
    shift 2
fi
CDPATH= cd -P "$(dirname "$0")/.."
receipt=
case "$#:${1:-}" in
    0:) preflight_only=0 ;;
    1:--preflight-only) [ -z "$vendor" ] || exit 2; preflight_only=1 ;;
    2:--receipt) preflight_only=0; receipt=$2; [ -n "$receipt" ] || exit 2 ;;
    *) echo 'usage: verify-native-bridge.sh --preflight-only OR [--vendor ENGINE_CHECKOUT VENDOR_DIR [--build-receipt ABSOLUTE_ARTIFACTS_JSON]] [--receipt ABSOLUTE_FRESH_PATH]' >&2; exit 2 ;;
esac
if [ -n "$receipt" ]; then
    python3 -B scripts/export-native-console-receipt.py check "$receipt"
fi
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
repeated=0
[ "${ARCUM_CONSOLE_REPEATED:-0}" != 1 ] || repeated=1
cleanup() {
    status=$?
    trap - EXIT
    if [ -n "$receipt" ]; then
        if python3 -B scripts/export-native-console-receipt.py export "$lab" "$receipt" "$status" "$repeated"; then
            echo 'Sanitized supervisor observations saved; not a qualification receipt.'
        else
            echo "Receipt export failed; original native wrapper exit $status preserved." >&2
        fi
    fi
    if ! rm -rf -- "$lab"; then
        echo "Disposable lab cleanup failed; original native wrapper exit $status preserved." >&2
    fi
    exit "$status"
}
trap cleanup EXIT
check_vendor() {
    python3 -B installers/check_build_inputs.py "$PWD" "$engine" "$vendor" "$pin" "$lab" "$1" "$build_receipt"
}
if [ -n "$vendor" ]; then
    pin=$(cat SSDB-GRID-REV)
    check_vendor capture
    # Never reopen the caller's original path during the native stages.
    if [ -n "$build_receipt" ]; then
        export ARCUM_SSDB_BIN="$lab/ssdb"
    fi
fi
run_cargo() {
    if [ -n "$vendor" ]; then
        check_vendor recheck
        command cargo --config "$vendor/config.toml" "$@"
        check_vendor recheck
    else
        command cargo "$@"
    fi
}
export ARCUM_MAP_LAB="$lab" ARCUM_SSDB_PACING_DIR="$lab/p"
export ARCUM_FILE_HTTP_CONFIG="$lab/r" ARCUM_FILE_HTTP_WRITE_CONFIG="$lab/w"
export ARCUM_TERMINAL_HTTP_CONFIG="$lab/t"
mkdir "$lab/p" "$lab/r" "$lab/w" "$lab/t"
run_cargo test --release --offline --locked -p arcum-connector --features live \
    --test native_file_fast_browser_flow -- --nocapture --test-threads=1
mkdir "$lab/browser-console"
export ARCUM_TERMINAL_HTTP_CONFIG="$lab/browser-console"
run_cargo test --release --offline --locked -p arcum-connector --features live \
    --test native_file_fast_browser_flow native_terminal_browser_flow -- --ignored --exact --nocapture

# Deliberately opt-in: the current local observer never supplies a native
# independent completion receipt. A failed/partial run is evidence, not pass.
if [ "$repeated" = 1 ]; then
    mkdir "$lab/browser-console-repeated"
    export ARCUM_TERMINAL_HTTP_CONFIG="$lab/browser-console-repeated"
    run_cargo test --release --offline --locked -p arcum-connector --features live \
        --test native_file_fast_browser_flow native_terminal_browser_repeated -- --ignored --exact --nocapture
fi
