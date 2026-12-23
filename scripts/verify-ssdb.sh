#!/bin/sh
# Local Linux regression suite. Supply the pinned release engine and a short
# disposable scratch parent outside the checkout. Never use deployment state.
set -eu
umask 077
cd "$(dirname "$0")/.."
: "${ARCUM_SSDB_BIN:?set the absolute pinned release engine path}"
: "${ARCUM_MAP_LAB:?set an absolute disposable scratch parent}"
case "$ARCUM_SSDB_BIN" in /*) ;; *) exit 2 ;; esac
case "$ARCUM_MAP_LAB" in /*) ;; *) exit 2 ;; esac
if [ ! -x "$ARCUM_SSDB_BIN" ] || [ "$(uname -s)" != Linux ]; then
    echo "Need Linux and an executable SSDB engine" >&2
    exit 2
fi
parent=$(cd "$ARCUM_MAP_LAB" && pwd -P)
lab=$(mktemp -d "$parent/s.XXXXXX")
trap 'rm -rf -- "$lab"' EXIT
export TMPDIR="$lab" ARCUM_MAP_LAB="$lab"
cargo test --offline --locked --workspace
cargo build --offline --locked --release -p arcum-store --bin arcum-schema
target=$(cargo metadata --offline --locked --no-deps --format-version 1)
target=$(printf '%s' "$target" | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
export ARCUM_SCHEMA_BIN="$target/release/arcum-schema"
test -x "$ARCUM_SCHEMA_BIN"
export ARCUM_SSDB_PACING_DIR="$lab/p"
mkdir "$ARCUM_SSDB_PACING_DIR"
cargo test --release --offline --locked --no-fail-fast \
    -p arcum-store -p arcum-control -p arcum-connector --features live \
    --test live --test mapper_live --test mcp_stdio_live -- --test-threads=1
