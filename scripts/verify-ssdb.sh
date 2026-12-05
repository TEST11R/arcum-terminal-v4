#!/bin/sh
# Live SSDB checks. Requires the ssdb binary from the pinned SSDB-GRID commit.
set -eu
cd "$(dirname "$0")/.."
if [ -z "${ARCUM_SSDB_BIN:-}" ] && [ -x /tmp/ssdb-target/debug/ssdb ]; then
  ARCUM_SSDB_BIN=/tmp/ssdb-target/debug/ssdb
  export ARCUM_SSDB_BIN
fi
if [ -z "${ARCUM_SSDB_BIN:-}" ] || [ ! -x "$ARCUM_SSDB_BIN" ]; then
  echo "set ARCUM_SSDB_BIN to the ssdb engine binary" >&2
  exit 2
fi
cargo test --workspace
cargo test -p arcum-store --features live --test live -- --test-threads=1
cargo test -p arcum-control --features live --test live -- --test-threads=1
cargo test -p arcum-control --features live --test mcp_stdio_live -- --test-threads=1
cargo test -p arcum-connector --features live --test live -- --test-threads=1
