#!/bin/sh
# Build and qualify from explicit local checkouts, never on GitHub Actions.
# Usage: sh scripts/build-local.sh V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR [--fetch]
set -eu
[ "$#" -ge 3 ] && [ "$#" -le 4 ] || { echo 'usage: V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR [--fetch]' >&2; exit 2; }
[ "${4:-}" = '' ] || [ "$4" = '--fetch' ] || exit 2
for cmd in cargo rustc git python3; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "missing required local tool: $cmd" >&2; exit 2; }
done
v4=$(cd "$1" && pwd -P)
engine=$(cd "$2" && pwd -P)
lab=$(cd "$3" && pwd -P)
[ "$v4" != "$engine" ] && [ "$lab" != "$v4" ] && [ "$lab" != "$engine" ] || exit 2
pin=$(cat "$v4/SSDB-GRID-REV")
[ "${#pin}" -eq 40 ] || exit 2
case "$pin" in *[!0123456789abcdef]*) exit 2;; esac
[ "$(git -C "$engine" rev-parse HEAD)" = "$pin" ] || { echo 'engine checkout pin mismatch' >&2; exit 2; }
for src in "$v4" "$engine"; do
    [ -z "$(git -C "$src" status --porcelain --untracked-files=all)" ] || { echo "checkout is dirty: $src" >&2; exit 2; }
done
rustc --version
cargo --version
python3 -c 'import subprocess; v=subprocess.check_output(["rustc","--version"],text=True).split()[1]; assert tuple(map(int,v.split(".")[:2])) >= (1,89), "Rust >= 1.89 required"'
umask 077
run=$(mktemp -d "$lab/v4-build-XXXXXXXX")
printf '%s\n' "$run"
export CARGO_TARGET_DIR="$run/target"
export TMPDIR="$run/tmp"
mkdir "$TMPDIR"
export CARGO_HOME="$lab/cargo-home"
mkdir -p "$CARGO_HOME"
# Fetch only on explicit request, using the locked manifests; no lock regeneration.
if [ "${4:-}" = '--fetch' ]; then
    cargo fetch --locked --manifest-path "$engine/Cargo.toml" > "$run/fetch-engine.log" 2>&1
    cargo fetch --locked --manifest-path "$v4/Cargo.toml" > "$run/fetch-terminal.log" 2>&1
fi
step() {
    name=$1; shift
    if "$@" > "$run/$name.log" 2>&1; then
        printf '%s\t0\n' "$name" >> "$run/results.tsv"
    else
        rc=$?; printf '%s\t%s\n' "$name" "$rc" >> "$run/results.tsv"
        tail -n 30 "$run/$name.log" >&2; exit "$rc"
    fi
}
printf 'v4=%s\nengine=%s\n' "$(git -C "$v4" rev-parse HEAD)" "$pin" > "$run/revisions.txt"
step docs sh "$v4/scripts/verify-docs.sh"
step installer python3 -B -m unittest discover -s "$v4/tests" -v
step build-engine cargo build --locked --offline --release --manifest-path "$engine/Cargo.toml" -p ssdb-reception --bin ssdb
export ARCUM_SSDB_BIN="$CARGO_TARGET_DIR/release/ssdb"
[ -x "$ARCUM_SSDB_BIN" ] || exit 2
step unit cargo test --locked --offline --manifest-path "$v4/Cargo.toml" --workspace
step mapper cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-store --features live --test mapper_live -- --test-threads=1
step store cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-store --features live --test live -- --test-threads=1
step control cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-control --features live --test live -- --test-threads=1
step mcp cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-control --features live --test mcp_stdio_live -- --test-threads=1
step connector cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-connector --features live --test live -- --test-threads=1
step build-terminal cargo build --locked --offline --release --manifest-path "$v4/Cargo.toml" --workspace --bins
for name in ssdb arcum-operations arcum-admin arcum-connector arcum-mcp arcum-schema; do
    [ -x "$CARGO_TARGET_DIR/release/$name" ] || { echo "missing binary: $name" >&2; exit 2; }
done
printf 'Existing build/test steps passed. Lab-only binaries: %s\n' "$CARGO_TARGET_DIR/release"
printf 'Not production qualification; no service start or live payment.\n'
