#!/bin/sh
# Build and qualify from explicit local checkouts, never on GitHub Actions.
# Usage: sh scripts/build-local.sh V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR [--build-only] [--fetch | --vendor VENDOR_DIR]
set -eu
usage() {
    echo 'usage: V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR [--build-only] [--fetch | --vendor VENDOR_DIR]' >&2
    exit 2
}
[ "$#" -ge 3 ] || usage
v4_input=$1
engine_input=$2
lab_input=$3
shift 3
build_only=false
if [ "${1:-}" = '--build-only' ]; then
    build_only=true
    shift
fi
case "$#:${1:-}" in
    0:|1:--fetch|2:--vendor) : ;;
    *) usage ;;
esac
for cmd in cargo rustc git python3; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "missing required local tool: $cmd" >&2; exit 2; }
done
v4=$(cd "$v4_input" && pwd -P)
engine=$(cd "$engine_input" && pwd -P)
lab=$(cd "$lab_input" && pwd -P)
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
# Tests place real Unix sockets several levels below TMPDIR. Keep the
# disposable root short even when the durable lab path is deeply nested.
export TMPDIR
TMPDIR=$(mktemp -d /tmp/at4.XXXXXXXX)
export ARCUM_MAP_LAB="$TMPDIR/map"
mkdir "$ARCUM_MAP_LAB"
printf '%s\n' "$TMPDIR" > "$run/native-fixture-dir.txt"
export CARGO_HOME="$lab/cargo-home"
mkdir -p "$CARGO_HOME"
vendor_config=''
if [ "${1:-}" = '--vendor' ]; then
    vendor=$(cd "$2" && pwd -P)
    # Validate the generated configuration and locked checkout identity.
    python3 -B - "$v4" "$engine" "$vendor" "$pin" <<'CHECK_VENDOR'
import sys, pathlib, json, subprocess
v4, engine, vendor = map(pathlib.Path, sys.argv[1:4]); pin = sys.argv[4]
sys.path.insert(0, str(v4 / 'installers'))
from prepare_vendor import config_text, digest, load_locks
m = json.loads((vendor / 'manifest.json').read_text())
registry, (git_package, _) = load_locks(v4, engine, pin)
expected = {'format': 1, 'v4_revision': subprocess.check_output(['git', '-C', str(v4), 'rev-parse', 'HEAD'], text=True).strip(),
            'engine_revision': pin, 'v4_lock_sha256': digest(v4 / 'Cargo.lock'),
            'engine_lock_sha256': digest(engine / 'Cargo.lock'), 'registry_packages': len(registry),
            'git_package': git_package}
if m != expected or (vendor / 'config.toml').read_text() != config_text(vendor, pin):
    raise SystemExit('vendor identity/config mismatch; rebuild from exact locked sources')
CHECK_VENDOR
    vendor_config="$vendor/config.toml"
fi
run_cargo() {
    if [ -n "$vendor_config" ]; then
        command cargo --config "$vendor_config" "$@"
    else
        command cargo "$@"
    fi
}
# Fetch only on explicit request, using the locked manifests; no lock regeneration.
if [ "${1:-}" = '--fetch' ]; then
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
if [ "$build_only" = false ]; then
    step installer python3 -B -m unittest discover -s "$v4/tests" -v
fi
step build-engine run_cargo build --locked --offline --release --manifest-path "$engine/Cargo.toml" -p ssdb-reception --bin ssdb
export ARCUM_SSDB_BIN="$CARGO_TARGET_DIR/release/ssdb"
[ -x "$ARCUM_SSDB_BIN" ] || exit 2
if [ "$build_only" = false ]; then
    step unit run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" --workspace --features arcum-control/horizon-lab,arcum-connector/horizon-lab
    step mapper run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-store --features live --test mapper_live -- --test-threads=1
    step store run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-store --features live --test live -- --test-threads=1
    step control run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-control --features live --test live -- --test-threads=1
    step mcp run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-control --features live --test mcp_stdio_live -- --test-threads=1
    step connector run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-connector --features live --test live -- --test-threads=1
fi
step build-terminal run_cargo build --locked --offline --release --manifest-path "$v4/Cargo.toml" --workspace --bins --features arcum-control/horizon-lab,arcum-connector/horizon-lab
for name in ssdb arcum-operations arcum-admin arcum-connector arcum-mcp arcum-schema arcum-enroll; do
    [ -x "$CARGO_TARGET_DIR/release/$name" ] || { echo "missing binary: $name" >&2; exit 2; }
done
printf 'Requested build steps passed. Lab-only binaries: %s\n' "$CARGO_TARGET_DIR/release"
printf 'Not production qualification; no service start or live payment.\n'
