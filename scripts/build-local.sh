#!/bin/sh
# Build and qualify from explicit local checkouts, never on GitHub Actions.
# Usage: sh scripts/build-local.sh V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR [--build-only] [--fetch | --vendor VENDOR_DIR]
set -eu
usage() {
    echo 'usage: V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR [--build-only] [--fetch | --vendor VENDOR_DIR]' >&2
    exit 2
}
[ "$#" -ge 3 ] || usage
for cmd in cargo rustc git python3; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "missing required local tool: $cmd" >&2; exit 2; }
done
v4=$(cd "$1" && pwd -P)
engine=$(cd "$2" && pwd -P)
lab=$(cd "$3" && pwd -P)
shift 3
build_only=0
dependencies=cached
vendor=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --build-only) [ "$build_only" = 0 ] || usage; build_only=1; shift ;;
        --fetch) [ "$dependencies" = cached ] || usage; dependencies=fetch; shift ;;
        --vendor)
            [ "$dependencies" = cached ] && [ "$#" -ge 2 ] || usage
            vendor=$(cd "$2" && pwd -P)
            dependencies=vendor
            shift 2 ;;
        *) usage ;;
    esac
done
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
# Native fixture roots are only created for the original full pipeline.
if [ "$build_only" = 0 ]; then
    # Tests place real Unix sockets several levels below TMPDIR. Keep the
    # disposable root short even when the durable lab path is deeply nested.
    export TMPDIR
    TMPDIR=$(mktemp -d /tmp/at4.XXXXXXXX)
    export ARCUM_MAP_LAB="$TMPDIR/map"
    mkdir "$ARCUM_MAP_LAB"
    printf '%s\n' "$TMPDIR" > "$run/native-fixture-dir.txt"
fi
export CARGO_HOME="$lab/cargo-home"
mkdir -p "$CARGO_HOME"
vendor_config=''
[ -z "$vendor" ] || vendor_config="$vendor/config.toml"
check_inputs() {
    python3 -B - "$v4" "$engine" "$vendor" "$pin" "$run" "$1" <<'CHECK_INPUTS'
import sys, pathlib, json, hashlib
v4, engine = map(pathlib.Path, sys.argv[1:3])
vendor, pin, run, action = sys.argv[3], sys.argv[4], pathlib.Path(sys.argv[5]), sys.argv[6]
sys.path.insert(0, str(v4 / 'installers'))
from prepare_vendor import clean_revision, committed_bytes, config_text, load_locks
roots = {'v4': v4, 'engine': engine}
revs = {name: clean_revision(run, root, name) for name, root in roots.items()}
locks = {name: committed_bytes(run, root, revs[name], 'Cargo.lock') for name, root in roots.items()}
if (committed_bytes(run, v4, revs['v4'], 'SSDB-GRID-REV').decode('utf-8').strip() != pin
        or revs['engine'] != pin):
    raise SystemExit('engine checkout pin mismatch')
expected = {'v4_revision': revs['v4'], 'engine_revision': pin,
            'v4_lock_sha256': hashlib.sha256(locks['v4']).hexdigest(),
            'engine_lock_sha256': hashlib.sha256(locks['engine']).hexdigest()}
if vendor:
    vendor = pathlib.Path(vendor)
    registry, (git_package, _) = load_locks(locks['v4'], locks['engine'], pin)
    m = json.loads((vendor / 'manifest.json').read_text())
    receipt = {'format': 1, **expected, 'registry_packages': len(registry), 'git_package': git_package}
    if m != receipt or (vendor / 'config.toml').read_text() != config_text(vendor, pin):
        raise SystemExit('vendor identity/config mismatch; rebuild from exact locked sources')
inputs = run / 'inputs.json'
if action == 'capture':
    with inputs.open('x') as out:
        json.dump(expected, out, sort_keys=True)
    (run / 'revisions.txt').write_text(f"v4={revs['v4']}\nengine={pin}\n")
elif json.loads(inputs.read_text()) != expected:
    raise SystemExit('source checkout changed during build; no successful artifact receipt')
CHECK_INPUTS
}
check_inputs capture
run_cargo() {
    if [ -n "$vendor_config" ]; then
        command cargo --config "$vendor_config" "$@"
    else
        command cargo "$@"
    fi
}
# Fetch only on explicit request, using the locked manifests; no lock regeneration.
if [ "$dependencies" = fetch ]; then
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
step docs sh "$v4/scripts/verify-docs.sh"
if [ "$build_only" = 0 ]; then
    step installer python3 -B -m unittest discover -s "$v4/tests" -v
fi
check_inputs recheck
step build-engine run_cargo build --locked --offline --release --manifest-path "$engine/Cargo.toml" -p ssdb-reception --bin ssdb
export ARCUM_SSDB_BIN="$CARGO_TARGET_DIR/release/ssdb"
[ -x "$ARCUM_SSDB_BIN" ] || exit 2
check_inputs recheck
if [ "$build_only" = 0 ]; then
    step unit run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" --workspace
    step mapper run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-store --features live --test mapper_live -- --test-threads=1
    step store run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-store --features live --test live -- --test-threads=1
    step control run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-control --features live --test live -- --test-threads=1
    step mcp run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-control --features live --test mcp_stdio_live -- --test-threads=1
    step connector run_cargo test --locked --offline --manifest-path "$v4/Cargo.toml" -p arcum-connector --features live --test live -- --test-threads=1
fi
check_inputs recheck
step build-terminal run_cargo build --locked --offline --release --manifest-path "$v4/Cargo.toml" --workspace --bins
for name in ssdb arcum-operations arcum-admin arcum-connector arcum-mcp arcum-schema; do
    [ -x "$CARGO_TARGET_DIR/release/$name" ] || { echo "missing binary: $name" >&2; exit 2; }
done
check_inputs recheck
if [ "$build_only" = 1 ]; then
    # Informational local receipt, not a signed release or native test receipt.
    # Read real artifact bytes; do not infer architecture from the build host.
    python3 -B - "$run" <<'ARTIFACTS'
import hashlib, json, pathlib, stat, sys
run = pathlib.Path(sys.argv[1])
release = run / 'target' / 'release'
artifacts = []
for name in ('ssdb', 'arcum-operations', 'arcum-admin', 'arcum-connector', 'arcum-mcp', 'arcum-schema'):
    path = release / name
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
        raise SystemExit('missing regular executable: ' + name)
    with path.open('rb') as src:
        header = src.read(20)
        if len(header) != 20 or header[:4] != b'\x7fELF' or header[4] not in (1, 2) or header[5] not in (1, 2):
            raise SystemExit('missing ELF artifact header: ' + name)
        machine = int.from_bytes(header[18:20], 'little' if header[5] == 1 else 'big')
        src.seek(0)
        sha = hashlib.file_digest(src, 'sha256').hexdigest()
    artifacts.append({'name': name, 'path': str(path), 'size': info.st_size,
                      'sha256': sha, 'elf_class': 32 if header[4] == 1 else 64,
                      'elf_machine': machine})
receipt = {'format': 1, 'mode': 'build-only', 'tests': 'not-run', 'qualification': 'lab-only',
           **json.loads((run / 'inputs.json').read_text()), 'artifacts': artifacts}
with (run / 'artifacts.json').open('x') as out:
    json.dump(receipt, out, indent=2, sort_keys=True)
    out.write('\n')
ARTIFACTS
    printf 'Optimized local artifacts: %s\n' "$CARGO_TARGET_DIR/release"
    printf 'Build-only receipt: %s/artifacts.json\n' "$run"
    printf 'Installer, Rust unit and native tests not run. No release qualification or service start.\n'
else
    printf 'Existing build/test steps passed. Lab-only binaries: %s\n' "$CARGO_TARGET_DIR/release"
    printf 'Not production qualification; no service start or live payment.\n'
fi
