#!/bin/sh
# Create an offline build overlay from a separately signed, digest-pinned SDK.
# Run from a reviewed Terminal checkout; the original manifest and lock stay intact.
set -eu
mode=${8:-build}
case "$mode" in build|--prepare-only) ;; *) exit 2;; esac
if [ "$#" -lt 7 ] || [ "$#" -gt 8 ]; then
    echo 'usage: sh scripts/build-v2-client.sh SDK_TOOL BUNDLE PUBLIC_KEY SIGNATURE SDK_VERSION SDK_SHA256 NEW_BUILD_DIR' >&2
    exit 2
fi
tool=$1 bundle=$2 key=$3 signature=$4 sdk_version=$5 sdk_digest=$6 stage=$7
case "$stage" in /*) ;; *) echo 'Use an absolute new build directory.' >&2; exit 2;; esac
for file in "$tool" "$bundle" "$key" "$signature"; do test -f "$file"; done
case "$(rustc --version)" in "rustc 1.89.0 "*) ;; *) echo 'Rust 1.89.0 is required.' >&2; exit 2;; esac
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
mkdir -m 700 -- "$stage"
stage=$(CDPATH= cd -- "$stage" && pwd -P)
case "$stage/" in "$here/"*) echo 'Build outside the Terminal checkout.' >&2; exit 2;; esac
mkdir "$stage/source" "$stage/tmp"
python3 "$tool" install "$bundle" "$stage/sdk-prefix" \
    --public-key "$key" --signature "$signature" --version "$sdk_version" --sha256 "$sdk_digest"
python3 - "$here" "$stage/source" "$sdk_version" <<'PY'
import pathlib, re, shutil, sys
root, dest = map(pathlib.Path, sys.argv[1:3])
version = sys.argv[3]
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
    raise SystemExit('SDK version must be an exact numeric release')
for p in ('Cargo.toml', 'Cargo.lock'):
    shutil.copyfile(root/p, dest/p)
shutil.copytree(root/'crates', dest/'crates', symlinks=True)
p=dest/'crates/arcum-control/Cargo.toml'
s=p.read_text()
if s.count('[dependencies]\n') != 1 or s.count('[features]\n') != 1 or 'dep:mini-horizon-v2' in s:
    raise SystemExit('Unexpected Terminal dependency manifest')
s=s.replace('[dependencies]\n',f'[dependencies]\nmini-horizon-v2 = {{ path = "../../../sdk-prefix/sdk", version = "={version}", optional = true }}\n')
s=s.replace('[features]\n','[features]\nmini-horizon-v2-client = ["dep:mini-horizon-v2"]\n')
p.write_text(s)
PY
cp "$stage/source/Cargo.lock" "$stage/compatibility.lock"
export CARGO_TARGET_DIR="$stage/target" TMPDIR="$stage/tmp"
unset RUSTC_WORKSPACE_WRAPPER RUSTC_WRAPPER
run_cargo() {
    verb=$1
    shift
    if [ -n "${TERMINAL_CARGO_CONFIG:-}" ]; then
        cargo "$verb" --config "$TERMINAL_CARGO_CONFIG" "$@"
    else
        cargo "$verb" "$@"
    fi
}
(
    cd "$stage/source"
    run_cargo tree --offline -p arcum-control --features horizon-lab,mini-horizon-v2-client > "$stage/v2-dependencies"
    python3 - "$stage/compatibility.lock" Cargo.lock "$sdk_version" <<'PY'
import pathlib, sys, tomllib
def lock(path):
    rows=tomllib.loads(pathlib.Path(path).read_text())['package']
    return {(p['name'],p['version'],p.get('source')):p for p in rows}
base,new=map(lock,sys.argv[1:3])
sdk=('mini-horizon-v2',sys.argv[3],None)
if base.keys()-new.keys() or new.keys()-base.keys() != {sdk}:
    raise SystemExit('Unapproved dependency source or identity changed')
for k, value in base.items():
    expected=dict(value)
    if k[0]=='arcum-control':
        expected['dependencies'] = sorted(set(value['dependencies']) | {sdk[0]})
    actual=dict(new[k])
    if 'dependencies' in actual:
        actual['dependencies']=sorted(actual['dependencies'])
        expected['dependencies']=sorted(expected['dependencies'])
    if expected!=actual:
        raise SystemExit(f'Unexpected dependency change in {k[0]}')
PY
    if [ "$mode" = --prepare-only ]; then exit 0; fi
    run_cargo test --locked --offline -p arcum-control --features horizon-lab,mini-horizon-v2-client --lib native_v2
    run_cargo build --locked --offline -p arcum-control --features horizon-lab,mini-horizon-v2-client --bin arcum-operations
)
python3 "$tool" verify "$bundle" "$stage/sdk-prefix" \
    --public-key "$key" --signature "$signature" --version "$sdk_version" --sha256 "$sdk_digest"
if [ "$mode" = build ]; then "$stage/target/debug/arcum-operations" --version; fi
