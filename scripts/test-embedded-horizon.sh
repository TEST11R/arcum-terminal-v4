#!/bin/sh
# Isolated composition test only. No deployment or network access.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 VERIFIED_MINI_HORIZON_SOURCE FRESH_LAB_DIR" >&2
    exit 2
fi
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
upstream=$(CDPATH= cd -- "$1" && pwd -P)
case "$2" in /*) ;; *) echo "lab directory must be absolute" >&2; exit 2;; esac
lab=$2
# Never overwrite an existing directory, deployment or data.
umask 077
mkdir -- "$lab"
fixture="$repo/tests/horizon-embedded"
while read -r expected file; do
    case "$file" in crates/mh-*/Cargo.toml|crates/mh-*/src/lib.rs) ;; *) exit 2;; esac
    [ "$(git hash-object "$upstream/$file")" = "$expected" ] || {
        echo "upstream blob mismatch: $file" >&2; exit 1;
    }
    mkdir -p -- "$lab/$(dirname "$file")"
    cp -- "$upstream/$file" "$lab/$file"
    [ "$(git hash-object "$lab/$file")" = "$expected" ]
done < "$fixture/upstream-blobs.txt"
mkdir -p "$lab/crates/arcum-infra/src" "$lab/probe/src" "$lab/tmp"
cp "$repo/crates/arcum-infra/Cargo.toml" "$lab/crates/arcum-infra/"
cp "$repo/crates/arcum-infra/src/lib.rs" "$lab/crates/arcum-infra/src/"
cp "$fixture/Cargo.toml" "$fixture/Cargo.lock" "$lab/"
cp "$fixture/probe/Cargo.toml" "$lab/probe/"
cp "$fixture/probe/src/lib.rs" "$lab/probe/src/"
cd "$lab"
export TMPDIR="$lab/tmp" CARGO_TARGET_DIR="$lab/target" CARGO_HOME="$lab/cargo-home" CARGO_BUILD_JOBS=1
cargo test --workspace --locked --offline
