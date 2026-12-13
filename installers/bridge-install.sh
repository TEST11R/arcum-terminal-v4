#!/bin/sh
set -eu
umask 077
BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
exec python3 -B "$BASE/bridge-install.py" "$@"
