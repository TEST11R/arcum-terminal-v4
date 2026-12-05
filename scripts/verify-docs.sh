#!/bin/sh
# Documentation consistency. Does not start the engine.
set -eu
cd "$(dirname "$0")/.."
python3 scripts/check-docs.py
