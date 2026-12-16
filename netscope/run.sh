#!/usr/bin/env bash
# Development launcher (runs from this folder). For normal use install the package with ./install.sh.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p "$HOME/.netscope"
exec python3 main.py 2> >(tee -a "$HOME/.netscope/stderr.log" >&2)
