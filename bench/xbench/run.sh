#!/usr/bin/env bash
# One-command reproduce of the xbench numbers on a Linux x86_64 host (#3027):
#   bash bench/xbench/run.sh --xone target/release/xone [--trials 5] [--idle 30]
# Downloads the clients.toml pins into a temp dir, checks both sha256 values, runs
# xbench.py local, prints the medians, writes the raw JSON and deletes the binaries.
set -euo pipefail
[ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ] || { echo "xbench: Linux x86_64 only" >&2; exit 2; }
command -v python3 >/dev/null || { echo "xbench: needs python3 (3.11+)" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
exec python3 "$here/nightly.py" reproduce "$@"
