#!/usr/bin/env bash
# Before and after measurement of a running xone node, one command (#259, #200).
#
#   ops/bench/measure-node.sh <datadir> <rpc-url> <minutes> [--pid PID] [--log FILE] [--out DIR] [--samples N] [--with-host]
#
# PID (or XONE_PID) is the exact pid of the node, for I/O and memory; LOG (or XONE_LOG) is its log file,
# started with `--debug.logslowblock 0` so each imported block has a `Slow block` line. Read-only: it
# sends read RPC calls and reads /proc/<pid>/io, /proc/<pid>/status and the datadir. Output: one JSON and
# one markdown file in --out (default ./measure-out); the host name is left out unless --with-host. See docs/ops/measure.md.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ "$#" -ge 3 ] || { sed -n '2,9p' "${BASH_SOURCE[0]}" >&2; exit 2; }
exec python3 -I "$here/measure_node.py" "$@"
