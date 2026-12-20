#!/usr/bin/env bash
# Cross-client run of the shared signature differential.
# Checkouts come from the environment or from the flags of differential.py.
# This script does not clone, fetch, or open a socket. A client with no checkout fails the run.
# A --receipt on the command line is the file this script checks and leaves in place.
# With no --receipt, the script uses its own file and removes that file on exit.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
receipt=
caller=0
args=()
while [ $# -gt 0 ]; do
  case $1 in
    --receipt)
      if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
        echo "nightly: --receipt needs a path" >&2
        exit 2
      fi
      case $2 in
        --*)
          echo "nightly: --receipt needs a path" >&2
          exit 2
          ;;
      esac
      receipt=$2
      caller=1
      shift 2
      ;;
    --receipt=*)
      receipt=${1#--receipt=}
      if [ -z "$receipt" ]; then
        echo "nightly: --receipt needs a path" >&2
        exit 2
      fi
      caller=1
      shift
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done
if [ "$caller" -eq 0 ]; then
  receipt=$(mktemp)
  trap 'rm -f "$receipt"' EXIT
fi
set +e
python3 "$here/differential.py" --receipt "$receipt" "${args[@]}"
code=$?
set -e
if [ -f "$receipt" ] && grep -q $'^absent\t' "$receipt"; then
  echo "nightly: a client is absent" >&2
  exit 1
fi
exit "$code"
