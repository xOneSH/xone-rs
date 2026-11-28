#!/usr/bin/env bash
# Qualification of the exact packaged bytes (issue #62). Usage:
#
#   ci/qualify-artifact.sh qualify <ledger> <tarball>...   test, then record the digest
#   ci/qualify-artifact.sh publish <ledger> <file>...      refuse a file whose digest was not qualified
#
# `qualify` unpacks each xone-<version>-linux-<arch>-musl.tar.gz, runs the packaged `xone version`
# from the unpacked bytes and requires the build stamp (`xone/v...`; `xOneRS/v...` before v0.3.0), a static ELF for the
# named arch, and a matching `<tarball>.sha256` when one exists. It then appends
# `<sha256>  <file>  <stamp>` to the ledger. `publish` fails for any file whose sha256 is not in
# the ledger, so a rebuild between qualification and publication cannot go out untested.
# Not done here (issue #62): the signing/recovery/precompile corpus per backend row, the failure
# injection, the container digest. The qualification run for one row is only a start.
set -euo pipefail
mode=${1:?usage: qualify|publish <ledger> <file>...}; ledger=${2:?ledger}; shift 2
[ $# -gt 0 ] || { echo "qualify-artifact: no file" >&2; exit 1; }
fail() { echo "qualify-artifact: FAIL: $*" >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

# run_corpus <binary> <corpus dir>: prints the number of cases; fails on the first difference.
run_corpus() {
  local bin=$1 dir=$2 n=0 d fork cid out
  for d in "$dir"/*/; do
    [ -f "$d/args.json" ] || continue
    fork=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["fork"])' "$d/args.json")
    cid=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["chainid"])' "$d/args.json")
    out=$(mktemp -d "$tmp/case.XXXXXX")
    "$bin" evm t8n --input.alloc "$d/alloc.json" --input.env "$d/env.json" --input.txs "$d/txs.rlp" \
      --state.fork "$fork" --state.chainid "$cid" --output.basedir "$out" \
      --output.result result.json --output.alloc alloc.json >/dev/null 2>&1 || fail "corpus case $d did not run"
    cmp -s "$out/result.json" "$d/exp-result.json" || fail "corpus case $d: result differs from the pinned geth"
    cmp -s "$out/alloc.json" "$d/exp-alloc.json" || fail "corpus case $d: post alloc differs from the pinned geth"
    n=$((n + 1))
  done
  [ "$n" -gt 0 ] || fail "no corpus case in $dir"
  echo "$n"
}

case $mode in
qualify)
  for tgz in "$@"; do
    [ -f "$tgz" ] || fail "$tgz is not a file"
    base=$(basename "$tgz" .tar.gz)
    arch=${base#*-linux-}; arch=${arch%-musl}
    sum=$(sha256sum "$tgz" | cut -d' ' -f1)
    if [ -f "$tgz.sha256" ]; then
      [ "$(cut -d' ' -f1 "$tgz.sha256")" = "$sum" ] || fail "$tgz: sha256 differs from $tgz.sha256"
    fi
    d=$tmp/$base; mkdir -p "$d"
    tar -xzf "$tgz" -C "$d"
    bin=$d/$base/xone
    [ -x "$bin" ] || fail "$tgz: no executable $base/xone"
    case $arch in
      x86_64) want='x86-64' ;; aarch64) want='aarch64|ARM aarch64' ;; *) fail "$tgz: unknown arch $arch" ;;
    esac
    file -b "$bin" | grep -qE "^ELF .*($want)" || fail "$tgz: binary is not an ELF for $arch: $(file -b "$bin")"
    if [ "$arch" = "$(uname -m)" ]; then
      stamp=$("$bin" version 2>&1) || fail "$tgz: 'xone version' failed: $stamp"
      case $stamp in
        # GAP-1289: xone/v from v0.3.0; xOneRS/v accepted for older artifacts until v0.4.0
        xone/v*|xOneRS/v*) ;;
        *) fail "$tgz: no build stamp in: $stamp" ;;
      esac
      stamp=${stamp%%$'\n'*}
      if [ -n "${XONE_CORPUS:-}" ]; then
        stamp="$stamp corpus=$(run_corpus "$bin" "$XONE_CORPUS")"
      fi
    else
      # ponytail: a foreign arch is not run here; run it on a runner of that arch and append its line.
      stamp=$(strings -a "$bin" | grep -m1 -E '^(xone|xOneRS)/v') || fail "$tgz: no build stamp in the binary"
    fi
    printf '%s  %s  %s\n' "$sum" "$(basename "$tgz")" "$stamp" >> "$ledger"
    echo "qualified $(basename "$tgz") $sum"
  done ;;
publish)
  [ -f "$ledger" ] || fail "no ledger $ledger"
  for f in "$@"; do
    sum=$(sha256sum "$f" | cut -d' ' -f1)
    grep -q "^$sum  " "$ledger" || fail "$f: sha256 $sum was not qualified"
    echo "publishable $(basename "$f") $sum"
  done ;;
*) fail "mode must be qualify or publish" ;;
esac
