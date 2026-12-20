#!/usr/bin/env bash
# The two dependency receipts for the post-quantum signature profile crate, on one commit.
#   1. release: the lab git sources in Cargo.lock; for each build of xone, the normal+build dependency tree
#      with its digest (workspace paths stripped, so it is the same from any checkout) and every crate of the
#      lab source in it. Release artifacts (ci/release.sh, docs/ops/release.md), on the host and on each
#      release target (XONE_TARGETS, default x86_64 and aarch64 musl): the default build
#      (xone-<v>-linux-<arch>-musl, xone-rs-v<v>-linux-<arch>) and the -pq build with
#      --features pq-devnet,rlpx-pq (xone-rs-v<v>-linux-<arch>-pq). Feature checks on the host, not
#      release artifacts: jemalloc-only, rlpx-pq alone, pq-devnet alone. Then whether a locked, offline
#      resolution of the release tree needs the lab git checkout (CARGO_HOME with the crates.io cache and
#      no git cache).
#   2. lab: the crates of the lab source that the pq-profiles-lab feature resolves (xone-pq-profile and
#      xone-node with the feature): only lean_xmss and its keccak256, no leanVM prover or aggregation crate.
# Exit 1 when the tree is dirty (PQ_RECEIPTS_ALLOW_DIRTY=1 records it instead), a release tree reaches the
# lab source, or the lab feature resolves no lab crate or another lab crate; non-zero on any tool error.
# The offline resolution result is recorded, not enforced.
#   ci/pq-profile-dep-receipts.sh [OUT_DIR]     (default target/pq-receipts; BASE=<rev> adds the
#                                                lockfile package diff against that revision)
set -euo pipefail
cd "$(dirname "$0")/.."
# Dirty state of the commit, read before anything is written.
dirty=$([ -z "$(git status --porcelain)" ] && echo no || echo yes)
if [ "$dirty" = yes ] && [ "${PQ_RECEIPTS_ALLOW_DIRTY:-0}" != 1 ]; then
  echo "pq-profile-dep-receipts: FAIL: dirty tree (commit or stash first, or set PQ_RECEIPTS_ALLOW_DIRTY=1)" >&2
  git status --porcelain >&2
  exit 1
fi
out=${1:-target/pq-receipts}
mkdir -p "$out"
# leanEthereum/leanVM, and the fork that carries the 160-bit pin's parallel key build (crates/xone-pq-profile/Cargo.toml)
lab_src='(leanEthereum|AnilChinchawaleXDC)/leanVM'
lab_allowed='^(lean_xmss|keccak256) v'
targets=${XONE_TARGETS:-x86_64-unknown-linux-musl aarch64-unknown-linux-musl}
fail=0
home=
trap '[ -z "$home" ] || rm -rf "$home"' EXIT

header() {
  echo "commit	$(git rev-parse HEAD)"
  echo "dirty	$dirty"
  echo "rustc	$(rustc -V)"
  echo "cargo	$(cargo -V)"
  echo "Cargo.lock sha256	$(sha256sum Cargo.lock | cut -d' ' -f1)"
}

# cargo tree --prefix none, one line per crate, with the " (/abs/path)" of path crates removed
deptree() {
  cargo tree --locked --prefix none "$@" | sed -E 's# \(/[^)]*\)##' | sort -u
}

# name version source of every [[package]] in a lockfile read from stdin
packages() {
  awk '/^\[\[package\]\]/ { if (n) print n, v, s; n = v = s = "" }
       /^name = / { n = $3 } /^version = / { v = $3 } /^source = / { s = $3 }
       END { if (n) print n, v, s }' | tr -d '"' | sort
}

{
  echo "# Release dependency receipt"
  header
  echo
  echo "## Lab git sources in Cargo.lock"
  packages < Cargo.lock | grep -E "$lab_src" || echo "(none)"
  if [ -n "${BASE:-}" ]; then
    echo
    echo "## Cargo.lock packages changed since $BASE ($(git rev-parse "$BASE"))"
    diff <(git show "$BASE:Cargo.lock" | packages) <(packages < Cargo.lock) | grep '^[<>]' || echo "(no package added, removed or moved)"
  fi
  variants=()
  for t in host $targets; do
    tf=; [ "$t" = host ] || tf="--target $t"
    variants+=("default release, $t:$tf" "-pq release, $t:--features pq-devnet,rlpx-pq${tf:+ $tf}")
  done
  variants+=("jemalloc-only feature check (not a release artifact), host:--no-default-features --features jemalloc"
             "rlpx-pq alone feature check (not a release artifact), host:--features rlpx-pq"
             "pq-devnet alone feature check (not a release artifact), host:--features pq-devnet")
  for variant in "${variants[@]}"; do
    name=${variant%%:*}; flags=${variant#*:}
    # shellcheck disable=SC2086 # flags is a word list
    t=$(deptree -p xone -e normal,build $flags)
    hits=$(grep -E "$lab_src|^xone-pq-profile v" <<<"$t" || true)
    echo
    echo "## xone, $name: cargo tree --locked -p xone -e normal,build${flags:+ $flags}"
    echo "crates	$(wc -l <<<"$t")"
    echo "tree sha256	$(sha256sum <<<"$t" | cut -d' ' -f1)"
    if [ -n "$hits" ]; then echo "FAIL: lab crates in this tree:"; echo "$hits"; fail=1; else echo "lab crates	0"; fi
  done
  echo
  echo "## Locked offline resolution of the release tree without the git cache"
  home=$(mktemp -d)
  ln -s "${CARGO_HOME:-$HOME/.cargo}/registry" "$home/registry"
  if res=$(CARGO_HOME=$home cargo tree --locked --offline -p xone -e normal,build --prefix none 2>&1); then
    echo "result	resolves ($(wc -l <<<"$res") lines): a release resolution does not need the lab git checkout"
  else
    echo "result	fails: a locked release resolution needs a git checkout that is not cached"
    grep -m3 -E 'error|failed|leanVM' <<<"$res" | sed "s#$PWD#.#g; s/^/	/" || true
  fi
} > "$out/release-deps.txt"

{
  echo "# Lab dependency receipt"
  header
  for variant in "xone-pq-profile:-p xone-pq-profile" "xone-node with pq-profiles-lab:-p xone-node --features pq-profiles-lab"; do
    name=${variant%%:*}; flags=${variant#*:}
    # shellcheck disable=SC2086 # flags is a word list
    lab=$(deptree -e normal,build $flags | grep -E "$lab_src" || true)
    other=$(grep -vE "$lab_allowed" <<<"$lab" | grep . || true)
    echo
    echo "## $name: crates of the lab source (cargo tree --locked -e normal,build $flags)"
    echo "${lab:-(none)}"
    if [ -z "$lab" ]; then echo "FAIL: the lab feature resolves no lab crate"; fail=1
    elif [ -n "$other" ]; then echo "FAIL: a lab crate other than lean_xmss and keccak256:"; echo "$other"; fail=1
    else echo "only lean_xmss and keccak256: no prover or aggregation crate"; fi
  done
} > "$out/lab-deps.txt"

cat "$out/release-deps.txt" "$out/lab-deps.txt"
echo
echo "receipts in $out"
[ "$fail" -eq 0 ] || { echo "pq-profile-dep-receipts: FAIL"; exit 1; }
echo "pq-profile-dep-receipts: PASS"
