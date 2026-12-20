#!/usr/bin/env bash
# select a coverage-minimal set of real-history blocks for xone-evm, xone-executor and
# xone-consensus, and report the regions no block runs.
#
# Builds crates/xone-node/tests/coverage_blocks.rs with region coverage in those three crates only
# (ci/coverage-rustc.sh), imports the committed replay vectors block by block, and writes:
#   $OUT/blocks.json  the selected blocks, the block and pattern counts, the regions run
#   $OUT/report.txt   llvm-cov report of the three crates over the whole range
#   $OUT/uncovered.txt  file:line of each function of the three crates that no block enters
# OUT defaults to conformance/coverage-data. Needs the llvm-tools component.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${OUT:-conformance/coverage-data}
TC=${RUSTUP_TOOLCHAIN:-$(rustc --version | awk '{print $2}')}
BIN=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | awk '/^host/{print $2}')/bin
[ -x "$BIN/llvm-cov" ] || { echo "coverage-select: rustup component add llvm-tools --toolchain $TC" >&2; exit 2; }
export CARGO_TARGET_DIR=${COV_TARGET_DIR:-${CARGO_TARGET_DIR:-target}-cov}
export RUSTC_WRAPPER=$PWD/ci/coverage-rustc.sh
prof=$(mktemp -d)
trap 'rm -rf "$prof"' EXIT
exe=$(cargo test --release -p xone-node --test coverage_blocks --no-run --message-format=json 2>/dev/null \
  | python3 -c 'import json,sys
for l in sys.stdin:
    m=json.loads(l)
    if m.get("reason")=="compiler-artifact" and m["target"]["name"]=="coverage_blocks" and m.get("executable"): print(m["executable"])')
[ -n "$exe" ] || { echo "coverage-select: build failed" >&2; cargo test --release -p xone-node --test coverage_blocks --no-run; exit 1; }
mkdir -p "$OUT"
LLVM_PROFILE_FILE="$prof/run.profraw" XONE_COVERAGE_OUT="$OUT" "$exe" coverage_minimal_block_set --exact --nocapture
"$BIN/llvm-profdata" merge -sparse "$prof/run.profraw" -o "$prof/run.profdata"
keep='crates/xone-(evm|executor|consensus)/src/'
ignore="^(.*/)?(\.cargo|rustc|library|vendor|bin|tests)/|crates/xone-(node|state|sync|net|rpc|primitives|chainspec|db|builder|txpool|trie|store)/"
"$BIN/llvm-cov" report "$exe" -instr-profile="$prof/run.profdata" -ignore-filename-regex="$ignore" \
  | sed "s|$PWD/||" > "$OUT/report.txt"
"$BIN/llvm-cov" export "$exe" -instr-profile="$prof/run.profdata" -ignore-filename-regex="$ignore" -summary-only=false \
  | python3 -c '
import json,sys,re
d=json.load(sys.stdin)
keep=re.compile(sys.argv[1]); root=sys.argv[2]+"/"
run,never=set(),set()
for f in d["data"][0]["functions"]:
    fs=[x for x in f["filenames"] if keep.search(x)]
    if not fs or not f["regions"]: continue
    at=(fs[0].replace(root,""), f["regions"][0][0])
    (run if f["count"] else never).add(at)
for file,line in sorted(never-run): print("%s:%d" % (file,line))
' "$keep" "$PWD" > "$OUT/uncovered.txt"
tail -1 "$OUT/report.txt"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("coverage-select: %d blocks, %d patterns, %d selected" % (d["blocks"], d["patterns"], len(d["selected"])))' "$OUT/blocks.json"
