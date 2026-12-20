#!/usr/bin/env bash
# Differential EVM fuzzing with goevmlab: xone against geth (MODE=geth, the default), or xone's two
# engines against each other (MODE=evm2, revm vs evm2).
# Usage: conformance/goevmlab/run.sh <xone-binary> [minutes]
# Builds goevmlab and geth's `evm` at the pins below, then runs generic-fuzzer until a mismatch or
# the time limit. xone joins through goevmlab's revme driver (a wrapper maps its arguments to
# `xone evm statetest --state.eth --json`, which prints the EIP-3155 trace, docs/developers/goevmlab.md). Extra clients from the environment:
# NETHTEST, BESU_EVMTOOL, EVMONE, REVME (paths). Exit 0 when the time ran out with no mismatch;
# exit 1 with the failing test and its trace diff under $OUT on a mismatch.
#
# MODE=evm2: two goevmlab VMs, both this xone binary on the block executor, one with revm and one
# with `--exec.backend evm2` (the node default on every network since 6 Dec 2026). xone's evm2 path prints no EIP-3155
# trace, so goevmlab runs with --skiptrace and compares the post-state root of every test. The evm2
# wrapper also fails the test (goevmlab "error running vm") when xone logs a DIVERGENCE (evm2
# rejected a transaction revm ran), and records each test where evm2 handed a transaction to revm
# in $OUT/evm2-on-revm.log, so such a test is never an unrecorded agreement.
# Ethereum rules only (--state.eth): goevmlab generates Istanbul and later, and `xone evm statetest`
# runs XDC rules only up to ConstantinopleFix. COUNT=n: instead of fuzzing for [minutes], generate n
# tests with generic-generator into $OUT/corpus and run each once with runtest (a bounded, kept corpus).
set -euo pipefail
xone=$(realpath "${1:?xone binary}"); minutes=${2:-60}
GOEVMLAB_COMMIT=${GOEVMLAB_COMMIT:-2a17055533214be24d820e069a0c3b1a1a6f146b}
GETH_VERSION=${GETH_VERSION:-v1.17.10}
FORK=${FORK:-Osaka}
MODE=${MODE:-geth}
case "$MODE" in geth | evm2) ;; *) echo "MODE=$MODE: geth or evm2" >&2; exit 2 ;; esac
[ "$MODE" = evm2 ] || [ -z "${COUNT:-}" ] || { echo "COUNT needs MODE=evm2" >&2; exit 2; }
work=${WORK:-$(mktemp -d)}; OUT=${OUT:-$work/out}
mkdir -p "$work/bin" "$OUT"
if [ ! -d "$work/goevmlab" ]; then
  git clone -q https://github.com/holiman/goevmlab "$work/goevmlab"
fi
git -C "$work/goevmlab" checkout -q "$GOEVMLAB_COMMIT"
(cd "$work/goevmlab" && go build -o "$work/bin/" ./cmd/generic-fuzzer ./cmd/generic-generator ./cmd/runtest ./cmd/minimizer ./cmd/tracediff)
if [ "$MODE" = geth ]; then
  [ -x "$work/bin/evm" ] || GOBIN="$work/bin" go install "github.com/ethereum/go-ethereum/cmd/evm@$GETH_VERSION"
  # goevmlab's revme driver runs `statetest --json <file>` (trace) and `statetest --json-outcome <file>`
  # (root only), reads the EIP-3155 lines and the closing {"stateRoot":...} from stderr, and accepts
  # exit 1 for a test with no filled post-state. xone prints both with --json; the wrapper keeps the
  # steps and the root on stderr.
  cat > "$work/bin/xone-evm" <<W
#!/bin/sh
for a; do case "\$a" in statetest|--json|--json-outcome) ;; *) f="\$a" ;; esac; done
# drop geth's per-case summary line ({"output","gasUsed"}), which the revme driver would read as a step
"$xone" evm statetest --state.eth --json "\$f" 2>&1 >/dev/null | grep -v '"gasUsed":' >&2
W
  chmod +x "$work/bin/xone-evm"
  args=(--geth "$work/bin/evm" --revme "$work/bin/xone-evm" --outdir "$OUT")
  [ -n "${NETHTEST:-}" ] && args+=(--nethermind "$NETHTEST")
  [ -n "${BESU_EVMTOOL:-}" ] && args+=(--besu "$BESU_EVMTOOL")
  [ -n "${EVMONE:-}" ] && args+=(--evmone "$EVMONE")
  [ -n "${REVME:-}" ] && args+=(--revme "$REVME")
  echo "goevmlab ${GOEVMLAB_COMMIT:0:12}, geth evm $GETH_VERSION, fork $FORK, $minutes min, out $OUT"
else
  # One wrapper per engine, both behind goevmlab's revme driver (--revme twice: revme-0 is revm,
  # revme-1 is evm2). With --skiptrace the driver runs `statetest --json-outcome <file>` and hashes
  # what it reads on stderr up to the first {"stateRoot":...} line. xone prints the root in its stdout
  # row [{name,pass,fork,stateRoot}]; the wrapper prints only that root on stderr. Exit 1 (no filled
  # post-state, as in every generated test) is accepted by the driver; any other exit is an error,
  # which stops the run. ponytail: one root per file; a generated test holds one case.
  for engine in revm evm2; do
    cat > "$work/bin/xone-$engine" <<W
#!/bin/sh
for a; do case "\$a" in statetest|--json|--json-outcome) ;; *) f="\$a" ;; esac; done
err=\$(mktemp); rc=0
row=\$("$xone" evm statetest --state.eth --exec.block --exec.backend $engine "\$f" 2>"\$err") || rc=\$?
echo "\$f" >> "$OUT/$engine-cases.log"
if [ $engine = evm2 ]; then
  # "exec.backend evm2: <n> transaction(s) on evm2, <m> on revm, ..."
  sed -n 's/^exec.backend evm2: \([0-9]*\) transaction(s) on evm2, \([0-9]*\) on revm.*/\1 \2/p' "\$err" |
    while read -r on2 onr; do [ "\$onr" = 0 ] || echo "\$f: \$on2 on evm2, \$onr on revm" >> "$OUT/evm2-on-revm.log"; done
  if grep -q 'DIVERGENCE' "\$err"; then
    { echo "\$f"; grep 'DIVERGENCE' "\$err"; } >> "$OUT/evm2-divergence.log"
    cat "\$err" >&2; rm -f "\$err"; exit 3
  fi
fi
case "\$rc" in 0|1) ;; *) cat "\$err" >&2; rm -f "\$err"; exit "\$rc" ;; esac
rm -f "\$err"
root=\$(printf '%s' "\$row" | grep -o '"stateRoot":"0x[0-9a-f]*"' | head -1)
[ -n "\$root" ] || { echo "xone-$engine: no stateRoot for \$f: \$row" >&2; exit 4; }
echo "{\$root}" >&2
W
    chmod +x "$work/bin/xone-$engine"
  done
  args=(--revme "$work/bin/xone-revm" --revme "$work/bin/xone-evm2" --skiptrace --outdir "$OUT")
  : > "$OUT/revm-cases.log"; : > "$OUT/evm2-cases.log"; : > "$OUT/evm2-on-revm.log"
  echo "goevmlab ${GOEVMLAB_COMMIT:0:12}, xone revm vs evm2 (state root), fork $FORK, out $OUT"
fi
set +e
cd "$work"
if [ -n "${COUNT:-}" ]; then
  mkdir -p "$OUT/corpus"
  "$work/bin/generic-generator" --count "$COUNT" --fork "$FORK" --outdir "$OUT/corpus" >"$OUT/generator.log" 2>&1 ||
    { echo "goevmlab: generic-generator failed, see $OUT/generator.log" >&2; exit 1; }
  echo "corpus: $(find "$OUT/corpus" -name '*.json' | wc -l | tr -d ' ') tests in $OUT/corpus"
  "$work/bin/runtest" "${args[@]}" "$OUT/corpus/*.json" 2>&1 | tee "$OUT/fuzzer.log"
  rc=${PIPESTATUS[0]}
else
  timeout --signal=INT "${minutes}m" "$work/bin/generic-fuzzer" "${args[@]}" --fork "$FORK" 2>&1 | tee "$OUT/fuzzer.log"
  rc=${PIPESTATUS[0]}
fi
set -e
if [ "$MODE" = evm2 ]; then
  echo "evm2 mode: revm ran $(wc -l <"$OUT/revm-cases.log" | tr -d ' ') test(s), evm2 ran $(wc -l <"$OUT/evm2-cases.log" | tr -d ' '); $(wc -l <"$OUT/evm2-on-revm.log" | tr -d ' ') test(s) had a transaction evm2 handed to revm ($OUT/evm2-on-revm.log)"
fi
if [ -n "${COUNT:-}" ]; then scope="$COUNT generated tests"; else scope="$minutes min"; fi
# timeout exits 124 when the limit ended a clean run
# the time limit interrupts the VMs in flight: those "signal: interrupt" errors are not findings
if { [ "$rc" = 124 ] || [ "$rc" = 0 ]; } && ! grep -Ei 'consensus (error|flaw|issue)|error running vm' "$OUT/fuzzer.log" | grep -vq 'signal: interrupt'; then
  echo "goevmlab: no mismatch in $scope"; exit 0
fi
echo "goevmlab: mismatch (exit $rc); tests and traces are in $OUT" >&2
exit 1
