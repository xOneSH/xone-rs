#!/usr/bin/env bash
# Differential EVM fuzzing of xone against geth (and any other client given) with goevmlab (#2666).
# Usage: conformance/goevmlab/run.sh <xone-binary> [minutes]
# Builds goevmlab and geth's `evm` at the pins below, then runs generic-fuzzer until a mismatch or
# the time limit. xone joins through goevmlab's revme driver (a wrapper maps its arguments to
# `xone evm statetest --state.eth --json`, which prints the EIP-3155 trace, docs/developers/goevmlab.md). Extra clients from the environment:
# NETHTEST, BESU_EVMTOOL, EVMONE, REVME (paths). Exit 0 when the time ran out with no mismatch;
# exit 1 with the failing test and its trace diff under $OUT on a mismatch.
set -euo pipefail
xone=$(realpath "${1:?xone binary}"); minutes=${2:-60}
GOEVMLAB_COMMIT=${GOEVMLAB_COMMIT:-2a17055533214be24d820e069a0c3b1a1a6f146b}
GETH_VERSION=${GETH_VERSION:-v1.17.10}
FORK=${FORK:-Osaka}
work=${WORK:-$(mktemp -d)}; OUT=${OUT:-$work/out}
mkdir -p "$work/bin" "$OUT"
if [ ! -d "$work/goevmlab" ]; then
  git clone -q https://github.com/holiman/goevmlab "$work/goevmlab"
fi
git -C "$work/goevmlab" checkout -q "$GOEVMLAB_COMMIT"
(cd "$work/goevmlab" && go build -o "$work/bin/" ./cmd/generic-fuzzer ./cmd/minimizer ./cmd/tracediff)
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
args=(--geth "$work/bin/evm" --revme "$work/bin/xone-evm" --fork "$FORK" --outdir "$OUT")
[ -n "${NETHTEST:-}" ] && args+=(--nethermind "$NETHTEST")
[ -n "${BESU_EVMTOOL:-}" ] && args+=(--besu "$BESU_EVMTOOL")
[ -n "${EVMONE:-}" ] && args+=(--evmone "$EVMONE")
[ -n "${REVME:-}" ] && args+=(--revme "$REVME")
echo "goevmlab ${GOEVMLAB_COMMIT:0:12}, geth evm $GETH_VERSION, fork $FORK, $minutes min, out $OUT"
set +e
cd "$work"
timeout --signal=INT "${minutes}m" "$work/bin/generic-fuzzer" "${args[@]}" 2>&1 | tee "$OUT/fuzzer.log"
rc=${PIPESTATUS[0]}
set -e
# timeout exits 124 when the limit ended a clean run
# the time limit interrupts the VMs in flight: those "signal: interrupt" errors are not findings
if { [ "$rc" = 124 ] || [ "$rc" = 0 ]; } && ! grep -Ei 'consensus (error|flaw|issue)|error running vm' "$OUT/fuzzer.log" | grep -vq 'signal: interrupt'; then
  echo "goevmlab: no mismatch in $minutes min"; exit 0
fi
echo "goevmlab: mismatch (exit $rc); tests and traces are in $OUT" >&2
exit 1
