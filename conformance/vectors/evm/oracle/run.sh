#!/bin/sh
# Regenerates conformance/vectors/evm/*.json from the geth-XDC oracle. Nothing is edited by hand.
# GETH_SRC: checkout of XDCIndia/go-ethereum at the commit in conformance/PIN.
#
# Provenance of what the files hold:
#   geth-XDC commit   conformance/PIN (6fc8e8c2088b7f18264f5663036669d04fa7becf when qnet was added),
#                     used unpatched.
#   mainnet, apothem, devnet, devnet551   geth's own params.
#   net2040           the config of crates/xone-chainspec/genesis/net2040.json.
#   qnet (chain 5051) the "config" of crates/xone-chainspec/genesis/qnet.json with its fork rows
#                     replaced by the "blocks" table of crates/xone-chainspec/genesis/qnet-forks.json
#                     (the fork table xOneRS loads for QNet; sha256
#                     10e3b44d32cac481a4eeff98b3cd4bba9104b89919f33177754bbb3cae3cb3e2 when the
#                     rows were generated), read as a genesis ChainConfig. Besides the fork
#                     heights geth knows, qnet is sampled at the genesis "pqBlock" (1801) and its
#                     neighbours, which geth has no row for.
#                     Classical precompiles only: geth has no 0x0113 or 0x0115, so the oracle has
#                     no rows for them (xone-evm tests assert them from literals).
# Rerun after any change to PIN or to one of those files; `git diff` must then be empty.
set -eu
: "${GETH_SRC:?set GETH_SRC to the geth-XDC checkout}"
here=$(cd "$(dirname "$0")" && pwd)
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
printf 'go 1.25.0\n\nuse (\n\t%s\n\t%s\n)\n' "$here" "$GETH_SRC" > "$w/go.work"
export GOWORK="$w/go.work" GOTOOLCHAIN=local GOFLAGS=
cd "$here"
pin=$(tr -d '[:space:]' < ../../../PIN)
go run . precompiles "$pin" > ../precompiles.json
go run . rules "$pin" > ../rules.json
go run . touch "$pin" > ../static_call_touch.json
