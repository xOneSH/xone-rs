# XDCx privacy test vectors

`vectors.json` and `curve.json` come from XinFinOrg/XDPoSChain at
`cb1ef79073c05f50b9df75b1e740387b9d72af99` (btcec v2.2.0, decred secp256k1 v4.0.1), via
`gen/main.go`:

```sh
cd gen
go get github.com/XinFinOrg/XDPoSChain@cb1ef79073c05f50b9df75b1e740387b9d72af99
go mod tidy && go build -o gen . && ./gen > ../vectors.json   # also writes curve.json
```

- `vectors.json`: signed ring signatures and proved bulletproofs (m = 1, 2, 4, 8), random byte
  flips, truncations, extensions and targeted edits, each with the result of XDPoSChain's
  `Run` (`ok`) and whether Go panicked (`panic`, a node crash; the port fails the call). Inputs
  are copied into slices with `len == cap`, as the EVM passes them.
- `curve.json`: btcec `ScalarMult` and `Add` results on on-curve, off-curve and raw
  (x >= P, y = P) points, the arithmetic the bulletproof verifier relies on.

The proofs use fresh randomness, so regenerating changes the file but not the verdicts' shape.

`golden.json` holds six input to output, gas and error vectors for the two precompiles, taken
from XDPoSChain and geth-XDC test data (each vector names its `file:line`), with the results of
XDPoSChain `cb1ef790` `core/vm/contracts.go` `RequiredGas` and `Run` (go1.25.7). The two valid
proofs are one recorded output of `TestVerify1` and `TestMRPGeneration`; `bulletproof.json`
deserializes but fails `MRPVerify`.
