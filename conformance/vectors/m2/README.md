# V1 checkpoint M2 vectors

`vectors.json` is written by `gen/main.go`, run from the root of a geth-XDC checkout
(`go run <xOne>/conformance/vectors/m2/gen/main.go > vectors.json`; last run on geth-XDC
`cd5873b2b`). It calls the geth-XDC `contracts` package itself, no code is copied: the functions `Decrypt`, `DecryptRandomizeFromSecretsAndOpening`,
`GenM2FromRandomize` and `BuildValidatorFromM2` with Go's own `math/rand` and `crypto/aes`. Each
case is the 0x90 secrets and opening of every masternode, the value geth decrypts, and the
`validators` bytes geth builds. Secrets include junk, non-numbers, right padding and corrupt base64.

Read by `crates/xone-consensus/tests/m2_vectors.rs`.
