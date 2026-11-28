# geth-XDC `common/sort.Slice` vectors

`vectors.json` is written by `gen/main.go`, run from the root of a geth-XDC checkout
(`go run <xOne>/conformance/vectors/gosort/gen/main.go > vectors.json`; last run on geth-XDC
`cd5873b2b`). It calls geth-XDC's `common/sort.Slice` itself, no code is copied. Each case is
a list of keys and the order of input indices that the geth sort leaves; equal keys make that
order depend on every comparison and swap. Read by `v1::gosort` tests.
