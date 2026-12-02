# XDPoSChain `main` wire inputs (XDC164-166, XDC100)

Wire inputs taken from the XDPoSChain `main` branch. Checked by `crates/xone-net/tests/xdpos_main_vectors.rs`.

## Source and licence

XinFinOrg/XDPoSChain (LGPL-3.0) `cmd/devp2p/internal/ethtest/`, pull requests:

| PR | merge commit | files used |
|----|--------------|------------|
| 3043 | da0d0bfa5c4d636288fc7f05e375513438a6ef56 | `xdc166_suite.go`, `xdc166_suite_test.go` (`TestXdc166RequestPacketsMatchWireDialect`, `TestXdc166ResponsesDecodeWireDialect`) |
| 3046 | 94e5265a04468bfe1c954ddd12ecf044bf6d5363 | `announce_suite.go`, `transaction_suite.go` |
| 3074 | 9364ab6d3df6fb32eef01d5673f3a13b0f54290f | `announce_suite.go` (`NewBlockHashesPacket`), `*_frames_test.go` |

Those files are Go test code that builds packets at run time; they hold no byte vectors. No code was
copied. The bytes here are re-derived by hand from the documented inputs (a short Python RLP
encoder written for this import, independent of xone-net). Only the inputs are reused: hash
`0x1234`; `GetBlockHeaders` id 3, amount 2, skip 1; `GetBlockBodies` id 55; `GetPooledTransactions`
id 99; empty `BlockBodies` id 8; `NewBlockHashes` one entry, number 1.

## Covered (round-trip equal)

Request-id (XDC166 frame = xOne eth/101 frame) and bare (XDC100 = eth/100 frame) forms of
`GetBlockHeaders`, `GetBlockBodies`, `GetPooledTransactions`, empty `BlockBodies`; bare
`NewBlockHashes`.

## Skipped

- `GetNodeData`, `NodeData` (166 ids 77 and 0): xOne keeps them as opaque frames, no typed message.
- `GetReceipts`, `Receipts` (166 id 88): 166 uses the eth/66 shape `[id, [hashes]]`; xOne eth/101 uses
  the eth/70 shape with `first_index`. Not equal; only matters if XDC166 is added.
- `BlockHeaders` (id 7, Go zero-value header): the bytes depend on Go field defaults, not derivable
  from the documented inputs.
- `NewBlock` (TD 1) and the status handshake of XDC164-166: need a full block or a live chain.
- Transaction and announce suite behaviours (live-peer tests, no static bytes).

## Live check (2026-12-01)

An xOneRS Apothem follower read over IPC `admin_peers`: 19 XDPoSChain peers
advertising eth/100, eth/164 and eth/165 all negotiated eth/100; xOne-family peers negotiated
eth/101. On the same network a geth-XDC 1.17.10-xdc.27 archive saw XDPoSChain peers advertising
eth/100 and eth/164 to eth/166 (the `main` list) and also settled on eth/100. The fallback works in the
field; eth/164 to eth/166 stay unimplemented while XDPoSChain keeps offering eth/100.
