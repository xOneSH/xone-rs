# XDC eth protocol versions

What xOne offers and accepts on the `eth` capability (source: `crates/xone-net/src/eth/mod.rs`,
`default_versions`; pinned by the test `default_eth_caps_and_xdpos_main_fallback_to_100` in
`crates/xone-net/src/rlpx.rs`).

| Version | Offered | Framing | Notes |
| --- | --- | --- | --- |
| 101 | yes | request id | XDC; preferred between xOne nodes and with geth-XDC builds that offer it |
| 100 | yes | bare | XDC legacy; shared status and code space with 101 |
| 72 to 66 | yes | request id | public Ethereum, for Hive testers |
| 164, 165, 166 | no | not implemented | XDPoSChain `main` only |

The shared version is the highest one both sides list (`shared_eth`).

## Decision

XDPoSChain `main` lists `XDC166, XDC165, XDC164, XDC100` in `eth/protocols/eth/protocol.go` (added
by the XDC166 and merge-to-main pull requests, merged 28 November 2026; no tagged release carries it
yet). It does not list 101. An xOne node therefore peers with it on **eth/100**. Request-id framing
(166) is not used on that link.

Decision: rely on eth/100. Add 164 to 166 only if XDPoSChain announces that 100 is dropped. No drop
date is stated in the XDPoSChain issues that were read for this note; this is unconfirmed.

## Live check (2026-12-01)

On Apothem, 19 XDPoSChain peers offering eth/100, eth/164 and eth/165 negotiated eth/100 with an
xOneRS follower (`admin_peers` over IPC); xOne-family peers negotiated eth/101. A geth-XDC archive on
the same network saw peers offering the `main` list (eth/164 to eth/166) settle on eth/100 too. Details: conformance/vectors/net/xdpos-main/README.md.

## Not yet done

- Nothing for this note: the wire vectors are imported (conformance/vectors/net/xdpos-main).
