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

## Not yet done

- Live check: an xOne node peering with an XDPoSChain `main` node on Apothem, with the version shown
  in `admin_peers` (expected 100). Needs a `main` build and a running host; not run from tests.
- Import of the XDPoSChain wire conformance vectors (three XDPoSChain wire-test pull requests). They are not
  vendored in this repository, and tests must not fetch them. Add them as a fixture file with
  source and license once a local copy exists.
