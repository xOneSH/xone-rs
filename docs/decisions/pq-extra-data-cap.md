# Decision record: PQ extra-data cap before pqConsensusBlock

Date: 12 Dec 2026. Status: closed with a deferral.

## Decision

Close the issue with a deferral. The devnet part is done. The fork-row PQ cap is at least 200 KiB. A 25-masternode devnet accepted 57,465 B hybrid extras. The 21-signer and 108-signer limit tests pass, and an over-cap extra is refused before decode. A height-gated lab model and tests exist. One narrow item is left: refuse a 20 KiB + 1 extra before pqConsensusBlock on a chain that has classical pre-history. `pq_limits::active` is keyed by chain, not by height, so it cannot do this today. We defer it. Before any public chain gets a PQ height, wire height-gated activation into `decode_extra`.

## Why

- Owner rule: work an issue only if it adds value, else close with a reason. The left-over item only matters when a chain sets pqConsensusBlock on top of classical history.
- Mainnet is on HOLD. Apothem is embargoed until 16 Dec 2026 00:05 IST. The B0 lab chains start fresh, so they have no classical pre-history.
- A private devnet run is not evidence for a public chain, so this record does not claim it is.
- Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. This limit is an XDPoS header rule with no Ethereum counterpart, so Ethereum mode is not touched.
- XDPoS PQ stays as two lab profiles (leanXMSS and ML-DSA-65) with no default. The decision record for the PQ scope and the active A0/B0 scope hold this line.
- Upstream status: no upstream client sets an XDPoS extra-data cap. The pinned Hegota devnet-0 scope in the conformance docs has no item that changes this decision.

## What would reopen it

- A public chain (Apothem or mainnet) gets a pqConsensusBlock.
- An owner decision lifts the Mainnet HOLD or the Apothem embargo for PQ work.
- A lab chain is started with classical pre-history and a PQ height.

## Links

- Code: `pq_limits::active` in `crates/xone-primitives/src/lib.rs`; `decode_extra`.
- Tests: `crates/xone-primitives/tests/pq_limits_profile.rs`, `crates/xone-consensus/tests/v2_header_hybrid_cap.rs`.
- Pinned upstream pin for the Hegota scope: `docs/pq-ethereum/`.
