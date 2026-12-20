# Decision record: EOFv1 is "not now" and inactive

Date: 12 Dec 2026

## Decision

EOFv1 (EVM Object Format, EIP-7692) is recorded as "not now". It is inactive on all built-in networks. Ethereum mode does not adopt it. We do not pull in the EEST v4.3.0 EOF fixtures. `docs/spec/eip-status.md` now has one row for it (EIP 7692, Stagnant, no fork, not now, owner EVM maintainer).

## Why

- Owner rule: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. A Draft or stalled EIP outside a scheduled fork or the pinned Hegota devnet-0 scope is not adopted.
- Upstream status: EIP-7692 is Stagnant ([EIP-7692](https://eips.ethereum.org/EIPS/eip-7692)). It was dropped from Fusaka ([EIP-7607](https://eips.ethereum.org/EIPS/eip-7607)). No scheduled fork and no Hegota devnet-0 item includes it.
- The fixtures in the repo pin (`conformance/eest/PIN`, `tests@v21.0.3`) hold no EOF row, so nothing here tests it.

## What would reopen it

A fork that schedules EIP-7692 (or its successor), or its inclusion in a pinned devnet scope. Then the EVM maintainer opens a new issue, and EOF fixtures are pinned in that issue.

## Links

- Status table: `docs/spec/eip-status.md`
