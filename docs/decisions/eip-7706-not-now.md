# Decision record: EIP-7706 is "not now"

Date: 13 Dec 2026

## Decision

Separate gas type for calldata (with EIP-7999, unified multidimensional fee market) (EIP-7706) is recorded as "not now". Ethereum mode does not adopt it. `docs/spec/eip-status.md` has one row for it (no fork, not now).

## Why

- Owner rule: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. A Draft or stalled EIP that no fork schedules is not adopted.
- Upstream status: EIP-7706 is Stagnant and EIP-7999 is Draft. Neither is in the EIP-7773 or EIP-8081 lists. The repricings that Glamsterdam does schedule (for example EIP-7976, EIP-7981, EIP-8037, EIP-8038) are covered in their own rows. Read on `ethereum/EIPs` `master` at commit `c589aaac4f1efe01237401e7e0be517eda256ce3`, files `EIPS/eip-7773.md`, `EIPS/eip-8081.md` and `EIPS/eip-7706.md`.

## What would reopen it

A fork that schedules EIP-7706, or its inclusion in a pinned devnet scope. Then the owning maintainer opens a new issue.

## Links

- Status table: `docs/spec/eip-status.md`
