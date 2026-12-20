# Decision record: EIP-7807 is "not now"

Date: 13 Dec 2026

## Decision

SSZ execution blocks (EIP-7807) is recorded as "not now". Ethereum mode does not adopt it. `docs/spec/eip-status.md` has one row for it (no fork, not now).

## Why

- Owner rule: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. A Draft or stalled EIP that no fork schedules is not adopted.
- Upstream status: EIP-7807 is Draft and is listed as Declined for Inclusion in EIP-8081 (Hegota). Read on `ethereum/EIPs` `master` at commit `c589aaac4f1efe01237401e7e0be517eda256ce3`, files `EIPS/eip-7773.md`, `EIPS/eip-8081.md` and `EIPS/eip-7807.md`.

## What would reopen it

A fork that schedules EIP-7807, or its inclusion in a pinned devnet scope. Then the owning maintainer opens a new issue.

## Links

- Status table: `docs/spec/eip-status.md`
