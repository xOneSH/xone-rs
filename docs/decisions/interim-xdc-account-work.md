# Decision record: interim XDC account work

Date: 12 Dec 2026. Status: HOLD and closed. XDC account work needs new owner approval.

## Decision

The interim account issue is closed as a HOLD. It covers XDC account work, and that work touches funds. The master tracker table "Later, tracked but not authorized here" puts XDC account creation, migration, fees and funds (the wallet design, fork-ladder and rewards trackers) behind "New owner approval. No XDC wallet or fork-ladder lab now". We write no account code and run no wallet lab for XDC. The ecRecover census is not lost: it is tracked as rows R1 and R2 in the claims register, with the census script and the restriction proposal. Reopen when the owner approves XDC account work under the wallet design tracker.

## Why

- Owner rule: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. Draft EIPs outside a scheduled fork or the pinned Hegota devnet-0 scope are not adopted. The pin is [Hegota devnet-0](https://notes.ethereum.org/@ethpandaops/hegota-devnet-0) with [fixtures v0.1.0](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v0.1.0).
- Owner rule for XDPoS: leanXMSS and ML-DSA-65 lab profiles, no default, Mainnet HOLD. Active scope is A0/B0 under the master tracker; the Rev 5 record is the decision record.
- The handbook says "Account work is on HOLD for XDC" (section 6) and "XDC wallet lab HOLD" (G9).
- Owner approval is required because this touches funds. The 12 Dec owner delegation does not cover staking or funds.
- Most acceptance items rely on QNet 5051, which is not evidence.
- Value or close: the only part with value now, the ecRecover census, already has its own rows, script and proposal.

## What would reopen it

- The owner approves XDC account work under the wallet design tracker.
- Ethereum schedules an account change in a fork, or adds it to the pinned Hegota scope.

## Links

- [Claims register, rows R1 and R2](../plans/pq/rev4/claims-register.md)
- [ecRecover census script](../../labs/pq/ecrecover_census.py)
- [ecRecover restriction proposal](../pq/proposals/ecrecover-restriction.md)
- [Implementation handbook](../plans/pq/rev4/implementation-handbook.md)
