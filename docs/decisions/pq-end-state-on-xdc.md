# Decision record: PQ end state on XDC

Date: 12 Dec 2026. Status: closed, superseded by the PQ final decision record.

## Decision

The record `docs/plans/decisions/pq-end-state.md` still says "pending owner" for D-1, D-2 and D-3. That text is out of date. The PQ final decision record (Rev 5) has answered D-2 and D-3: leanXMSS and ML-DSA-65 are qualified in parallel with no default, and ML-DSA-87 stays reserved. Votes are hybrid (ECDSA plus one PQ signature), with no classical-only fallback after F. An ML-DSA-only step P is not in the plan. D-2 and D-3 point to the whitepaper section "How" of the PQ final decision record. D-1 (the K, H, P and S dates) is Mainnet scheduling. It has no date, Mainnet is on HOLD, and only the owner can set it. This issue is closed as superseded by the PQ final decision record.

## Why

- Owner rule: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. For XDPoS, the active scope is two lab profiles (leanXMSS and ML-DSA-65) with no default, tracked under the active PQ scope issue. the PQ final decision record is the decision record.
- The 12-07 delegation lets Opus and Fable decide owner-decision issues, except Mainnet, release, publish, Apothem (embargo to 16 Dec 2026 00:05 IST), staking and public network. D-2 and D-3 are lab choices and the PQ final decision record settled them. D-1 is Mainnet, so it stays with the owner.
- Upstream status: the PQ EIPs this plan reads are Draft, for example [EIP-7851 at a pinned commit](https://github.com/ethereum/EIPs/blob/3e077bf4a72708a04cf0afeb98eabf66eeabe190/EIPS/eip-7851.md). Draft EIPs outside a scheduled fork or the pinned Hegota devnet-0 scope are not adopted in Ethereum mode.
- Value or close: keeping a second record that says "pending" next to the PQ final decision record adds no value and can mislead readers.

## What would reopen it

- The owner lifts the Mainnet HOLD and asks for K, H, P and S dates (D-1).
- Ethereum schedules a PQ signature change in a fork, so Ethereum mode must follow it.
- A lab result removes one of the two profiles, or a reason to use ML-DSA-87  appears.
- A change to the hybrid vote rule after F.

## Links

- This record closes the PQ end-state tracker. The PQ final decision record (Rev 5, whitepaper section "How") replaces it. ML-DSA-87 stays reserved. Active scope is A0/B0 under the active PQ scope issue.
- `docs/plans/decisions/pq-end-state.md`
