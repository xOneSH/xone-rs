# Decision record: second algorithm family for XDPoS PQ

Date: 12 Dec 2026. Status: decided and closed (delegated; does not touch Mainnet).

## Decision

The tracker item for a second signature family and an agility drill is closed. The end state that the PQ decision record (Rev 5, owner, 11 Dec 2026) settled for qualification stands: a hybrid of ECDSA plus one PQ signature, with leanXMSS (the hash-based candidate) and ML-DSA-65 qualified in parallel and no default. We do not adopt an AND of two PQ algorithms per role. We do not adopt a change that replaces the ML-DSA-only end state. The hash-based candidate is already in the active B0 scope, with its devnet gate; slices S1-S7a are merged as lab code. The agility drill stays as an input to the rotation and retirement work (Design B, pinned rotation and retirement) in the Rev 4 issue list. D-3 (end of hybrid) stays an owner decision in the end-state decision page, because it decides the Mainnet end state. Mainnet stays on HOLD.

## Why

- Owner rule: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. Draft EIPs outside a scheduled fork or the pinned Hegota devnet-0 scope are not adopted. The pin is [Hegota devnet-0](https://notes.ethereum.org/@ethpandaops/hegota-devnet-0) with [fixtures v0.1.0](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v0.1.0). Nothing there schedules an AND of two PQ algorithms.
- Owner rule for XDPoS: leanXMSS and ML-DSA-65 lab profiles, no default. Both are already covered, so a separate second-family item adds no new work.
- Value or close: the remaining work (rotation, retirement) and the evidence are tracked in the B0 and devnet-gate items. The 10 Dec facts (SPHINCS signature limit, XMSS key generation time, leaf rule) are already in that evidence.
- Devnet 5051 is not evidence.

## What would reopen it

- Ethereum schedules a multi-algorithm rule in a fork, or adds it to the pinned Hegota scope.
- Qualification evidence shows one family fails its gate and the other cannot cover the role alone.
- The owner changes the Rev 5 end state, or decides D-3 in a way that needs a second family.

## Links

- Hegota devnet-0 and fixtures v0.1.0 (above)
- PQ decision record Rev 5, Rev 4 issue list (agility drill row) and end-state decision page (D-3), in the private plans tree
