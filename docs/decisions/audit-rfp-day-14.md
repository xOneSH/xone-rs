# Decision record: audit RFP on Day 14

Date: 12 Dec 2026. Status: decided; issue closed.

## Decision

The premise of this issue (audit RFP on Day 14) is superseded. The Day-14 RFP, G1 on Day 147 and Apothem `H` on Day 183 come from the v24 final-plan schedule. The Revision 5 decision record replaced that plan. It sets no dates, no activation, and Mainnet HOLD. The independent audit stays a precondition for any activation (gate Q-3 in `docs/plans/pq/roadmap-draft.md`; no-activation rule 2 in `docs/pq/README.md`). No date is set for it. Hiring a firm spends money, which is an owner funds action outside the 12-07 delegation, so it moves to the owner-decision track. This issue is closed.

## Why

- Owner rule: Ethereum mode follows only what Ethereum schedules. XDPoS PQ runs as leanXMSS and ML-DSA-65 lab profiles, with no default and Mainnet HOLD. The active scope is A0/B0; the Revision 5 decision record is the reference.
- With no dates and no activation, an RFP date and a phased audit window have nothing to attach to. The Day 14 / Day 66 / Day 147 / Day 183 gaps no longer exist.
- Funds rule: the 12-07 delegation does not cover spending money, Mainnet, release, Apothem (embargo to 16 Dec 2026 00:05 IST), or any public network.
- Upstream status: the pinned Hegota devnet-0 scope is the only Ethereum reference. Draft EIPs outside a scheduled fork or that scope are not adopted. See the upstream ledger and the Hegota pin in this repository (`docs/pq/`, `docs/plans/`).
- Devnet 5051 runs are not evidence for an audit or schedule decision.

## What would reopen it

- The owner opens an activation proposal with a date, through the Revision 5 decision record or its successor.
- The owner approves funds for an audit and names the firm process on the owner-decision track.
- Ethereum schedules a PQ change in a fork that is in the pinned scope.

## Links

- The Revision 5 decision record, the owner-decision track and the active-scope tracker (A0/B0)
- `docs/pq/README.md` (no-activation rule 2)
- `docs/plans/pq/roadmap-draft.md` (gate Q-3, row M8)
