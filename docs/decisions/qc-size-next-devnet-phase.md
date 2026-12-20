# Decision record: QC size for the next devnet phase

Date: 12 Dec 2026. Lab and devnet only. Nothing here activates on XDC mainnet, Apothem or Ethereum.

## Decision

Close the QC-size issue with a pointer. The decision record already exists on main: [qc-size-decision.md](../pq/qc-size-decision.md) (interim decision of 7 Dec 2026; the sidecar is costed there, and the limits are in `pq_limits`). It keeps the hybrid list with the block cap for the next phase, costs the sidecar, rejects committee subsets, and leaves leanVM proofs, Falcon votes, no-QC-in-header and transient keys as research. That record stays as it is. The only open item is the measured 108-signer number. That measurement is the 108-validator load run (gate G6). The final pick is made from that run's numbers.

## Why

- Owner rule: devnet 5051 is not evidence, so QNet 5051 runs cannot close this. Only the 108-validator load run counts.
- The active PQ scope plan lists that run as later. It is not authorized until the B0 prerequisites are met.
- XDPoS PQ stays at two lab profiles, leanXMSS and ML-DSA-65, with no default. Mainnet is on HOLD.
- Upstream: Ethereum mode follows only what Ethereum schedules. The leanVM option rests on a stale lab pin (leanVM `351f7ae4`, [leanEthereum/leanVM](https://github.com/leanEthereum/leanVM/tree/351f7ae421529ce164ed747eee1f78bdeaec3e80)), and no ML-DSA guest exists at that pin ([lab record](../pq/lab-results-2026-12-07-leanvm-mldsa.md)). Nothing in the pinned Hegota devnet-0 scope changes the QC format.
- Keeping the issue open adds no value. The interim record is reversible and touches no public network.

## What would reopen it

- A run record with 108-signer numbers (bytes, CPU, sync impact), after B0 is met.
- A change in the pinned Hegota scope that touches the QC format.
- A leanVM pin refresh that gives an ML-DSA guest or a new proof size.

## Links

- Interim record: [qc-size-decision.md](../pq/qc-size-decision.md)
- Lab record: [lab-results-2026-12-07-leanvm-mldsa.md](../pq/lab-results-2026-12-07-leanvm-mldsa.md)
