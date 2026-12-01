# PQ track B research proposals

The PQ account, wallet and validator migration research issue and the PQ transport, history, bridges and release research issue. **Research only.** These documents change no code, no consensus rule and no wire byte, and they activate nothing. No production activation without network governance, independent audits and a multi-client devnet ([governance-activation.md](governance-activation.md)). No PQ scheme or library is chosen; where a scheme is named it is a candidate, and every library is lab input until reviewed ([`../implementations.md`](../implementations.md)).

Inputs: [`../inventory.md`](../inventory.md) (rows `T..`, `P..`), [`../threat-model.md`](../threat-model.md) (sections 5 to 9), [`../standards.md`](../standards.md), [`../bandwidth-model.md`](../bandwidth-model.md), [`../lab-results-2026-11-11.md`](../lab-results-2026-11-11.md). Pins: geth-XDC `6fc8e8c2088b7f18264f5663036669d04fa7becf`; xOne `main` of 2026-11-14.

| Issue | Proposal | Surface | Changes consensus or wire |
| --- | --- | --- | --- |
| PQ account, wallet and validator migration research | [accounts-wallets.md](accounts-wallets.md) | account authentication, wallets, legacy balances, ecrecover contracts | consensus |
| PQ account, wallet and validator migration research | [validators-qc-tc.md](validators-qc-tc.md) | validator keys, votes, QC, TC, registry | consensus |
| PQ account, wallet and validator migration research | [governance-activation.md](governance-activation.md) | gate, activation mechanics, order | none (process) |
| PQ transport, history, bridges and release research | [transport-identity.md](transport-identity.md) | RLPx hybrid key establishment, identity, discovery limits | wire only |
| PQ transport, history, bridges and release research | [history-checkpoints.md](history-checkpoints.md) | anchors, manifests, checkpoint attestation, light clients | manifest part compatible; attestation coordinated |
| PQ transport, history, bridges and release research | [bridges-release-signing.md](bridges-release-signing.md) | bridges, governance and custody, release and snapshot signing | release part compatible; the rest outside the client |

Every proposal has the same sections: problem, assumptions, proposal, downgrade protection, size and cost budget (arithmetic from the lab sizes, not measured on a network), mixed-version and rollback behaviour, a devnet vector plan, and open questions for the owner. Hybrid rule everywhere: where protection is needed, both signatures are required (AND), never either.
