# PQ track B research proposals

The PQ account, wallet and validator migration research issue and the PQ transport, history, bridges and release research issue. **Research only.** These documents change no code, no consensus rule and no wire byte, and they activate nothing. No production activation without network governance, independent audits and a multi-client devnet ([governance-activation.md](governance-activation.md)). No PQ scheme or library is chosen; where a scheme is named it is a candidate, and every library is lab input until reviewed ([`../implementations.md`](../implementations.md)).

Inputs: [`../inventory.md`](../inventory.md) (rows `T..`, `P..`), [`../threat-model.md`](../threat-model.md) (sections 5 to 9), [`../standards.md`](../standards.md), [`../bandwidth-model.md`](../bandwidth-model.md), [`../lab-results-2026-11-11.md`](../lab-results-2026-11-11.md). Pins: geth-XDC `6fc8e8c2088b7f18264f5663036669d04fa7becf`; xOne `main` of 2026-11-14.

| Issue | Proposal | Surface | Changes consensus or wire |
| --- | --- | --- | --- |
| PQ account, wallet and validator migration research | [accounts-wallets.md](accounts-wallets.md) | account authentication, wallets, legacy balances, ecrecover contracts | consensus |
| PQ account, wallet and validator migration research | [validators-qc-tc.md](validators-qc-tc.md) | validator keys, votes, QC, TC, registry | consensus |
| PQ account, wallet and validator migration research | [governance-activation.md](governance-activation.md) | gate, activation mechanics, order | none (process) |
| PQ account, wallet and validator migration research | [delay-guardian-account.md](delay-guardian-account.md) | a delay-and-guardian smart account on EIP-8141 frames, with a gas lab | none (a lab contract; EIP-8141 itself is a fork) |
| PQ account, wallet and validator migration research | [ecrecover-restriction.md](ecrecover-restriction.md) | refuse `ecrecover` results for registered accounts; EIP-8151 comparison; census method | consensus (not scheduled; no fork row) |
| PQ transport, history, bridges and release research | [transport-identity.md](transport-identity.md) | RLPx hybrid key establishment, identity, discovery limits | wire only |
| PQ transport, history, bridges and release research | [history-checkpoints.md](history-checkpoints.md) | anchors, manifests, checkpoint attestation, light clients | manifest part compatible; attestation coordinated |
| PQ transport, history, bridges and release research | [bridges-release-signing.md](bridges-release-signing.md) | bridges, governance and custody, release and snapshot signing | release part compatible; the rest outside the client |
| PQ emergency path | [dormant-backup.md](dormant-backup.md) | a dormant 32-byte backup commitment per account and scheme family | consensus (not scheduled) |
| PQ emergency path | [emergency-recovery.md](emergency-recovery.md) | account recovery by a proof of the seed, no prototype | consensus (not scheduled) |
| EIP-8288 dependency proofs research | [eip-8288-dependency-proofs.md](eip-8288-dependency-proofs.md) | header, payload, Engine API, mempool wrapper, eth/75, FOCIL; owner split | consensus and wire (not scheduled) |
| Hash-based proof verification on XDC | [hash-proof-verification.md](hash-proof-verification.md) | a STARK/FRI precompile, a Poseidon2 precompile with repricing, or EIP-8288-style batching; gas arithmetic only | consensus (not scheduled; owner decision; not chosen) |
| PQ second client | [geth-xdc-second-client.md](geth-xdc-second-client.md) | a proposal text for the geth-XDC maintainers; not sent, sender is owner decision D-8 | none (a draft text; the PQ rules it asks a second client to implement are a fork) |
| Key-compromise response | [0x88-withdrawal-pause.md](0x88-withdrawal-pause.md) | design note for a prepared `Unscheduled` row that pauses 0x88 withdrawals for a bounded number of epochs | consensus (no height, no row in code; geth-XDC must carry the same rule) |
| Subnet checkpoints | [subnet-checkpoints.md](subnet-checkpoints.md) | parent-chain checkpoint contracts that verify subnet headers; PQ key list; relayer key | contract upgrade after the precompile exists; no fork row |
| Custody multi-key | [custody-multikey.md](custody-multikey.md) | native k-of-n PQ keys for type `0x50` and a secp256k1 AND k-of-n transition mode; arithmetic byte-gas table; options against contract threshold control and the frame-account Safe | consensus (proposed; owner decision; not implemented; no fork row) |
| leanXMSS key-range rotation | [leanxmss-key-rotation.md](leanxmss-key-rotation.md) | next keyset by epoch, range rules, genesis schedule (A) then registry (B), producer switch, missed rotation | consensus (proposed; lab profile path; not implemented) |

Every proposal has the same sections: problem, assumptions, proposal, downgrade protection, size and cost budget (arithmetic from the lab sizes, not measured on a network), mixed-version and rollback behaviour, a devnet vector plan, and open questions for the owner. Hybrid rule everywhere: where protection is needed, both signatures are required (AND), never either.
