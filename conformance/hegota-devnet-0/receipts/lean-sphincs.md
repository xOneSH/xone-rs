# Hegotá devnet-0 leanSPHINCS proof batch

**Newer run: [lean-sphincs-run-2026-12-13.md](lean-sphincs-run-2026-12-13.md) (13 Dec, exact build of the change that added it, pool acceptance after the fork measured, the whole Bogota fixture set run).** **Status of the 12 Dec run: run done and approved (12 Dec A0 run on an earlier build); 30 of 30 cases match on both clients. Rows still OPEN: the pinned reference image digest, the EIP-8141 and leanSPHINCS pins in `manifest.toml`, the full fixture suite, the shipping release profile, and pool acceptance at and after the fork. Proof-profile frame transactions run on `revm`, so `evm2` is not exercised by this receipt.** This note selects cases from the official Ethereum profile. It does not change a verifier, a node, a chain profile, or an existing runner.

## Pin and cases

Use [Hegotá devnet-0](https://notes.ethereum.org/@ethpandaops/hegota-devnet-0), the [pinned EIP-8141 text](https://github.com/ethereum/EIPs/blob/2a8d5a46622e01fe04eb602965c33fdd1cc6d57f/EIPS/eip-8141.md), and the [official fixture release](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v0.1.0). The complete `fixtures_hegota-devnet.tar.gz` matched the SHA-256 in [the existing manifest](../manifest.toml): `481361a8c4e6accde005a3bf47bd14576a31c9dc331aa5d7bc9533c41a6e1f39`. Source: `ethereum/execution-specs@58942c65b3f1e13b4fc513d5a0b0ab22455ae252`. The archived index, `fixtures/.meta/index.json`, reports root `0x861c49191a89286a4682242aab40c5ea95c17f741374d0195c3dd0d81375c6df`.

Within archive member `fixtures/state_tests/for_bogota/bogota/eip8141_frame_transactions/proof_frames/protocol_verifier_gas.json`, select the exact IDs below under fork `Bogota`. Do not pass the whole multi-case file when claiming a two-case result.

| Expected outcome | Official case ID | Upstream fixture hash |
|---|---|---|
| Valid proof at the exact frame gas budget | `tests/bogota/eip8141_frame_transactions/test_proof_frames.py::test_protocol_verifier_gas[fork_Bogota-state_test-exact-leansphincs]` | `0xba80dc8a02f28c2a65df9219ded3fa4c022526231458b3363f6b636f3a7cae4c` |
| Refused at one gas unit short | `tests/bogota/eip8141_frame_transactions/test_proof_frames.py::test_protocol_verifier_gas[fork_Bogota-state_test-one_short-leansphincs]` | `0x3dfecd19a2060647aa86e231b8b3bbe22eaabc414d9864d678541252fc44980c` |

The valid row in `protocol_verifier_claims.json` has a different ID but the same fixture hash as the exact-budget row. Count it once. The exact proof-frame budget includes entry access plus the 21,200-gas native verifier charge; it is not total transaction gas. The archived case uses the real leanSPHINCS key and signature, with a 36-byte key and a 5,646-byte signature.

## Batch entry and stop rules

1. **Preflight once.** Confirm the booked, isolated host has disk use below 83% on each required volume, one build or run at a time, and no public peers. Freeze the xOneRS source SHA, executable digest, effective execution backend, independent execution build and digest, and exact fork config. Check the archive digest. If a required input is missing, mark this row **BLOCKED** with the missing input and owner role. Do not queue another identical run.
2. **One state-test pair.** Select the two recorded keys without altering their test objects or expected post values. Record the original member SHA-256, the selected file SHA-256 and the actual Bogota post index of each row. Send the same selected bytes to both existing state-test entry points. Require the valid row's actual expected state and logs checks. Require the one-short row to fail the transaction at the expected rule, rather than accepting a parser or infrastructure error as the expected refusal.
3. **Separate node receipt.** A passing state test does not run RPC admission, the pool, the builder, or block import. Use a supported real signed proof transaction on the approved isolated profile, then compare transaction identity, gas, receipt, logs and state root with the independent executable. If the filled state fixture lacks an admissible signed path, name the gap and keep the node row **OPEN**; do not manufacture a pass by bypassing the pool.
4. **Reconcile and stop.** Save exact input IDs and raw outputs once. Report expected, run, passed, failed, skipped and blocked counts per executable. Keep the independent review open until it sees the receipt. A failed gate goes back to its owner with one concrete next action. Retry only after the code, input, build, host or review evidence changes. Stop when every selected row has a receipt or a named blocker.

## Boundaries

The exact execution state test and the isolated node receipt are different results. The broader paired execution/consensus run, wallet lifecycle, XDC signer work and release checks stay in their existing tracks. This note authorizes no build, test, launch, merge, or activation.
