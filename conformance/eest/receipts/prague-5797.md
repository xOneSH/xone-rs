# One matched Prague state test

**Measured: 1/1 on each executable.** The official EIP-7702 fixture changes a delegation and checks that account storage is preserved. Both executions returned the same state root and passed the fixture's expected logs check (empty log list). Both exited zero; no case was skipped.

| Fork | Rule exercised | xOneRS build and route | Scope |
|---|---|---|---|
| Prague | EIP-7702 delegation change preserves storage | v0.2.19, revm with Ethereum rules | One official positive state-test case, matched |
| Other forks, backends or releases | Not measured here | Not run | Open |

The [manifest](prague-5797.json) retains the archive and fixture hashes, full case ID, expected state and logs, both build identities, and raw process outputs. The original refund shortlist item has no state-test row in the official Prague index; it is a block or Engine fixture. It is not counted here.

## Fork, backend and precompile scope

Only the first row below has a matched receipt. Every other row is a scope label from the code and [`docs/ops/exec-backend.md`](../../../docs/ops/exec-backend.md), not a measured result. The backend column is the effective engine for this receipt, not the flag label: the receipt run used revm, and no evm2 run of this case is recorded.

| Scope | Backend named in this receipt | Receipt |
|---|---|---|
| Prague state test, EIP-7702 delegation | revm (v0.2.19) | [matched 1/1](prague-5797.json) |
| Other Ethereum forks, state tests | none recorded | none: open |
| Expected-failure (negative) cases | none recorded | none: the manifest lists them as unrun |
| Standard precompiles (0x01 to 0x11, KZG at 0x0a, BLS12-381, P-256 where the fork enables them) | not isolated | none: no per-precompile row |
| Devnet-only precompiles (ML-DSA-65 at 0x0113, SLH-DSA-SHA2-128s at 0x0115, build feature `pq-devnet`) | not applicable | none: not an Ethereum state-test scope; not in a release build |
| EOFv1 | inactive on all built-in networks | none: decided separately |

The logs result is narrower than a cross-run comparison: each executable checked the fixture's expected logs hash, and the CLI summaries print no separate actual logs digest. No row compares logs between the two runs, and no nonempty-log case was run.

Still open for this receipt: one expected-failure case with a compared rejection category, and the independent review recorded in the manifest (`independent_review` is `pending`). Both need a run or a reviewer.

## Repeat the run
1. Use the official archive in [`conformance/eest/PIN`](../PIN). Verify the archive digest, extract the manifest's named member to `case.json`, and verify its digest. Keep the fixture byte for byte.
2. Check both executable identities against the manifest. Run the shipped xOneRS state-test command and the independent reference state-test command with the recorded arguments. Use the existing [reference build pin](../../goevmlab/run.sh); do not run the differential generator for this receipt.
3. Require exactly one output row per executable, the case name and Prague fork, both passing exits, and the expected computed state root. Both runners must validate the expected logs hash. Keep the raw outputs and any discrepancy.

No runner, client code, signer, or network configuration changed. This receipt is for the named v0.2.19 artifact only. It is not Mainnet or Hegotá parity, qualification of another build, or a full matrix. Independent review and wider coverage remain open.
