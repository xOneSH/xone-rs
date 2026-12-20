# Bogota frame-transaction state tests

These vectors run under `xone evm statetest --state.eth` at Bogota, where an Ethereum-rules chain
runs EIP-8141 frame transactions as the hegota-devnet-0 profile (`tests-hegota-devnet@v0.1.0`).
Each converted vector says in its `comment` that it was re-encoded for the Hegotá payload; its
expected root comes from a run of its generator, not from an edit by hand.

The earlier payload (signature list, `SIGPARAM`, `SIGDATACOPY`, keyed nonces) had 29 files here.
One line each:

| Removed file | Disposition | New file, or the reason and the covering upstream fixture |
| --- | --- | --- |
| `bogota-delay-guardian/execute_after_delay.json` | converted | `bogota-delay-guardian/execute_after_delay.json` |
| `bogota-delay-guardian/execute_alert_on_after_extra.json` | converted | `bogota-delay-guardian/execute_alert_on_after_extra.json` |
| `bogota-delay-guardian/execute_before_delay.json` | converted | `bogota-delay-guardian/execute_before_delay.json` |
| `bogota-delay-guardian/execute_with_alert_off.json` | converted | `bogota-delay-guardian/execute_with_alert_off.json` |
| `bogota-delay-guardian/execute_with_alert_on.json` | converted | `bogota-delay-guardian/execute_with_alert_on.json` |
| `bogota-delay-guardian/guardian_cancels.json` | converted | `bogota-delay-guardian/guardian_cancels.json` |
| `bogota-delay-guardian/owner_cancels.json` | converted | `bogota-delay-guardian/owner_cancels.json` |
| `bogota-delay-guardian/pay_over_cap.json` | converted | `bogota-delay-guardian/pay_over_cap.json` |
| `bogota-delay-guardian/pay_under_cap.json` | converted | `bogota-delay-guardian/pay_under_cap.json` |
| `bogota-delay-guardian/queue_by_owner.json` | converted | `bogota-delay-guardian/queue_by_owner.json` |
| `bogota-delay-guardian/stranger_cannot_cancel.json` | converted | `bogota-delay-guardian/stranger_cannot_cancel.json` |
| `bogota-delay-guardian/verify_falcon_stub.json` | converted | `bogota-delay-guardian/verify_falcon_stub.json` |
| `bogota-delay-guardian/verify_falcon_stub_wrong_key.json` | converted | `bogota-delay-guardian/verify_falcon_stub_wrong_key.json` |
| `bogota-delay-guardian/verify_refuses_call_to_other.json` | converted | `bogota-delay-guardian/verify_refuses_call_to_other.json` |
| `bogota-delay-guardian/verify_refuses_direct_transfer.json` | converted | `bogota-delay-guardian/verify_refuses_direct_transfer.json` |
| `bogota-delay-guardian/verify_wrong_signer.json` | converted | `bogota-delay-guardian/verify_wrong_signer.json` |
| `bogota-delay-guardian/verify_xmss_stub.json` | converted | `bogota-delay-guardian/verify_xmss_stub.json` |
| `bogota-delay-guardian/verify_ecdsa_in_contract.json` | converted | `bogota-delay-guardian/verify_ecdsa_key_from_frame_data.json`: a contract verifier runs in the pure context, which cannot reach ECRECOVER, so the key comes from VERIFY frame data, which the signature hash covers |
| `bogota-delay-guardian/verify_ecdsa_in_contract_wrong_key.json` | converted | `bogota-delay-guardian/verify_ecdsa_key_from_frame_data_wrong_key.json` (same reason) |
| `bogota-frames/crafted_call_cannot_spill_frame_state_gas.json` | converted | same name; upstream has only `state_gas_exhaustion` (the frame itself halts), no nested call that halts while the frame goes on |
| `bogota-frames/crafted_create_cannot_spill_frame_state_gas.json` | converted | same name (same reason, for CREATE) |
| `bogota-frames/crafted_sstore_cannot_spill_frame_state_gas.json` | converted | same name (same reason, for a nested SSTORE) |
| `bogota-frames/atomic_batch_rollback.json` (2 cases) | removed | covered by `eip8141_frame_transactions/frame_transactions/atomic_batch_rollback` |
| `bogota-frames/batch_unroll_restores_refilled_receipt.json` | removed | covered by `state_gas/batch_unroll_restores_refilled_receipt` |
| `bogota-frames/call_revert_above_approve_discards_the_approval.json` (3 cases) | removed | covered by `frame_transactions/call_revert_above_approve_discards_the_approval` |
| `bogota-frames/call_revert_restores_refilled_receipt.json` | removed | covered by `state_gas/call_revert_restores_refilled_receipt` |
| `bogota-frames/crafted_transient_storage_clears_between_frames.json` | removed | covered by `transient_storage/transient_storage_discarded_between_frames` (4 variants) |
| `bogota-frames/consumption_survives_frame_revert.json` | removed | no subject: it tests EIP-8250 keyed nonces, and hegota-devnet-0 reserves `nonce_keys` (must be empty). The refusal is tested at the t9n entry point (`frame_transactions_refuse_a_nonce_key` in `bin/xone/src/cmd/evm/t9n.rs`) |
| `bogota-frame-target.json` | removed | covered by `target_resolution/verify_frame_target_inside_the_precompile_gap`; it was also the sample input of the old delay-guardian generator, which no longer reads it |

Tests: `statetest_runs_the_delay_guardian_account` (19 vectors) and
`statetest_runs_the_state_gas_spill_cases` (3 vectors) in `bin/xone/src/cmd/evm.rs`.
Generators: `labs/pq/delay_guardian/gen.py` and `bogota-frames/gen.py`.
