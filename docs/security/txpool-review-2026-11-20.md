# Transaction pool and special-transaction pass (XOR-AUD-12, #2126)

Commit reviewed: see the merge commit of this file. Local only; no fleet host and no geth process were used.

| Method step | Result |
|---|---|
| Spam run | `crates/xone-builder/tests/flood.rs` (100,000 transactions: executable, nonce-gapped, near-128 KiB, candidate sign transactions, ADR-007 intake first) passes: 41,562 accepted, 58,438 refused, pool holds 4,972 transactions, executable and queue counts within `global_slots` and `global_queue` after every batch, peak RSS +57 MiB, 5.3 s in a debug build. Worst case (3,000 maximal transactions) holds 191 MiB against a 192 MiB bound. |
| Admission, import and producer tests | `cargo test -p xone-builder` (oracle scenarios, rules, mutants, reset, propagation, producer selection) passes in full. |
| Special-transaction differential | `xone-sweep` `special` and `special_vectors` (23 tests) pass offline: sign-transaction receipts, nonces and receipts root, the `TIPSigning` block state root, fee recipient and amount, base-fee boundaries, each against values read from the Apothem archive at the geth-XDC pin, plus eight seeded mutants that the check must detect. |
| New fuzz target `txpool_special` | Structured transactions to BlockSigners, Randomize and another contract, with fuzzed calldata after each known selector, from seated signers and strangers, at zero and normal price. Checks: a stranger's zero-price transaction is never admitted, the counts stay within the caps, `stats` equals `content`. 165,230 runs in 300 s, no crash. |

## Not run

- A live differential of a special-transaction block against a running geth-XDC. The fork is private and the box has no read access to it, so no geth binary can be built here. The archive-derived vectors above are the oracle that exists.
- A spam run through the RPC and wire of a running node. The in-process flood test covers the pool bounds and memory; the connection and request floods are in `docs/security/rpc-limits-matrix-2026-11-20.md` and `docs/security/p2p-hostile-peer-2026-11-20.md`.
- The named items of the issue were not re-derived from the geth side in this pass. The tests that the issue lists as missing exist on `main`: `audit_f20638_a_stale_signing_nonce_does_not_drop_the_senders_later_special_transactions`, `audit_xdc06_a_refused_transaction_takes_no_block_gas`, `audit_xdc31_a_promoted_transaction_cut_by_the_pending_cap_is_not_announced`, `audit_xdc32_expiry_cycles_keep_one_peer_within_its_cap`, the reset-failure test (XOR-INT-33), the sign-slot test (XOR-INT-34), and the `BlockOversized` and `TooManySigningTxs` branches in `verify/body.rs`. All pass in the run above. The rest is in `docs/security/audit-map.md`. This pass found no defect.
