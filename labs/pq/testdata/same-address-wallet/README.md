# Same-address leanSPHINCS wallet: lab inputs

Lab and test inputs of `labs/pq/tests/same_address_wallet.rs` (Ethereum profile, one wallet, no XDC claim).

| File | What it is |
|---|---|
| `wallet.runtime.hex` | Runtime bytes of the wallet, built by the assembler in `same_address_wallet.rs`. The test `wallet_rebuild_is_byte_identical` rebuilds it and requires the same bytes. Rewrite only after a deliberate change: `cargo test -p pq-lab --test same_address_wallet -- --ignored write_wallet`. |
| `wallet.runtime.keccak` | keccak256 of those bytes. |
| `base-genesis.json` | The genesis header fields, chain config and the 11 system-contract accounts of the official `hegota-devnet` fixture release (`ethereum/execution-specs` release `tests-hegota-devnet@v0.1.0`, archive SHA-256 `481361a8c4e6accde005a3bf47bd14576a31c9dc331aa5d7bc9533c41a6e1f39`): the `pre` of blockchain test `tests/bogota/eip8141_frame_transactions/test_proof_frames.py::test_protocol_verifier_claims[fork_Bogota-blockchain_test_from_state_test-leansphincs-counter]`, less its two test accounts (the sender and the counter contract). Bogota from genesis, chain id 1. |

The plan (genesis with the lab accounts, every signed transaction, the expected readbacks) is not
committed: it is deterministic and `write_plan` regenerates it byte for byte. A run receipt records
its SHA-256.

Keys are lab test keys with fixed seeds (leanSPHINCS `[0xa0 + i; 32]`, secp256k1 `[n; 32]`). Never
use them for value.
