# leanSPHINCS account fixtures (EIP-8141 Hegotá payload, Bogota network)

Eleven EEST-shaped `state_test` files, one case each. `xone evm statetest --state.eth <file>` runs them
(`cargo test -p xone --bin xone pq_frame_account_fixtures` runs all eleven and checks the `_pq` block of each:
gas used, rejection text, EEST exception name, probe gas, and for the Safe cases the recipient balance and Safe nonce). The pq-lab test `frame_account` writes them:

```
cargo test -p pq-lab --test frame_account -- --ignored write_fixtures   # keeps the roots already there
python3 labs/pq/testdata/frame-account/fill-roots.py target/debug/xone   # fills each post `hash`
```

`committed_fixtures_are_current` fails if the files differ from what the test generates. The lab signer
(`labs/pq/src/lean_sphincs_sign.rs`, test only) is deterministic, so a regeneration gives the same bytes.

| File | Case | Expected |
| --- | --- | --- |
| `valid.json` | proof frame, VERIFY frame approves, SENDER frame pays 1,000 wei | executes; gas used 384,800 (the calldata floor) |
| `probe.json` | the valid transaction plus a DEFAULT frame that stores the gas of a warm EVM verifier call | executes; stored gas 137,156, equal to the same call outside a frame |
| `tampered.json` | one signature byte flipped | rejected, proof frame claim does not hold |
| `wrong_length.json` | signature one byte short | rejected, proof frame claim does not hold |
| `wrong_key.json` | the account holds another key | rejected, VERIFY frame failed (the account's `HASCLAIM` finds no claim for its key) |
| `altered_transaction.json` | the SENDER value changed after signing | rejected, proof frame claim does not hold |
| `replayed_nonce.json` | the account nonce is already past the transaction's | rejected, nonce too low |
| `safe_valid.json` | Safe 2-of-3: PQ signature in the VERIFY frame, one ECDSA co-signature in the SENDER frame | executes; the Safe pays 1,000 wei |
| `safe_tampered.json` | the same with one PQ signature byte flipped | rejected, proof frame claim does not hold |
| `safe_missing_cosigner.json` | the PQ signature is good, no co-signature | included; SENDER frame reverts, nothing paid |
| `safe_stranger_cosigner.json` | the co-signature is by a key that is not an owner | included; SENDER frame reverts, nothing paid |

Each transaction has a PROOF frame first (a leanSPHINCS proof for the protocol verifier `0x81a3`, key `keccak256(pk)`)
and a VERIFY frame whose account code tests the claim with `HASCLAIM` and approves. The probe case also runs the
EVM verifier of the older design, which a proof frame cannot call. The state roots are this client's own (no second client could run EIP-8141 frames here). A rejected case's
root is the untouched pre-state's. The verifier bytecode in `pre` is slice-so/wallet `e249d5cf` (MIT), see
`../lean-sphincs/README.md`.
