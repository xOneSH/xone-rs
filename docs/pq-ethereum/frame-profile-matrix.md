# Frame profiles after Hegota devnet-0: matrix and decision proposal

Status: **done** for step 4 of section 4: `Profile::Bogota2`, `Profile::Proof`, `NonceShape`, `sigparam`/`sigdatacopy`, `evm2_frame.rs` and the EIP-8298 adoption marks are deleted, and every type-6 decode site in the node reads the `Hegota0` profile. The text below is the proposal as written. Original status: **proposal**. The owner or the A0 lead picks the option. Documents only; no code, no activation, Mainnet stays on HOLD. Lab and devnet scope. The PQ code hold (D-4) stays in force.

Parent: 5789. Related: 5771 (deletes the old profiles), 5125, 5595, 3954, 5794 (EIP-8288).

## 1. Profiles in `main`

Source: `Profile` in `crates/xone-evm/src/frame.rs`.

| Profile | Pinned text | Payload | Mode 3 | Mode 4 | Selected by |
|---|---|---|---|---|---|
| `Bogota2` | EELS `devnets/bogota/2` | signature-list payload, keyed nonces | ASSERT | none | `bogotaTime` (default) |
| `Proof` | ethereum/EIPs `7188434f` (the upstream EIPs change 12714) | no signature list, `nonce_keys` + `nonce_seq` | PROOF | ASSERT (EIP-7906) | `proofFramesTime` |
| `Hegota0` | ethereum/EIPs `2a8d5a46` (EELS `58942c65`, hegota-devnet-0) | `[chain_id, nonce_keys, nonce, sender, frames, fees, blob_hashes]`, `nonce_keys` must be empty | PROOF | none | Hegota rules |

Verifiers at `2a8d5a46`: claim-only `0x81a1` and `0x81a3`. The `PROOF_COMMIT` flag does not exist at `2a8d5a46`.

## 2. Matrix: EIP x pin x payload x location x status

"Pin" is the text this repo holds. A dash means this repo holds no pinned copy; do not read a mode or hash from such a row until a pin is added.

| EIP | Pinned text in repo | Frame-payload shape | Lives in `main` | Status | Devnet-0 (`2a8d5a46`) scope |
|---|---|---|---|---|---|
| 8141 frame tx | `2a8d5a46`, earlier `7188434f` | modes 0 DEFAULT, 1 VERIFY, 2 SENDER, 3 PROOF | `frame.rs`, `frame_exec.rs`; vectors `conformance/vectors/eip-8141/` (`eip-8141@7188434f.md`, `transaction-hash-vectors.json`) | open draft, devnet scope | in scope, `Hegota0` |
| 8250 keyed nonces | `7188434f` (`conformance/vectors/eip-8250/eip-8250@7188434f.md`) | `nonce_keys` list + `nonce_seq`; empty list = account nonce | `NONCE_MANAGER` `0x8250968c...1cb7` in `frame.rs`, storage in `frame_exec.rs`, `nonceKeys` in `eth_getTransactionCount` (`crates/xone-rpc/src/eth.rs`), test `crates/xone-rpc/tests/frame_nonce_keys.rs`, pool rules | open draft | out: `nonce_keys` reserved empty |
| 7906 assertions | `7188434f` (`conformance/vectors/eip-7906/eip-7906@7188434f.md`) | ASSERT frame, mode 4 at `7188434f` (mode 3 under `Bogota2`) | `Mode::Assert`, handled under `Bogota2` and `Proof` only | open draft | out: no assertion mode |
| 8272 recent roots | none | depends on proof frames; position relative to PROOF frames is open (open draft, upstream draft 12822) | not in `main` | open draft | out |
| 8288 recursive proof of PQ signatures | `docs/pq/proposals/eip-8288-dependency-proofs.md` | reserves mode 5 | research only (EIP-8288 work); no header field, no verifier | draft | out |
| 7851 ECDSA-disabled delegation | none (draft, cited in `docs/pq/proposals/ecrecover-restriction.md`) | not a frame EIP | not in `main` | draft | out |
| 8151 | none (compared in `docs/pq/proposals/ecrecover-restriction.md`) | not a frame EIP | not in `main` | draft | out |

Mode numbers, all texts:

| Mode | `Bogota2` | `7188434f` | `2a8d5a46` |
|---|---|---|---|
| 0, 1, 2 | DEFAULT, VERIFY, SENDER | same | same |
| 3 | ASSERT | PROOF | PROOF |
| 4 | free | ASSERT | free, no assertion mode |
| 5 | free | free | **reserved for EIP-8288** (do not reuse) |

## 3. What changes for each EIP on the `2a8d5a46` payload

- **EIP-8250.** The payload keeps the `nonce_keys` slot but requires it empty, so the transaction hash for an empty list is unchanged. Hash vectors with a non-empty `nonce_keys` must be re-derived once the text allows keys; the `7188434f` vectors stay valid only for that text. Mode number: none, it adds no frame mode. The `NONCE_MANAGER` account and its storage layout can be reused as is, because a claim-only chain does not touch them.
- **EIP-7906.** Takes a new mode number: mode 4 is free at `2a8d5a46`, but the pin has no assertion mode, so the number is not decided by the text. Proposal: reuse 4 only if the EIP is re-merged at that number; otherwise re-derive. The assertion vectors and the signing-preimage rule for an ASSERT frame must be re-derived (the preimage covers frames; adding a mode changes the covered bytes for any tx that carries one).
- **EIP-8272.** Needs a recent-root frame next to PROOF frames. Whether the root frame comes before the proof frames or after is open in 12822. Nothing is derivable until it settles; no mode is reserved for it here beyond "not 5".
- All three: the claim-only verifier set (`0x81a1`, `0x81a3`) means no verifier executes EVM code, so any rule that needs a verifier to run (assertions evaluated by a verifier, proof checks) has no execution path at devnet-0.

## 4. Options for the `7188434f` profile (`Profile::Proof`)

- **(a) Keep as a named historical profile.** Keep its code and vectors; selectable only from a test genesis. Cost: dead code that can be selected by mistake (the 5771 concern); it must stay compiled. Benefit: nothing is lost; the 8250/7906 tests keep running.
- **(b) Move keyed-nonce, assertion and recent-root code to a follow-on profile slot; delete the rest.** Cost: the most work now (a new slot must exist and pass the existing vectors before any deletion). Benefit: small live surface and a landing place for 8250, 7906, 8272 and 8288.
- **(c) Delete and archive the vectors under `conformance/` with the pin.** Cost: code for 8250/7906 must be rewritten later; pool rules and the RPC `nonceKeys` parameter are lost. Benefit: least code.

### Recommendation (proposal, not a decision)

**Option (b)**, done in order, so that nothing is deleted before its replacement exists:

1. Keep the vectors in `conformance/vectors/eip-8250/` and `eip-7906/` with their pins (already there).
2. Add a test that the kept 8250 and 7906 vectors still decode and hash as before (a test must exist before step 3; it is not in this change).
3. Move the keyed-nonce store, the `nonceKeys` RPC parameter, the pool rules, and the assertion code behind a follow-on profile slot. Existing expected roots must not change.
4. Only then delete `Profile::Bogota2`, `Profile::Proof`, `NonceShape`, `sigparam`/`sigdatacopy` as 5771 plans.

If the move is judged too large before the hold lifts, the fallback is (a) until the follow-on slot exists. Option (c) is not recommended: it loses the only runnable evidence for 8250 and 7906.

Owner of the decision: owner or A0 lead (to be recorded here when picked): ______.

## 5. Amendments proposed for the 5771 deletion list

- Keep until step 3 above is done: `NONCE_MANAGER` handling, the `nonceKeys` RPC parameter and its test, pool keyed-nonce rules, `Mode::Assert` and its handling, the 8250 and 7906 vectors.
- Delete as before once callers have moved: signature-list code, `sigparam`/`sigdatacopy`, `evm2_frame.rs`, EIP-8298 adoption marks.
- Do not reuse mode 5.

## 6. Not verified here

The EIP texts at `2a8d5a46` and `7188434f` were not re-read for this note; the rows come from the in-repo pins, the `Profile` doc comments and the issue text. EIP-8272, 7851 and 8151 have no pin in this repo. The acceptance test for "kept vectors still decode and hash as before" does not exist yet and needs the batch build.
