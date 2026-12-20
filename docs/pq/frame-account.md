# Lab results 2026-12-06: a plain-EVM leanSPHINCS account as an EIP-8141 account

**Research only. Lab, not a performance claim.** Nothing here is in a shipping crate or in `bin/xone`
(`labs/pq/tests/no_ship.rs`); the fixtures are data. The parameter set is **provisional** (see
`lab-results-2026-12-06-leansphincs.md`). No text here says the scheme is secure, quantum resistant or ready.
No fork row, algorithm id or precompile is added. The EVM verifier is a second implementation of the same
scheme and is no audit of it.

## Update 2026-12-12: the account on the Hegotá payload

The fixtures and the pool tests were re-encoded for EIP-8141 as `hegota-devnet-0` runs it (ethereum/EIPs
`2a8d5a46`): the signature now travels in a PROOF frame for the protocol verifier `0x81a3` (21,200 gas, native),
and the account's VERIFY frame tests the claim with `HASCLAIM(0x81a3, key, TXPARAM 8)` and approves. The
`ARBITRARY` signature, `SIGDATACOPY` and the keyed nonce manager of the earlier payload are gone. The EVM
verifier below stays as part 1 and as the gas probe; a proof frame cannot call it (the pure context allows no
calls, and a proof frame's data cannot be read by a frame). What the current tests show:

- Valid: executes, gas used 384,800, which is the calldata floor (intrinsic execution 110,977, floor 384,800).
- A flipped signature byte, a short signature and a changed transaction are rejected with "proof frame claim does not
  hold"; an account holding another key is rejected with "VERIFY frame failed"; a replayed nonce with "nonce too low".
- The public pool admits the prefix when its frame limits plus the proof's 21,300 gas fit `MAX_VERIFY_GAS`
  (100,000) and refuses one gas above, so the cap no longer excludes this account. The earlier claim that the
  verifier does not fit the cap applies to the EVM verifier only.
- One test of the earlier design, `pool_refuses_the_real_verifier_prefix`, passed for the wrong reason on main: the
  VERIFY frame failed on retired opcodes, not on gas. It is replaced by `pool_admits_the_native_prefix_within_the_cap`.
- The warm EVM verifier call on the probe's own input is 137,156 gas inside and outside a frame.

The figures and the cap discussion in the sections below were measured on the earlier payload and are kept as
the record of that run; the list above is current. The signer is a Rust port of the lean-sphincs reference
(`ethereum/lean-sphincs` `e03316d`, STANDARD profile), test code only; its public key and signatures verify under the
shipping verifier (test `lab_signer_round_trips_through_the_shipping_verifier`).

## Pins

| What | Pin |
| --- | --- |
| Scheme | ethereum/EthLib `c4474ed422d83b6b735ef802ee43960abe1b788f` (the vectors are the 26 `verify` cases carried by leanEthereum/leanVM `92a97c919b2f2d6fe09853090b6b23f781ecec07`) |
| EVM verifier | slice-so/wallet `e249d5cfbfffc68c87df14a96e4b5aac553bfc7e`, `LeanSphincsVerifier.sol` (MIT); runtime code 1,943 bytes, keccak256 `9605490a...372d984c` (full value in `labs/pq/tests/frame_account.rs`), solc 0.8.36, optimizer 1,000,000 runs, EVM version osaka; rebuilt by `labs/pq/xcheck/frame-account/build-verifier.sh` |
| Older-revision vector | nconsigny/SPHINCs- `61b63f1aa07c630747db080f65fc5f9e23141d2d` (MIT), one vector of `leansphincs-layered-keccak-kat.json`, valid for the scheme before EthLib `dce7a2de` |
| Account | lab code assembled in `labs/pq/tests/frame_account.rs` (about 60 opcodes), not the SphincsFrameAccount of nconsigny/SPHINCs-, whose verifier is the older revision |
| EIP-8141 rules | this client's Bogota implementation (EELS `devnets/bogota/2` shape): `crates/xone-evm/src/frame.rs`, public pool `crates/xone-builder/src/txpool/frame.rs` |
| Host and tools | 13th Gen Intel Core i5-13500, Linux 6.8.0, rustc 1.100.1, forge 1.7.1; gas figures do not depend on the host |

## The account

The VERIFY frame targets the sender. Its code copies the transaction's one ARBITRARY signature
(`SIGDATACOPY`), STATICCALLs the verifier with the key held in its storage slot 0 and the transaction's
signature hash (`TXPARAM 8`), and runs `APPROVE` (both scopes) only when the verifier returns its success
selector. The signature bytes are elided from the signature hash, so the signature can cover it. A second frame (SENDER)
pays 1,000 wei to another account. The lab signer used to make the signatures is test code: seeded, not constant
time, no key hygiene.

## Step 1: the EVM verifier against the EthLib vectors

`cargo test -p pq-lab --test frame_account evm_verifier_passes_every_c4474ed4_case_and_rejects_the_older_revision`
runs the 26 vectors through the EVM verifier under the Bogota rules (the Hoodi spec plus the `bogota` time fork at
0): 25 give the expected answer (3 valid, 22 false or rejected input); the 26th (`verify_short_message`, a
31-byte message) cannot be passed through the verifier's `bytes32` interface. The lab Rust verifier agrees on the
same 25. The older-revision vector is rejected by both. The verifier returns `0xffffffff` for a bad input and
does not revert.

## State tests (`xone evm statetest`)

Eleven fixtures, `labs/pq/testdata/frame-account` (README there). All pass `xone evm statetest --state.eth`; the
test `pq_frame_account_fixtures` in `bin/xone` also checks the executor's text and, where the mapper has one, the
EEST exception name.

| Case | Result | Executor text | EEST name |
| --- | --- | --- | --- |
| valid | executes; gas used **514,538** | | |
| tampered signature (1 byte) | rejected | invalid frame execution: VERIFY frame failed | `TransactionException.TYPE_6_INVALID_FRAME_EXECUTION` |
| wrong length (7,739 bytes) | rejected | same | same |
| wrong key | rejected | same | same |
| transaction changed after signing | rejected | same | same |
| replayed nonce | rejected | nonce too low | `TransactionException.NONCE_MISMATCH_TOO_LOW` (the exception mapper of `bin/xone` has no entry for it; the text is checked, the name is only recorded) |

| Safe 2-of-3, one co-signer (below) | executes; gas used **518,778**; the Safe pays 1,000 wei | | |
| Safe, PQ signature tampered | rejected | invalid frame execution: VERIFY frame failed | `TransactionException.TYPE_6_INVALID_FRAME_EXECUTION` |
| Safe, no co-signer | **included, not rejected**: the SENDER frame reverts; gas used 512,634 | | none (the transaction is valid) |
| Safe, co-signer that is not an owner | included, not rejected: the SENDER frame reverts; gas used 518,778 | | none |

The state roots are this client's own: no second client here runs EIP-8141 frames (the geth on the build host is a
release without it). A rejected case's root is the untouched pre-state's.

### Gas

| Quantity | Value | Kind |
| --- | --- | --- |
| Intrinsic gas of the valid transaction | 142,922 | arithmetic: 12,000 + 2 x 475 + 100 + 6,000 + 4 x (8 + 7,740 x 4) |
| Calldata floor | 514,538 | arithmetic: 19,050 + 16 x 4 x (2 + 7,740), that is 64 gas per signature byte |
| Gas used by the valid transaction | 514,538 | lab: equals the floor, so the floor decides |
| One warm verifier call inside a frame (probe, two GAS reads around the STATICCALL) | 137,096 | lab |
| Same call sequence, no frame opcodes, Osaka rules and Bogota rules | 137,156 and 137,156 | lab |
| Same, in Foundry (Osaka rules), two GAS reads only | 137,159 | lab |
| Same, in Foundry with Solidity around the call | 138,746 | lab: the figure of `lab-results-2026-12-06-leansphincs.md`; the extra 1,587 is the measuring wrapper, not the verifier |

The 60-gas gap is the input, not the frame (lab). The verifier's own gas depends on the signature and the
message it checks: the plain probe on three other messages signed by the same key gives different figures,
spread over more than the gap. The plain figure of 137,156 is for the known answer; the in-frame probe checks
the frame transaction's own signature, a different input. The test `in_frame_gas_gap_is_the_input_not_the_frame`
runs the plain probe (no frame opcodes, Osaka and Bogota rules) on exactly that key, signature hash and
signature and gets 137,096, the in-frame figure to the unit, so no frame gas accounting effect is needed to explain the gap.
The test pins the plain side to the recorded in-frame figure and fails if the verifier's
gas for that input changes; the live in-frame run itself is checked to the unit too (137,096, lab, not a performance claim). The 63 against Foundry (137,159) is mostly the same effect
(Foundry runs the known answer, which gives 137,156 here); the remaining 3 gas between Foundry and this client
on the same input is not explained further and stays inside the 5-gas tolerance of
`warm_verifier_call_gas_under_osaka_and_bogota`. Their README says about 140,000 for the verifier (their claim,
not verified by us; this is in line with it).

## Safe 2-of-3 owner flow

Fixtures `safe_*.json`; the contract is lab code assembled in `labs/pq/tests/frame_account.rs` (`safe_code`), in the
shape of a Safe, not the Safe contract.

- Owners: the PQ account (the transaction sender, storage slot 0) and two ECDSA co-signers (slots 1 and 2); threshold 2.
- VERIFY frame: as above, one leanSPHINCS signature over the transaction's signature hash.
- SENDER frame: the account calls the Safe with `to | value | co-signatures`. The Safe counts the PQ owner when it is
  the caller (so only after the VERIFY frame approved), plus each ECDSA co-signature over
  `keccak256(safe | nonce | to | value)` that recovers to a co-signer, in strictly rising signer order. Below 2 it
  reverts; otherwise it pays `to` and raises its nonce. The Safe's hash does not cover the transaction, so a
  co-signature is not bound to this transaction or chain beyond the Safe's address and nonce.
- The co-signatures sit in the SENDER frame data, which the signature hash covers (only VERIFY frame data is
  elided), so the PQ signature commits to them.

Results (`xone evm statetest --state.eth`, test `pq_frame_account_fixtures`): the recipient and the Safe nonce
are checked after each case.

- Valid: the recipient gains 1,000 wei, the Safe nonce goes 1 to 2, one transfer log from the Safe.
- PQ signature tampered: rejected before any SENDER frame runs; the state is the pre-state.
- **A missing co-signer is not a rejection.** The PQ signature is good, so the VERIFY frame approves and the sender
  accepts the fee; the Safe then reverts the SENDER frame. The transaction is included with a failed frame, the
  recipient and the Safe nonce are unchanged, and no transaction exception name exists for it. The sender account
  pays the transaction's gas (here the calldata floor). A pool that wants to refuse this before inclusion has to
  check the co-signatures in the validation prefix, which this flow does not do. The same holds for a signature
  by a key that is not an owner.
- Gas used is the same for the valid case and the stranger case (518,778): the calldata floor decides, so the Safe's
  own execution gas is not visible in it. The three cases differ by arithmetic: 512,634 = 514,538 - 6,000 (no value
  in the SENDER frame) + 4,096 (64 bytes of frame data at 64 gas per byte); the 96 extra signature bytes add 6,144.

Gas figures here: lab, not a performance claim; host and tools as in Pins, run on a tree based on the main branch of 2026-12-07.

Not covered: two ECDSA co-signers together (the loop reads up to two signatures, the fixtures use one), Safe
signature types other than ECDSA, module and guard logic, and a Safe that holds a PQ key of its own.

## Public pool

`cargo test -p pq-lab --test frame_account` runs the real simulator of the pool (`simulate_prefix`) in memory.

CI runs `cargo test -p pq-lab` in the non-required `pq-lab` job of `.github/workflows/ci.yml`; the named ignored checks run in the `pq-lab-nightly` job.

- **The pinned-parameter verifier does not fit `MAX_VERIFY_GAS`.** The verifier alone needs about 137,000 gas, the
  cap is 100,000 (less 100 for the ARBITRARY signature). A frame gas limit above the cap is refused by size
  ("validation gas above the mempool limit"); a limit inside it runs out of gas in the verifier and the prefix is
  refused ("VERIFY frame failed"). So the valid prefix of this account is **not admitted** by the public pool of
  this client, which follows the EIP's 100,000 cap. A transaction that does not go through the public pool (a
  builder that takes it directly) executes (above). A verifier that fits needs a cheaper construction or a
  precompile, which is a protocol decision, not made here. MAX_VERIFY_GAS is kept at the EIP-8141 value of 100,000;
  it is not raised for this account; the follow-up path is the PROOF-frame claim of the EIP-8141 mode-3 frame (tracked privately).
- The real verifier in the real account obeys the trace rules: simulated with a 400,000 frame limit (no cap check)
  it reaches approval with no banned opcode, no read outside the sender's storage and no write; the tampered, short
  and altered cases fail the same simulation.
- With a **stand-in verifier** (accepts everything, costs almost nothing), which tests the pool and not the
  verifier: the valid prefix with a 7,740-byte signature is admitted; a second transaction of the same sender (another
  nonce key) is refused ("one pending frame transaction per sender"); an account with a banned opcode
  is refused ("banned opcode"); a verifier that reads its own storage is refused ("storage read outside the sender").

## Sizes and the gas cap

- The signed transaction is 7,838 bytes, under `TX_MAX_SIZE` (131,072 bytes); the pool decodes one with a
  7,740-byte signature (stand-in test above).
- Intrinsic gas and the floor match the arithmetic above; `TX_MAX_GAS_LIMIT` (16,777,216) is checked at its edge:
  a frame limit that makes `intrinsic + execution gas` exactly the cap is valid, one more is refused as
  "frame gas greater than the cap".

## What this does not establish

- No audit of the EVM verifier or the account, no formal proof, no review of the scheme. The parameter set is
  provisional and a change makes the bytecode, vectors and numbers obsolete.
- The signatures come from a lab signer written for this test (test code, deterministic seed). It shows that two
  verifiers accept what it signs; it is not a wallet and not evidence of signer safety.
- State roots and logs hashes are this client's own. No second client ran the frames. The only cross-check is the
  verifier gas, measured in Foundry (not an EIP-8141 client).
- The account is lab code. Its handling of nonces is the protocol's; it has no key rotation, no recovery and no
  replay protection of its own.
- The Safe flow is a lab prototype of the shape only (see its section): its co-signatures are not checked before
  inclusion, and the Safe contract is not the audited Safe.
- No mainnet or security claim; the account checks one leanSPHINCS signature, a post-quantum signature scheme with a provisional parameter set; no fork block is set.

## Reproduce

```
cargo test -p pq-lab --test frame_account -- --nocapture
cargo test -p xone --bin xone pq_frame_account_fixtures
target/debug/xone evm statetest --state.eth labs/pq/testdata/frame-account/valid.json
labs/pq/xcheck/lean-sphincs/run.sh          # Foundry, needs network
labs/pq/xcheck/frame-account/build-verifier.sh
```
