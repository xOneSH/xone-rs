# Proposal A2: a delay-and-guardian smart account on EIP-8141 frames

**This is research. It does not change the network and it activates nothing.** The account below is a lab contract. It runs only through `xone evm statetest` on the Bogota test rules (EIP-8141 frame transactions). No XDC network enables frame transactions, no fork row exists for them, and no PQ id or library is involved. Nothing here claims quantum resistance or a safe account.

Source of the idea: Eli Ben-Sasson's post "Starknet L1: Post-Quantum Money" and the article it links, read 3 Dec 2026 (https://x.com/EliBenSasson/status/2128529650976473282). What we say about that design comes from the article; the StarkWare code was not published when this was written. Not verified by us.

Pins: frame-transaction rules are the execution-specs `devnets/bogota/2` rules as implemented in `crates/xone-evm/src/frame*.rs`; the Falcon-512 draft gas is from [`../precompile-lab.md`](../precompile-lab.md); sizes are from [`../pq-tx-type.md`](../pq-tx-type.md) and [`../hybrid.md`](../hybrid.md). Build: xOneRS `main` of 6 Dec 2026, debug build, 13th Gen Intel Core i5-13500, Linux 6.8. The commit id is in the pull request; this tree's own ids cannot appear in published docs.

## 1. What the account does

One contract, 336 to 409 bytes of EVM code depending on the signature check. The owner signs a frame transaction; the account decides in its VERIFY frame whether the transaction may run.

| Selector (first calldata byte) | Function | Who may call |
| --- | --- | --- |
| `0x01` | VERIFY: check the frames, check the signature, `APPROVE` payment and execution | the VERIFY frame only (`APPROVE` reverts anywhere else) |
| `0x02` `queue(to, value)` | record a payment with ready time = now + delay | the account itself (a SENDER frame) |
| `0x03` `cancel(id)` | clear a pending payment | the account itself, or the guardian |
| `0x04` `execute(id)` | pay a pending payment once `now >= ready + alert extra` | anyone (funds go only to the stored `to`) |
| `0x05` `pay(to, value)` | pay at once when `value <= cap` | the account itself |

Storage: slot 0 key (owner address, or `keccak256` of a PQ public key), 1 delay, 2 guardian, 3 cap, 4 alert feed (0 = not subscribed), 5 extra delay, 6 queue counter, then three slots per pending payment (`to`, `value`, ready time).

**The VERIFY frame limits the transaction.** Every frame after VERIFY must be a call of the account to itself with no value (`FRAMEPARAM` target and value, in a loop). Without this a stolen owner key signs a SENDER frame that sends all funds at once, and the delay protects nothing. With it, the key can only call the five functions above, so money leaves through `queue` then `execute`, or through `pay` up to the cap.

**The alert feed.** The account may name one feed contract (opt-in; slot 4). At `execute` it makes one `STATICCALL` (30,000 gas); a 32-byte non-zero answer adds the extra delay to the ready time. A feed cannot cancel, cannot spend and cannot raise the delay above ready + extra: after that time `execute` succeeds whatever the feed says. A feed that reverts, runs out of gas or answers with another length counts as quiet, so a broken feed cannot freeze the account.

**The small-payment cap.** `pay` skips the delay up to a cap that the owner set. This is the answer to the thread reply that a per-transfer delay does not suit many small payments. It is the cap only: the owner still signs each payment, and the cap is per call, so one transaction of 63 SENDER frames can pay 63 times the cap, and nothing limits the number of transactions. A rolling budget is not built (section 6).

## 2. Eli Ben-Sasson's four rules, mapped to an EL feature

Rules as the article states them (the issue summary, not verified by us): simplicity, deliberation, agility, vigilance.

| Rule | EL feature in this lab | Fork needed |
| --- | --- | --- |
| Simplicity (less code) | The policy lives in one small contract, not in the protocol. The only protocol rule used is EIP-8141 itself. | EIP-8141 is a fork (it adds a transaction type and opcodes). The contract needs none. |
| Deliberation (a user-set delay before a transfer is final) | `queue`, `execute`, `cancel`; the VERIFY guard that forces payments through them | None beyond EIP-8141. The same queue works as an ordinary contract wallet today; frames only remove the bundler and let VERIFY use any scheme. That statement is design reasoning, not tested here. |
| Agility (several signature schemes, migrate if one breaks) | The signature check is the account's own code: protocol ECDSA (frame scheme 1), ECDSA in the contract, and two PQ-shaped checks (section 4) | None for a verifier written in EVM, whose cost for a hash-based scheme is not measured. A cheap Falcon-512 or ML-DSA check needs the precompile drafts (EIP-8052, EIP-8355), which are a fork. |
| Vigilance (opt-in security teams lengthen the delay) | The alert feed | None |

So no rule needs a fork that EIP-8141 does not already need, except a cheap PQ verifier, which needs a precompile. EIP-8141 has no activation height anywhere we run; that is for the owner (`../apothem-activation.md`).

The design difference from Starknet L1, from the article: there the delay is a rule of the chain for every user; here it is a property of one account that its owner chooses. An account that does not use this contract gets none of it.

## 3. Test: 19 cases through `xone evm statetest`

Fixtures: `conformance/vectors/statetest/bogota-delay-guardian/` (the Hegotá frame payload: a PROOF frame first, no `SIGPARAM`), made by `labs/pq/delay_guardian/gen.py` with public test keys. Run by `cargo test -p xone --bin xone statetest_runs_the_delay_guardian_account`. A fixture's root is the root the build under test computed; the generator also asserted each case's receipt status, rejection and post state (payee balance, pending slot) from the executor's receipts and post alloc before it wrote the file. A rejected transaction leaves the state untouched.

| Case | What it shows | Result |
| --- | --- | --- |
| `queue_by_owner` | owner queues 1,000; delay 3,600 s at time 1,000 | ready time 4,600 stored, nothing paid |
| `execute_after_delay` | ready time passed | payee gets 1,000 |
| `execute_before_delay` | not ready | execute frame reverts, payee 0 |
| `execute_with_alert_on` | ready time passed, feed answers on | execute reverts |
| `execute_alert_on_after_extra` | feed on, now = ready + 86,400 | paid: a feed only delays |
| `execute_with_alert_off` | feed subscribed, quiet | paid |
| `owner_cancels` | owner cancels | pending cleared, payee 0 |
| `guardian_cancels` | plain type-2 transaction from the guardian | pending cleared |
| `stranger_cannot_cancel` | any other account | reverts, pending kept |
| `pay_under_cap` / `pay_over_cap` | cap 2,000; pay 2,000 and 2,001 | paid; reverts |
| `verify_refuses_direct_transfer` | SENDER frame that sends value to the payee | transaction rejected at VERIFY |
| `verify_refuses_call_to_other` | SENDER frame that calls another address | transaction rejected at VERIFY |
| `verify_wrong_signer` | valid signature by a non-owner | transaction rejected |
| `verify_ecdsa_key_from_frame_data` and `_wrong_key` | the VERIFY frame's data names the key; the proof frame tests the secp256k1 claim (`0x81a1`). A contract verifier cannot reach ECRECOVER in the pure context | queue works; wrong key rejected |
| `verify_falcon_stub` and `_wrong_key` | Falcon-512 shaped VERIFY (stub verifiers) | queue works; wrong key rejected |
| `verify_xmss_stub` | leanXMSS shaped VERIFY (stub verifier) | queue works |

Mutation check: changing the stored ready time of `execute_before_delay` in the fixture (5,000 to 999, so the payment would be paid) makes the test fail; restoring it passes.

## 4. VERIFY gas by signature scheme

**Section 4 was measured on the earlier payload (`SIGPARAM`, `SIGDATACOPY`, ARBITRARY signature) and is kept as that record.** On the Hegotá payload the transaction gas of the committed cases is: `queue_by_owner` 463,349; `execute_after_delay` 221,950; `execute_before_delay` 27,744; `execute_with_alert_on` 30,310; `owner_cancels` 47,432; `pay_under_cap` 218,826; `pay_over_cap` 29,856; `verify_ecdsa_key_from_frame_data` 463,748; `verify_falcon_stub` 517,536; `verify_xmss_stub` 573,408; `guardian_cancels` 42,963; `stranger_cannot_cancel` 17,361 (from `xone evm t8n`, one run; lab, not a performance claim).

Gas is deterministic for a build. **Lab, not a performance claim**: it is gas, not time, from a debug build, one run; the signatures are deterministic, so the fixtures regenerate byte for byte.

| VERIFY check | VERIFY frame execution gas | Source |
| --- | --- | --- |
| ECDSA, protocol scheme 1 (`SIGPARAM` signer compared with the key) | 2,399 | measured; the transaction also pays 2,800 for the scheme (the implementation's constant) |
| ECDSA in the contract (arbitrary signature, ECRECOVER precompile) | 8,711 | measured |
| Falcon-512 shape, stub verifiers | 9,333 | measured with stubs |
| Falcon-512 shape, draft precompile gas | about 6,427 | arithmetic: 9,333 minus 2 stub calls at 3,000 cold access, minus the stub bodies (16 and 90), plus 2 warm accesses at 100, plus 3,000 draft gas (1,000 hash-to-point and 2,000 core, [`../precompile-lab.md`](../precompile-lab.md)) |
| leanXMSS shape, stub verifier | 5,996 | measured with a stub |
| leanXMSS without the verifier call | about 2,980 | arithmetic: 5,996 minus one cold access (3,000) minus the stub body (16). **The cost of a real leanXMSS verifier is not measured and not estimated here.** |

The Falcon and leanXMSS accounts commit to the key (`keccak256(pk)`, and the 32-byte key), copy the signature payload from the transaction (`SIGDATACOPY`), and call stubs that return success. The stubs prove sizes, memory use and plumbing; they verify nothing, so the wrong-key cases fail only on the key commitment. The Falcon payload is a 897-byte key plus a 666-byte signature; the call shapes follow the two-call split of EIP-8052 (second call input 2,458 bytes). The leanXMSS payload is a 32-byte key plus a 2,404-byte signature (lab sizes, [`../hybrid.md`](../hybrid.md)).

Whole-transaction gas, measured (it includes the intrinsic cost and the state-gas reservation):

| Case | Frame 2 execution gas | Frame 2 state gas | Transaction gas |
| --- | --- | --- | --- |
| `queue_by_owner` (4 new slots) | 50,851 | 391,680 | 462,420 |
| `execute_after_delay` (new payee account) | 40,952 | 183,600 | 221,021 |
| `execute_before_delay` (reverts) | 4,497 | 0 | 24,198 |
| `execute_with_alert_on` (reverts, feed read) | 9,680 | 0 | 29,381 |
| `owner_cancels` | 38,659 | 0 | 46,688 |
| `pay_under_cap` (new payee account) | 14,408 | 183,600 | 217,897 |
| `verify_ecdsa_in_contract` (queue) | 50,851 | 391,680 | 465,712 |
| `verify_falcon_stub` (queue) | 50,851 | 391,680 | 509,114 |
| `verify_xmss_stub` (queue) | 50,851 | 391,680 | 564,986 |

Arithmetic on the state gas: 4 new slots at 64 bytes at 1,530 gas per state byte is 391,680; a new account at 120 bytes is 183,600. The Falcon and leanXMSS queues cost 46,694 and 102,566 gas more than the protocol-ECDSA queue; that is the signature bytes in the transaction, as measured. The guardian cases are ordinary type-2 transactions (42,963 and 17,361 gas).

## 5. What the test does not establish

- The frame rules are a draft on a devnet branch. A rule change moves these numbers.
- The Falcon and leanXMSS verifiers are stubs. No real PQ signature is checked anywhere in this lab; the lab verify precompiles stay out of the EVM.
- No mempool rule is tested. EIP-8141 limits what a VERIFY frame may touch before a node relays the transaction; the guard loop reads frame fields and one storage slot, and whether a node would accept it is unproven.
- The contract has had no audit and no adversarial test beyond the cases above. It is a model for gas and for the shape of the policy.
- No reentrancy case, no failed-payee case, no queue-full case.
- Time comes from the block timestamp, so a proposer moves "now" by the protocol's allowed drift.

## 6. Known gaps in the lab account

- The delay, guardian, feed and cap are fixed at setup. A real account must change them only through the delayed path; otherwise a stolen key shortens its own delay.
- The cap is per call, not a rolling budget (section 1).
- The pre-signed limit that the thread asked for is a separate low-power key (an agent) that may pay up to the cap and nothing else. The lab has the cap and one owner key; the second key is a second VERIFY branch (key id in the frame data, exactly two frames, a `pay` call under the cap) and is not built.
- The guardian is one address. A guardian that is itself a smart account works, but no case covers it.
- An alert feed is trusted for lateness only; who runs feeds, and how a user picks one, is outside the EL.

## 7. Left

- Item 3 of the source issue: compare with the Starknet L1 code. It waits for StarkWare to publish the code.
- Item 4: the hash of the hybrid KEM combiner. It is a decision for the owner.
- Any fork row for EIP-8141 or a PQ precompile: owner.
- A real PQ verifier cost (EVM or precompile) for leanSPHINCS and leanXMSS: lab work in the leanSPHINCS verifier and EVM account issues.

## 8. Commands that were run

```text
cargo build -j2 -p xone
python3 -I labs/pq/delay_guardian/gen.py write target/debug/xone conformance/vectors/statetest/bogota-delay-guardian
xone evm statetest --state.eth conformance/vectors/statetest/bogota-delay-guardian/queue_by_owner.json
cargo test -j2 -p xone --bin xone statetest_runs_the_delay_guardian_account
```

The `write` step needs `eth-account`, `eth-keys`, `eth-utils` and `rlp` for Python. It checks each case's receipt status, rejection and post state with `xone evm t8n --state.fork Bogota --state.eth`, then confirms the root with `xone evm statetest --state.eth`. The fixtures are the committed result and regenerate byte for byte.
