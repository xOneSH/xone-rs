# Post-quantum readiness, track A

Work item the PQ track A crypto inventory and interfaces issue: cryptographic inventory, threat model and versioned crypto interfaces. Where PQ is active: on QNet (chain 5051, devnet) only. The ML-DSA-65 (`0x0113`) and SLH-DSA-SHA2-128s (`0x0115`) verify precompiles are active there from `pqBlock` 1801 ([precompile-devnet.md](precompile-devnet.md)). From `pqConsensusBlock` 2700 every QNet seal, vote, timeout and QC carries a hybrid ECDSA plus ML-DSA-65 signature ([hybrid.md](hybrid.md), [qc-format.md](qc-format.md)). QNet validators run the hybrid RLPx handshake ([hybrid-kem.md](hybrid-kem.md)). User transactions on QNet stay ECDSA: QNet sets no `pqTxBlock` ([pq-tx-type.md](pq-tx-type.md)). Nothing is active on XDC mainnet, Apothem, Ethereum or any other network, and the default release build turns nothing on. Everything else in this directory is research and compatible interface work. The no-activation rule below covers the default release build and every network except QNet.

The goal is post-quantum research and migration groundwork under stated assumptions, not a guarantee: no language and no single library can promise resistance to all future attacks.

## No-activation rule

1. Nothing in this directory or in `crates/xone-primitives/src/crypto.rs` activates a new algorithm. `AlgorithmId::Secp256k1Keccak = 1` is the only valid value; every other id, including the experimental range `0xF000..=0xFFFF`, is an error. A test (`crates/xone-primitives/tests/activation_callers.rs`) fails if a shipping source file outside its `ALLOWED` list names `verify_hybrid` or `PqVerifier`; it is a text scan, not a proof. The list holds the definition, its re-export, and the devnet slice of type `0x50` (`docs/plans/decisions/3851.md`): `pq_tx.rs` in `xone-primitives`, which takes the verifier and the activation predicate as arguments, and `pq_devnet.rs` in `xone-executor`, which builds only with that crate's default-off `pq-devnet` feature (not enabled by `bin/xone`) and acts only when `XdcRules::pq_tx` is set, which no chain spec row does.
2. A single client cannot activate incompatible rules. A PQ change is a separate, versioned, coordinated proposal with a written specification, review, an independent audit, vectors that pass in at least two independent clients, a multi-client devnet run, wallet and signer readiness, and a governance decision (Gate Q in the `xone-rs-pq-readiness` skill).
3. The wire and consensus freeze of the compatible rebuild (plan B10) stays.
4. Lab implementations of PQ schemes live in the non-shipping crate `labs/pq` (tests and the `pqkey` binary). The interface modules `crypto_hybrid.rs` and `pq_tx.rs` in `xone-primitives` and `pq_keystore.rs` in `xone-signer` contain no PQ library and stay inert while `never_active` holds. The only PQ libraries in a shipping crate are the optional `ml-dsa` (ML-DSA-65, precompile 0x0113) and `fips205` (SLH-DSA-SHA2-128s, precompile 0x0115), both behind the default-off `pq-devnet` feature of `xone-evm`, a decided devnet-only change. CI checks the release dependency tree with `ci/check-release-tree.sh`; run the local dependency checks with `cargo test --locked -p pq-lab --test no_ship`. The `activation_callers` test (rule 1) guards the callers of `verify_hybrid` and `PqVerifier`.
5. Claims about security, size or speed cite a pinned source or a measurement with its inputs. Arithmetic is labelled as arithmetic.

## Documents

| File | What it is | Issue |
|---|---|---|
| [`inventory.md`](inventory.md) | One row per cryptographic use and authority: 56 on-chain rows (T01-T56) and 18 planned rows (P01-P18), each with algorithm, key owner, public-key exposure, message domain, consensus-critical flag, and geth file and line at the pin; section E and [`ci/crypto-assets.toml`](../../ci/crypto-assets.toml) hold the machine-readable CBOM source | the PQ track A crypto inventory and interfaces issue |
| [`threat-model.md`](threat-model.md) | Harvest-now-forge-later per signature class, exposed and reused keys, legacy balances, downgrade paths, standards state with errata, and the decisions left to Track B | the PQ track A crypto inventory and interfaces issue |
| [`hash-assessment.md`](hash-assessment.md) | Every hash use from the inventory with the NIST IR 8547 ipd category where NIST gives one for the exact function; Keccak-256 against FIPS 202 SHA3-256; the 160-bit address truncation; a verdict per row, "sourced" or "not assessed" | the hash strength issue |
| [`precompile-lab.md`](precompile-lab.md) | EIP-8355 ML-DSA and EIP-8052 Falcon-512 verify precompiles in the lab build: vectors, time per call, gas against ECRECOVER | the PQ verify precompile measurement issue |
| [`lab-results-2026-11-27-leanvm.md`](lab-results-2026-11-27-leanvm.md) | leanXMSS sign and verify, and leanVM aggregation proofs for 8 to 108 signers at the pq-devnet-0 pin, against the list QC | the leanXMSS aggregated-QC option issue |
| [`lab-results-2026-12-06-pqsb.md`](lab-results-2026-12-06-pqsb.md) | PQSB introspection signatures (Construction 1) measured, and a W-OTS one-time-key vault under XDC mainnet EVM rules against an ECDSA vault: gas, sizes, time | the PQSB experimental issue |
| [`lab-results-2026-12-06-leansphincs.md`](lab-results-2026-12-06-leansphincs.md) | leanSPHINCS lab verifier at the EthLib `c4474ed4` pin: 26 known answers, tamper cases, a second implementation, verify time, size and gas arithmetic. Parameter set provisional | the leanSPHINCS lab verifier issue |
| [`lab-results-2026-12-07-digest-options.md`](lab-results-2026-12-07-digest-options.md) | Digest options A, B, C of the hybrid decision record built in the lab and checked against ACVP pure, pre-hash and external-mu samples, `fips204` and the EIP-8355 lab precompile; bytes and gas arithmetic. Owner decision; not chosen | the digest category issue |
| [`lab-results-2026-12-07-hybrid-separability.md`](lab-results-2026-12-07-hybrid-separability.md) | Which modelled verifier accepts one half cut out of a hybrid signature (domain-tag context, empty context, the lab EIP-8355 precompile, `ecrecover`). Records outcomes; picks no fix | the hybrid signature separability issue |
| [`frame-account.md`](frame-account.md) | A plain-EVM leanSPHINCS account as an EIP-8141 account: the EVM verifier against the EthLib vectors, state tests (valid, tampered, wrong length, wrong key, replayed nonce), gas, public pool rules, sizes, and what the tests do not establish. Lab only | the EIP-8141 leanSPHINCS account issue |
| [`timeline-inputs.md`](timeline-inputs.md) | The inputs of the migration-time test `X + Y < Z`: X per surface, the inputs for Y, and Z as open. Sets no date and adopts no forecast | the ECDLP estimate and timeline inputs issue |
| [`algorithm-ids.md`](algorithm-ids.md) | Reserved algorithm ids, including the 4 Dec 2026 rename of `0x0004` to SHAKE and its return to SLH-DSA-SHA2-128s on 7 Dec 2026 and the provisional reservation of `0x0006` as `leanXMSS-Keccak256-2L16`. Every reserved id is refused until a hard fork | the hash-based signatures issue |
| [`scheme-registry.md`](scheme-registry.md) | The one table of reserved PQ signature schemes (`pq_scheme::SCHEMES`), the devnet verifiers that read it, and the multi-scheme aggregate bundle with its commitment and verify | the multi-scheme PQ registry issue |
| [`builders.md`](builders.md) | Three dependency checks for builders and the read-only `ecrecover` census over a dump file | the builder guidance and census issue |
| [`hybrid.md`](hybrid.md) | Hybrid signature encoding and size arithmetic for the reserved ids, including leanXMSS QC and round sizes | the hash-based signatures issue |
| [`pq-tx-type.md`](pq-tx-type.md) | Typed-transaction authority-byte and first-use arithmetic; stateful schemes are not account schemes | the hash-based signatures issue |
| [`key-tooling.md`](key-tooling.md) | proposed PQ key derivation rule, lab `pqkey` tool, off-chain message domains | the key tooling issue |
| [`keystore.md`](keystore.md) | PQ keystore rules: named reserved ids; a stateful id is not storable | the hash-based signatures issue |
| [`kat-sources.md`](kat-sources.md) | Pins for the lab known-answer vectors; NIST ACVP samples stay private | the hash-based signatures issue |
| [`../../crates/xone-primitives/src/crypto.rs`](../../crates/xone-primitives/src/crypto.rs) | `AlgorithmId`, `Domain`, `Signature`, `Signer`, `Verifier`, and `Secp256k1Verifier` wrapping the existing `ecrecover` | the PQ track A crypto inventory and interfaces issue |
| [`standards.md`](standards.md) | FIPS 203/204/205, SP 800-208/230, IR 8547, errata status | the PQ standards register and cost lab issue |
| [`implementations.md`](implementations.md) | implementation-assurance register (lab inputs until reviewed) | the PQ standards register and cost lab issue |
| [`lab-results-2026-11-11.md`](lab-results-2026-11-11.md) | single-host cost measurements under docs/perf.md, not targets | the PQ standards register and cost lab issue |
| [`bandwidth-model.md`](bandwidth-model.md) | tx, vote and QC fan-out arithmetic, no aggregation assumed | the PQ standards register and cost lab issue |
| [`apothem-activation.md`](apothem-activation.md) | Apothem activation spec: Gate Q entry, Unscheduled fork rows, registration window, hybrid QC rule, mixed versions, rollback and stop criteria; no fork block set | the PQ fork activation plan |
| [`hybrid-kem.md`](hybrid-kem.md) | Hybrid RLPx key establishment: BEP-708 RLPx v5 lab model (HKDF, SP 800-56C Rev. 2), removal of the old `xpq` capability, and the no-fallback rule | the PQ hybrid handshake issue |
| [`lab-results-2026-11-17-mlkem.md`](lab-results-2026-11-17-mlkem.md) | ML-KEM-768 and whole hybrid handshake timings, single shared host, not targets | the PQ benchmark plan |
| [`qc-format.md`](qc-format.md) | hybrid vote and QC byte format, validity rules, lab QC verifier behind `PqVerifier`, measured QC verify time | the PQ masternode signatures issue |
| [`qc-size-decision.md`](qc-size-decision.md) | interim decision record: keep the hybrid list with the byte cap, cost the sidecar first, reject committee subsets; final pick waits for devnet numbers | the QC size issue |
| `labs/pq/profile-smoke/BYTE-BUDGET.md` (lab record, not in the public tree) | Byte-budget receipt of inline XDPoS certificates for the two B0 profiles (ECDSA + leanXMSS, ECDSA + ML-DSA-65): vote, timeout, QC, TC, SyncInfo, header with seal and header response, encoded by the production encoders and set against the cap in force, with PASS or HOLD per path. Pinned by `crates/xone-net/tests/xdpos_pq_byte_budget.rs` | the inline XDPoS PQ certificate byte-budget issue |
| [`participation-accounting.md`](participation-accounting.md) | Where the V2 reward and penalty engines still read classical 0x89 sign transactions under hybrid consensus, what a forged coinbase ECDSA key gains, why QC signers alone cannot replace the parole and standby counts, and the options compared; pinned by `crates/xone-consensus/tests/pq_participation.rs`. No rule changes | the PQ participation accounting issue |
| [`cost-lab-plan.md`](cost-lab-plan.md) | Measurement plan for the PQ cost lab | the PQ standards register and cost lab issue |
| [`lab-results-2026-12-07-slh-dsa-192s.md`](lab-results-2026-12-07-slh-dsa-192s.md) | Raw size and timing measurements for SLH-DSA-SHAKE-192s in the lab | the PQ standards register and cost lab issue |
| [`lab-results-2026-12-15-leanxmss160.md`](lab-results-2026-12-15-leanxmss160.md) | Parameters, sources and key build cost of the 160-bit leanXMSS lab profile (144 vs 160) | the 160-bit leanXMSS lab profile |
| [`proposals/README.md`](proposals/README.md) | Index of the PQ track B research proposals | the PQ account and transport migration research issues |
| [`precompile-devnet.md`](precompile-devnet.md) | Devnet decision on PQ verify precompiles, including addresses and input layouts | the PQ verify precompile issue |
| [`networks-compare.md`](networks-compare.md) | Chains 5051 to 5059: scheme, sizes, measured headers, activation, fee rule, and sync | comparison note |
| [`eth-aligned-network-proposal.md`](eth-aligned-network-proposal.md) | Profile adopted on 16 Dec 2026 for the next signature network: Hegota frame accounts, leanXMSS votes, EIP-8051 as a precompile | adopted 16 Dec 2026 |

## How the work items connect

- **The PQ track A crypto inventory and interfaces issue.** Inventory, threat model, interfaces. Acceptance: inventory complete, threat model written, interface with algorithm id and domain tag, current secp256k1 the only active implementation, current vectors unchanged. The vector test `crypto_interface_matches_seal_path_and_geth` in `crates/xone-primitives/tests/vectors.rs` runs every header vector (Apothem and net2040, 2,500 headers) through `Secp256k1Verifier` and requires the same signer as `v1_signer` and `v2_signer` and as the geth-XDC signer recorded in the vector.
- **the PQ standards register and cost lab issue, track A.** Pinned standards, implementation-assurance register and cost lab. It takes the standards table and the open questions Q1 and Q2 in `threat-model.md` and the QC-size arithmetic (section 8), and turns arithmetic into measurements with host, CPU and commit.
- **the PQ account, wallet and validator migration research issue, track B research.** Account, wallet and validator signature migration. It takes `threat-model.md` sections 3 to 5, 7, 8 and the item list in section 9, and the rows T01-T22, P01-P06.
- **the PQ transport, history, bridges and release research issue, track B research.** Transport identity, checkpoints and history, bridges, release signing. It takes sections 4 (item 3), 6, 8, 9 and the rows T26-T30, T42-T47, P07-P10.
- **Blocked by the pinned XDC rule register issue** (rule register). **Related:** the authenticated bootstrap anchor issue (authenticated bootstrap anchor), the keystore and remote-signer issue (key custody), the release packaging and operator docs issue (release; the release key must be recorded in the inventory when it exists), the signer anti-equivocation state issue (signer safety).

See the [inventory](inventory.md) for remaining unknowns and [threat model section 9](threat-model.md#9-what-track-b-must-decide) for questions Q1 to Q5.

## Interface summary

- `Signer::sign(domain, digest) -> Signature` and `Verifier::recover(domain, digest, &Signature) -> Address`. A `Signature` carries its `AlgorithmId`; a verifier never infers the algorithm from byte length.
- `Domain` has one variant per message domain in the inventory. For secp256k1 the domain is ignored, so every signed and verified byte is today's byte. `Domain::tag()` gives a stable ASCII context for algorithms that bind one (FIPS 204 allows up to 255 bytes).
- `recover` is shaped for recoverable ECDSA. The hybrid verifier uses `PqVerifier` to verify PQ signatures against a registered public key.
- Not covered by the `Secp256k1Verifier` wrapper: the low-S rule geth applies to transactions and V2 certificates and the 7702 authorization checks. See the inventory notes for the geth lines. For hybrid signatures `verify_hybrid` applies the low-S rule (`s` in `1..=N/2`, `v` in {0, 1}) to the secp256k1 part before the wrapper is called; see the Malleability section of [hybrid.md](hybrid.md).
- Files changed outside the issue's `crypto*` path glob, by instruction of the task: `crates/xone-primitives/src/lib.rs` (module and re-exports) and `crates/xone-primitives/tests/vectors.rs` (reuse of the vector harness). `seal.rs` was unchanged by that task. Its public API later gained `is_low_s`, `SECP256K1_N` and `SECP256K1_HALF_N` (the hybrid low-S check; `ecrecover` is unchanged).

## Verify

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```
