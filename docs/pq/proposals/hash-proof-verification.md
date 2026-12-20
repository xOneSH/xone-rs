# Proposal: verifying hash-based proofs on XDC

Research note. **Not implemented and not scheduled.** This note changes no code, no consensus rule and no wire byte, and it activates nothing. It sets no fork height and adds no fork row. It writes no PQ code and uses no PQ library. The default is option (d): follow Ethereum's leanPCS / EIP-8288 interface and address once they are final (plan v5 section 20.1, V6 and N8). A native XDC format, option (a) or (b), only by an owner decision with a written reason (D-13). See [governance-activation.md](governance-activation.md) for the gate.

## 1. Problem

A BN254 SNARK verifier relies on a pairing curve. A large quantum computer would remove the discrete-log hardness that such a verifier relies on ([inventory](../inventory.md) row T35). The replacement that outside researchers name is a hash-based proof system, for example a STARK. This note asks one question: where can XDC verify such a proof, and at what cost in the gas schedule that XDC has?

This note reuses the EIP pins in [eip-8288-dependency-proofs.md](eip-8288-dependency-proofs.md) and does not repeat them.

## 2. Pins and dates

Read on 7 Dec 2026. Every outside statement below is the cited source's, not verified by us.

| Source | Pin | Statement used |
| --- | --- | --- |
| xOne `crates/xone-evm/src/precompiles.rs`, `PrecompileRow::prague` | `main` of 7 Dec 2026 | The BLS12-381 precompiles `0x0b` to `0x11` are added only when `prague` is true. |
| xOne `crates/xone-chainspec/generated/forks.json` | `main` of 7 Dec 2026 | `pragueBlock` is `"84333000"` on Apothem. It is `null` on mainnet (chain id 50). |
| xOne `crates/xone-evm/src/spec.rs` (`non_zero_calldata_gas`) | same | Calldata costs 68 gas per non-zero byte while `is_pre_eip2028_calldata` holds, and 16 otherwise. Mainnet has no Prague yet, so it is 68 at every height (a test in `crates/xone-chainspec/src/lib.rs`). |
| geth-XDC `XinFinOrg/XDPoSChain` | `03a7b9fcc2f1` | Reference client for the client-neutral items in section 8. |
| Poseidon2 paper, <https://eprint.iacr.org/2023/323> | read 7 Dec 2026 | See section 5, option (b). |
| Poseidon cryptanalysis initiative, <https://www.poseidon-initiative.info/> | read 7 Dec 2026 | See section 5, option (b). |
| Keccak team page, <https://keccak.team/keccak.html> | read 7 Dec 2026 | See section 4, option (a). |
| STARK paper, <https://eprint.iacr.org/2018/046> | read 7 Dec 2026 | See section 4, option (a). |
| leanVM README (`leanEthereum/leanVM`) | `deb6d326566e426888c6207ff6fcb6d854450845`, as pinned in the EIP-8288 note | One proof size, used as an input to the arithmetic in section 7. |

## 3. Today's XDC baseline

- Mainnet has only the BN254 precompiles `0x06` to `0x08` for pairing-based proofs (inventory T35).
- The BLS12-381 set (`0x0b` to `0x11`) exists only from Prague. Prague is block 84,333,000 on Apothem. It is not scheduled on mainnet. BLS12-381 is also a pairing curve, so it is not a hash-based path.
- On XDC rules in this repo, the Prague row keeps a failing stub at `0x0a` (point evaluation), not a working one.
- XDC has no precompile for a STARK verifier and none for Poseidon2.
- A hash-based verifier can run today as plain EVM bytecode. It uses the Keccak-256 opcode and memory at the current prices. Nothing in this note changes that.

## 4. Option (a): a fork-gated STARK/FRI verifier precompile over Keccak-256

**What it is.** A new precompile address, active from a fork, that takes a proof and public inputs and returns 1 or 0. The proof system uses Keccak-256 for its Merkle trees and its Fiat-Shamir transcript.

**Hash function and analysis status.** Keccak-256 as the EVM uses it. Outside statements, not verified by us: the Keccak team says "Consequently, it has received extensive public scrutiny and third-party cryptanalysis." (<https://keccak.team/keccak.html>, read 7 Dec 2026). The STARK paper calls its system "transparent" and says it "relies on no external trusted party" (<https://eprint.iacr.org/2018/046>, read 7 Dec 2026). The choice of FRI parameters (blowup, query count) is not made here. Their analysis status is unknown to us.

**Trust assumptions.** No trusted setup (outside statement above). The verifier is code that every client must implement in the same way. Only one flaw in it, or one disagreement between clients, can split the chain. The hash-based proof system has no audited reference verifier that we know of; this is unknown, not a statement that none exists.

## 4a. Option (d), the default: follow Ethereum's leanPCS / EIP-8288

**What it is.** XDC adds no native hash-proof format now. When Ethereum's leanPCS / EIP-8288 (Draft at the pin in [eip-8288-dependency-proofs.md](eip-8288-dependency-proofs.md)) interface and address are final, XDC takes the same interface and the same address. Until then, builders use an EVM bytecode verifier (the baseline in section 3).

**Why it is the default.** A native XDC format can diverge from what Ethereum ships. Builders would then carry two formats, and geth-XDC would carry new consensus code that Ethereum does not have (plan v5 section 20.1, V6).

**Hash function and analysis status.** Set by the Ethereum design. Not final, so unknown to us.

**Trust assumptions.** XDC depends on Ethereum's schedule. If Ethereum does not enshrine a verifier, this option gives no native path, and the baseline remains.

## 5. Option (b): a Poseidon2 hash precompile plus repricing

**What it is.** A fork adds a precompile that computes Poseidon2 over a fixed field and fixed parameters. The verifier stays EVM bytecode. The bytecode uses the precompile for its hashes. The fork also changes the price of the operations that the verifier uses most, if the owner wants that. This note does not propose any price.

**Hash function and analysis status.** Poseidon2. Outside statements, not verified by us:

- The Poseidon2 paper says it is "a faster version" of Poseidon and that the authors "propose a simple modification that makes both Poseidon and Poseidon2 secure against this approach", about a recent algebraic attack (<https://eprint.iacr.org/2023/323>, read 7 Dec 2026).
- The Poseidon cryptanalysis initiative says "This project aims to boost the security investigation of various Poseidon instances." (<https://www.poseidon-initiative.info/>, read 7 Dec 2026). Its page lists bounty programs in progress, finished or paused. It does not state that Poseidon or Poseidon2 is broken or secure.

By these sources the analysis of Poseidon instances is still going on. Which field, width and round numbers XDC would fix is not decided here.

**Trust assumptions.** The same as option (a) for the verifier. In addition, XDC takes the risk that the fixed Poseidon2 parameters are weaker than their authors intend. A change after the fork would be a second fork.

## 6. Option (c): EIP-8288-style off-chain batching

**What it is.** Many users' proofs are combined off chain into one proof. One verification covers the whole batch. The EIP text, pins and constants are in [eip-8288-dependency-proofs.md](eip-8288-dependency-proofs.md). On XDC the EIP cannot be taken as written, because it needs EIP-8141 frame transactions, and XDC has none. Two readings exist:

1. A protocol change as in the EIP (header field, payload field, wire messages). It needs a fork and a header layout for an XDPoS chain.
2. A batching contract. An off-chain aggregator posts one proof to a contract that runs a verifier in EVM bytecode. It needs no fork. It needs a verifier that is cheap enough in EVM bytecode at today's prices (option "baseline").

**Hash function and analysis status.** Set by the aggregation circuit. At the EIP-8288 pin the dependency hash is `TBD`, and the text says "BLAKE2s in the current tooling, with BLAKE3 the leading choice to replace it" (see the EIP-8288 note, section 1). The leanVM README at the pin says "leanVM is not (yet) production ready." Their analysis status is unknown to us.

**Trust assumptions.** The aggregator can withhold a batch. It cannot make a false proof pass, if the verifier is correct. The batch proof system is itself new. See the EIP-8288 note, section 8, for what must be true before code.

## 7. Gas arithmetic

All values in this section are **arithmetic**. We measured nothing. No lab run exists for any option. Inputs:

- Calldata: 68 gas per non-zero byte on XDC mainnet (repo, `spec.rs`). A 16-gas column is given beside it as a separate scenario, for a network that has the lower price. Every byte is counted as non-zero, which is the highest price per byte. Transaction base gas is not counted.
- Transaction size: the ordinary transaction pool of xOne rejects a transaction above `TX_MAX_SIZE` (`crates/xone-builder/src/txpool/validate.rs`, 128 KiB by our reading of the constant). The pool cap is not a consensus block limit.
- Keccak-256 opcode: 30 gas plus 6 per 32-byte word. Memory: 3 gas per word plus words squared over 512, rounded down. These are the stock EVM prices of the gas schedule that the repo takes from revm. The repo has no XDC override for them in `gas.rs`; this is our reading, not a separate check of geth-XDC.
- One proof size: 282.9 KiB for 500 aggregated leanSPHINCS signatures. This is the project's own statement at the leanVM pin above, not ours, and a different system from any XDC verifier. Taken as 289,690 bytes (282.9 x 1,024, rounded up). It is used only as a size example.

| Quantity | Value | Mark | How |
| --- | --- | --- | --- |
| Calldata for that proof, XDC mainnet price | 19,698,920 gas | arithmetic | 289,690 x 68 |
| The same, per signature if 500 share it | 39,397 gas | arithmetic | 19,698,920 / 500, rounded down. Calldata only |
| Calldata for that proof, 16-gas scenario | 4,635,040 gas | arithmetic | 289,690 x 16 |
| The same, per signature if 500 share it | 9,270 gas | arithmetic | 4,635,040 / 500, rounded down. Calldata only |
| Size against the pool cap | 289,690 B against 131,072 B | arithmetic | The example proof does not fit in one transaction in the ordinary pool. A real design needs a smaller proof or another delivery path. The single-transaction rows are hypothetical |
| Keccak-256 once over that proof | 54,348 gas | arithmetic | words = 9,053; 30 + 6 x 9,053 |
| Memory to hold that proof | 187,230 gas | arithmetic | 3 x 9,053 + 9,053^2 / 512 |
| Fixed STARK overhead per interval, EIP-8288 rationale | "~256 kB" | outside | EIP-8288 text, see the EIP-8288 note, section 5 |
| Merkle-path hashing, FRI query count, field arithmetic of the verifier | unknown | unknown | No verifier parameters are pinned here |
| Poseidon2 precompile price | unknown | unknown | No draft price is pinned |
| Whether any of this fits one XDC block | unknown | unknown | This note does not use the block gas limit |

The rows show only that the calldata of a proof of this size is large against 68 gas per byte, and that the cost per user falls if many users share one proof. They do not show the cost of any verifier.

## 8. What geth-XDC must implement

Client-neutral spec items, for the text in [geth-xdc-second-client.md](geth-xdc-second-client.md). That text is not sent; who sends it is an owner decision. Any item below needs the owner's choice first.

| Item | (a) STARK/FRI precompile | (b) Poseidon2 precompile | (c) batching |
| --- | --- | --- | --- |
| New precompile address, input format, output, gas formula, failure rule | yes | yes | no, if the contract reading is used |
| Exact proof system: field, hash, FRI parameters, transcript, encoding | yes | no | in the circuit, outside the client |
| Exact Poseidon2 field, width, round constants, padding | no | yes | no |
| Test vectors from a second implementation | yes | yes | yes, for the verifier contract |
| Fork gate and block rule (activation is the owner's) | yes | yes | only for the protocol reading |
| Header, payload and wire changes | no | no | only for the protocol reading |
| Repricing table of existing opcodes | no | optional | no |
| Mixed-version behaviour before the fork | yes | yes | yes |

Option (d) adds no item of its own now. When Ethereum's interface is final, the items are the ones that Ethereum specifies.

A client that passes the vectors is conformant. A client that does not pass them splits the chain at the fork block.

## 9. Comparison

| Option | Hash | Trust assumptions | Gas (arithmetic) | geth-XDC work | Fork row |
| --- | --- | --- | --- | --- | --- |
| Baseline: EVM bytecode verifier | Keccak-256 (opcode) | No setup; a contract bug is the risk | Calldata 19,698,920 for the size example at 68 gas per byte, plus unknown verifier work | none | none |
| (a) STARK/FRI precompile | Keccak-256 | No setup; one verifier in every client | Calldata as above; verifier price unknown | Section 8, column (a) | none; (a)/(b) only by D-13 |
| (b) Poseidon2 precompile plus repricing | Poseidon2 (analysis still going on, outside sources) | As (a), plus fixed Poseidon2 parameters | Precompile price unknown | Section 8, column (b) | none; (a)/(b) only by D-13 |
| (d) Default: follow Ethereum leanPCS / EIP-8288 when final | Set by the Ethereum design; not final | Depends on XDC taking the Ethereum interface; no native format before then | Same format as Ethereum once final; nothing native now | none now; Ethereum's items once final | none; no XDC-only row |
| (c) EIP-8288-style batching | Set by the circuit; `TBD` at the EIP pin | Aggregator can withhold; new proof system | Per-user share of calldata falls with batch size (39,397 at 500 at 68 gas per byte, calldata only) | Section 8, column (c) | none; owner decision |

## 10. What must be true before any code

1. Option (d) is the default. Option (a) or (b) needs an owner decision with a written reason (D-13). Today: default (d); (a)/(b) only by D-13.
2. A pinned verifier or hash specification exists, with vectors from a second implementation.
3. A lab run records verify cost on a named host, and a gas formula is derived from it. Until then no number here is usable for sizing.
4. The client-neutral spec items in section 8 are written and reviewed.
5. The gates in [governance-activation.md](governance-activation.md) hold. No fork height is set by this note.

## 11. Open questions for the owner

- Should XDC study any hash-based verification path, or wait for the outside designs to settle?
- If yes, is the first step a lab run of an EVM bytecode verifier (no fork needed) to get a measured baseline?
- Does any native option, (a) or (b), enter the fork plan? Default (d) says no. Held under Mainnet HOLD. Whitepaper rev4 keeps "bytecode or native verifier" open among reviewers. BN254 apps are tracked as residual R5.
