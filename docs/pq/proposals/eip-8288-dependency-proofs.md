# Proposal: EIP-8288 block-level dependency proofs and the Engine API

Research note. **Not implemented and not scheduled.** xOneRS has no dependency frame, no wrapper, no header field and no proof verifier. This note changes no code, no consensus rule and no wire byte, and it activates nothing. It lists what an execution client would be asked to own, so that the work can be sized when the specification settles. See [governance-activation.md](governance-activation.md) for the gate.

## 0. Pins and dates

Read on 6 Dec 2026. Every outside statement below is the cited source's, not verified by us.

| Source | Pin | State at the pin |
| --- | --- | --- |
| EIP-8288 "In-mempool signature and proof aggregation" (`ethereum/EIPs`, `EIPS/eip-8288.md`) | `7188434ff8a816c192663fb8b150ae344ad52fa3`, committed 5 Dec 2026 14:18 UTC. Re-checked 6 Dec 2026: still the last commit that touched the file. | Draft. `requires: 2718, 8141`. `AGGREGATED_VK` and `DEPS_HASH` are `TBD`. Reference implementation `TBD`. |
| EIP-8504 "Proof frames for leanSPHINCS signatures" (`ethereum/EIPs#12672`) | head `96da3c17047ad31608c40bfe75049db78dc4417d`, open | Draft. The non-aggregated step: witnesses travel beside the transaction. |
| EIP-8437 "eth/75 - Proof Wrapper Propagation" (`ethereum/EIPs#12423`, merged) | `81a90efc672bdd6130c813d8dae005e5b3a8ce5b`, 23 Nov 2026 | Draft. Message ids and protocol version are "provisional" in its own text. |
| EIP-8141 frame transactions | `7188434ff8a816c192663fb8b150ae344ad52fa3` (same commit as above) | Draft. |
| EIP-7805 FOCIL | `fa75b0dd6ddc156bc9dddccd1ff21d2cbb703fac`, 2 Dec 2026 | Read for the interplay only. |
| Engine API change `ethereum/execution-apis#1041` ("engine: EIP-8141 dependencyProof in the execution payload") | head `0ca927778198d7d33eef64ed1b61cb43bfefc977`, **closed unmerged** 30 Nov 2026 | No merged Engine shape. `execution-apis` `main` read at `ea956d3f4e433b6896d5d7b23fd0e6f96aef424c` (5 Dec 2026). |
| Closed networking follow-ups `ethereum/EIPs#12712` and `ethereum/EIPs#12713` | closed 30 Nov 2026 | Not a basis for anything. |
| leanVM README (`leanEthereum/leanVM`) | `deb6d326566e426888c6207ff6fcb6d854450845`, 6 Dec 2026 | "leanVM is not (yet) production ready." leanSPHINCS parameters: "This is not the definitive parameter set." |
| Competitor: `alt-research/eth2030` (licence reported as NOASSERTION; its code is described as LGPL by its authors) | `5b2bac96f9d0bc7553576012a352b947a9300bb3`, 6 Dec 2026 | Read only. None of its code is copied or depended on here. Its own comment calls the Engine interface "provisional". |

Two statements in earlier working notes were out of date at the pin, and this note uses the pinned text instead. The header carries two new fields (`dependency_proof_hash` and `block_deps_hash`), not one. The EIP now has an Engine API section (it assigns no method version numbers), although no Engine change has merged.

## 1. What EIP-8288 asks of a node (EIP text at the pin)

**Transaction.** A new EIP-8141 frame mode `DEP_VERIFY_FRAME_MODE = 5`. It runs no code. Its `data` is `96*k` bytes of `(scheme, data_hash, verification_key_hash)` triples, `1 <= k <= 256`. Only `LEANSPHINCS_SCHEME = 0x10` is valid; `LEANSTARK_SCHEME = 0x11` is reserved and a frame that uses it is invalid until `get_deps_hash` is defined for it. A zero `data_hash` stands for the transaction's own signature hash. The frame limits are fixed: `limits.state = 0`, `limits.execution = 3,000` gas per leanSPHINCS triple (`LEANSPHINCS_VERIFICATION_GAS`). The frame is not allowed inside an atomic batch.

**Per-transaction limits (mempool).** `MAX_SIGS_PER_TX = 16`, `MAX_STARKS_PER_TX = 1`, counted on the sorted, deduplicated list.

**Header.** Two 32-byte fields are appended: `dependency_proof_hash = keccak256(dependency_proof)` and `block_deps_hash = get_deps_hash(dependencies(block))`, where `get_deps_hash` is `DEPS_HASH` over the concatenated `data_hash || verification_key_hash` of the sorted, deduplicated triples. `DEPS_HASH` is `TBD`. The security section says "BLAKE2s in the current tooling, with BLAKE3 the leading choice to replace it". An empty dependency set gives an empty proof and the Keccak-256 of empty input.

**Payload.** `ExecutionPayload` gains `dependencyProof` (`DATA`). The proof is not in the block header or the RLP block body. The block size limit of EIP-7934 does not cover it; `MAX_DEPENDENCY_PROOF_BYTES = 1,048,576` bounds it instead. The EL must keep proofs for at least the weak subjectivity period. The CL stores a `ByteList[MAX_DEPENDENCY_PROOF_BYTES]` and may prune it to its `hash_tree_root`.

**Block validity.** (1) `block_deps_hash` matches the derived list. (2) `len(dependency_proof)` is within the limit, checked before hashing. (3) `dependency_proof_hash` matches. (4) The proof is empty if there are no dependencies, otherwise it verifies against `block_deps_hash` and the fixed `AGGREGATED_VK` (`TBD`). (5) Normal transaction rules.

**Gas.** Besides the frame's 3,000, `dependency_proof_gas(tx) = LEANSTARK_VERIFICATION_GAS (30,000) * len(dependency_triples(tx))` is added to intrinsic gas and to the calldata floor, duplicates included. Reading of the text, ours: the two together are 33,000 gas per declared leanSPHINCS triple (arithmetic), so a transaction at `MAX_SIGS_PER_TX` carries 528,000 gas of dependency cost (arithmetic: 16 x 33,000). The EIP says the verification cost "is much cheaper than the onchain costs" and is "the expected cost", not the actual one.

**Mempool wrapper.** `[transactions, mode, content]`; mode 0 carries `[deps, proofs]` (direct signatures), mode 1 carries `[deps, dependency_proof]` (one recursive STARK). Limits: `MAX_LEANSIG_DEPS_PER_WRAPPER = 16`, `MAX_LEANSTARK_DEPS_PER_WRAPPER = 1`. Every `AGGREGATION_INTERVAL = 1000` ms a mempool node broadcasts one mode 1 wrapper over its still-valid transactions, replacing already sent transactions by their hash.

**FOCIL.** `FOCIL = [transactions, deps_hash, dependency_proof]`. Attesters verify each inclusion list's proof to decide which transactions are mandatory. A builder merges inclusion-list proofs and wrapper proofs, drops the dependencies of transactions it does not include, and proves the union once.

## 2. Surface by surface

| Surface | What the EIP (or a companion draft) says | What an execution client would add | Verifier |
| --- | --- | --- | --- |
| Header | Two fields appended; block hash covers them | Header codec, block hash, `block_deps_hash` derivation from transactions, a new fork-dependent header shape. Needs `DEPS_HASH` fixed first. | EL checks equality |
| Engine `newPayload` | Payload carries `dependencyProof`. `INVALID` only when verification completes and rejects. If the EL cannot run the verifier it must return `SYNCING` or an error, never `INVALID`. | A new method version (the EIP assigns none). A tri-state outcome for the verifier. | EL |
| Engine `getPayload` | The returned payload carries the aggregated proof | The EL (or its builder) must be able to obtain a proof it did not make, or make one | Builder side |
| Engine payload bodies | `getPayloadBodiesByHash` and `ByRange` carry `dependencyProof`, or `null` before activation or when pruned | Separate proof store, retention by weak subjectivity | none (storage) |
| Mempool | Dependency-bearing transactions travel inside wrappers, with per-transaction and per-wrapper limits | A wrapper pool beside the transaction pool, aggregation scheduling, a prover or a way to buy proofs | EL (wrapper proof) |
| `eth/75` (EIP-8437) | Wrapper messages `0x18` to `0x1c`; `MAX_WRAPPER_BYTES = 2**21` (2,097,152 bytes, arithmetic); dependency-bearing transactions MUST NOT go in `Transactions` or `PooledTransactions` | New protocol version, wrapper announcement and fetch, hash-based omission, no peer penalty for an invalid (not malformed) proof | EL |
| FOCIL | Inclusion list carries `deps_hash` and `dependency_proof` | Nothing in the EL if the CL builds inclusion lists. The EL validates transactions and the proof when asked. | CL asks EL |
| Consensus layer | `dependency_proof` is an opaque `ByteList` in the SSZ payload | None for the EL. The CL treats the field as an opaque string. | none |

xOneRS today has an Engine endpoint with versions up to `engine_newPayloadV6` (`crates/xone-rpc/src/engine.rs`) and no dependency-frame code. The surface above is therefore all new, and every row waits on the same unfixed constants.

## 3. EIP-8504, the step before aggregation

EIP-8504 (open) puts witnesses beside the transaction and in the block instead of a proof. Its block carries `dependency_witnesses` in the RLP block body, and the header carries one field, `dependency_witnesses_hash`. The proof frame precedes all other frames and counts against `MAX_VERIFY_GAS = 100,000` (EIP-8141 at the pin). A leanSPHINCS signature is 7,740 bytes in its text. The two EIPs disagree on where the data lives (body field in 8504, payload field outside the body in 8288), so a client cannot build either header layout yet without choosing between them. This is an open item, not a decision.

## 4. Who owns what: EL, CL or open

| Piece | EL | CL | Open | Reason |
| --- | --- | --- | --- | --- |
| Derive `dependencies(block)` and `block_deps_hash` | yes | | | Needs the transactions |
| Verify the dependency proof | yes (EIP text) | | the verifier library and its trust: no stable verifier exists | EIP says the EL verifies and the CL does not |
| Store and prune proofs | yes | stores the SSZ field | the retention rule beyond weak subjectivity | EIP text |
| Build the aggregate proof | | | **open** | A builder or an external prover. The EIP puts it in `engine_getPayload`, so the EL interface must return it. Who runs the prover is not defined. |
| Mempool wrapper pool, mode 0 and 1 | yes | | | EL transaction pool |
| Aggregation schedule (1 s) | yes | | | Mempool node duty |
| `eth/75` messages | yes | | wire ids provisional | EL networking |
| FOCIL list building and attestation | | yes | | CL protocol |
| `AGGREGATED_VK`, `DEPS_HASH` | | | **open** | Both `TBD` in the EIP |
| Engine method versions and shape | | | **open** | Only change proposed was closed |
| XDC use of any of it | | | **open, owner** | XDC has no EIP-8141 frames; see section 7 |

## 5. Numbers

Every number is marked. "Arithmetic" is computed from the cited constants. "Lab" is an existing xOneRS lab record, with its own host and pin. "Outside" is the cited source's statement, not verified by us. xOneRS has no lab measurement of leanSPHINCS aggregation or of the EIP-8288 circuit, and this note adds none.

| Quantity | Value | Mark | Source |
| --- | --- | --- | --- |
| Proof cap against the EIP-7934 block limit | 1,048,576 / 8,388,608 = 12.5% | arithmetic | EIP-8288 constants; EIP-7934 limit 8,388,608 bytes |
| 1,000 transactions, one 7,740-byte signature each, in the clear | 7,740,000 B, 92.3% of 8,388,608 (signature bytes only) | arithmetic | EIP-8504 text for 7,740 B |
| Same 1,000 transactions, declared as triples | 96,000 B in frames, plus a proof of at most 1,048,576 B outside the block body | arithmetic | EIP-8288 constants |
| 2,000 transactions, one signature each, in the clear | 15,480,000 B, 1.85x the 8,388,608 limit | arithmetic | as above |
| Mode 0 wrapper at the limit (16 deps), if a witness is a 7,740 B signature | 16 x (96 + 7,740) = 125,376 B | arithmetic | EIP constants; witness size is our assumption |
| Mode 1 wrapper fixed STARK overhead | "~256 kB" per interval | outside | EIP-8288 rationale |
| Proof cap rationale | "about three times the size of measured aggregate proofs" | outside | EIP-8288 rationale |
| leanVM aggregation of 500 leanSPHINCS signatures (`--prover experimental`, `--log-inv-rate 1`) | proof 282.9 KiB, proving 0.723 s +/- 2.1%, peak memory 5.437 GiB, verify 6.173 ms | outside | leanVM README at `deb6d326`, the project's own run, not ours; "not the definitive parameter set" |
| leanVM aggregation of 8 to 108 **leanXMSS** signatures, pq-devnet-0 pin `c5ee9d239e42d0bc8113eb4aee3e2cae5faf1764` | proof 148.3 to 170.4 KiB, verify 8.66 to 9.26 ms, peak memory 0.29 to 0.76 GiB | lab, not a performance claim | [lab-results-2026-11-27-leanvm.md](../lab-results-2026-11-27-leanvm.md): 8 vCPU shared cloud VM, order of magnitude only |
| 9.26 ms verify against a 2 s XDPoS round | 0.46% | arithmetic on the lab row | the lab record's 2 s round |

What these rows do not show. The lab row is leanXMSS at an older leanVM pin, not leanSPHINCS and not the EIP-8288 circuit; it is not evidence for the EIP's gas constants or its proof cap. The outside row is a different revision and parameter set. Peak memory differs by about 7x between the two (5.437 GiB against 0.76 GiB at the largest rows, arithmetic) and the EL budget for it is not decided. Nothing here says the EL can verify a block's proof inside a time budget; that needs the pinned verifier and a host run.

## 6. FOCIL interplay, in short

A FOCIL list is transactions plus a proof. A dependency-bearing transaction in an inclusion list is mandatory only if its dependencies are proven, so the attester must verify one more proof per list on the critical path. The same aggregation job is done by a mempool node, a list creator and a builder (EIP text), so an EL that can aggregate for one can aggregate for all three. The cost of that job is not measured by us. Open: how a node that cannot verify in time behaves for FOCIL (the Engine text allows `SYNCING`, which is the EL's answer, not the attester's).

## 7. Reference split from a competitor (read only)

`alt-research/eth2030` at `5b2bac96f9d0bc7553576012a352b947a9300bb3` carries a private "PQ8288" profile, none of it in the `execution-apis` main read above. By its own source text it has: a four-parameter `engine_newPayloadV7` (comment "provisional interface", `pkg/engine/pq8288.go` L22 to L24), `engine_getPayloadV8`, and `engine_getPayloadBodiesByHash/RangeV3`; and in `pkg/eth/dependency_8288.go` an `eth/74` `GetDependencyProofs` with message id `0x16`, which matches the block-level retrieval ids that EIP-8437 names for `eth/74` (0x16 and 0x17). Use it as a checklist of surfaces (Engine, wire, header), not as a specification. Its code is LGPL, so it was read and cited; nothing is copied. Whether its interface matches any EIP text is not verified by us.

For XDC. EIP-8288 requires EIP-8141 frame transactions, which XDC does not have, and a header change on XDC would be a new header layout for an XDPoS chain. Whether per-block proofs over XDC transaction signatures are worth a study is the owner's call; the bandwidth model's assumption A4 is "no aggregation" for transaction signatures, and the only measured aggregation exception in the lab is the leanXMSS QC proof (section 5, lab row).

## 8. What must be true before any code

1. EIP-8288 leaves Draft with `AGGREGATED_VK` and `DEPS_HASH` fixed, and a reference implementation. Today both constants are `TBD` at the pin.
2. EIP-8288 and EIP-8504 agree on where witnesses or proofs live (payload field outside the body, or body field), or one is withdrawn.
3. An Engine change is merged in `execution-apis` with method versions. The only proposal was closed on 30 Nov 2026.
4. `eth/75` ids and version stop being "provisional".
5. A pinned verifier exists whose output matches the EIP, with test vectors from the EIP authors or a second independent implementation. The leanSPHINCS parameter set is not definitive at the pin.
6. Fixtures exist (EIP-8288 lists test cases 1 to 11 in prose only).
7. A multi-client devnet runs the profile. No xOneRS activation without the gates in [governance-activation.md](governance-activation.md).
8. A lab record on the pinned verifier gives verify time and memory on a named host. Without it, no number in this note may be used for sizing.
9. The owner decides whether XDC takes any of this at all, and under which header layout.

Until then the correct state of xOneRS is the current one: no field, no method, no message, no verifier.

## 9. Open questions for the owner

- Keep this at research until items 1 to 3 of section 8 hold, or run a private devnet copy of a competitor's provisional interface (not the EIP; would need rework).
- Should a lab run of the pinned leanVM revision on leanSPHINCS (the part of the original scope that needs a host) be scheduled? It is not done here.
- Is a study of per-block signature proofs for XDC transactions wanted?
