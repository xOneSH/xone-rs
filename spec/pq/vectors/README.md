# PQ shared vector file format (DRAFT)

Status: DRAFT. Part of G1. Labels: TARGET, ARITHMETIC, SOURCE-READ, MEASURED, OPEN. The format and rules below are TARGET. The counts and the test result are MEASURED. Branched from main as of 10 Dec 2026. A vector file holds signatures and the result every client must give. A client runs the file and reports one result per vector. Any difference between two clients, or between a client and the expected result, fails the gate.

The signing profile is `../signing-profile.md`. This directory contains NIST-derived vectors and a
Falcon-512 and Falcon-1024 profile fixtures. The fixtures use public test keys.

## Files

| File | What |
|---|---|
| `ml-dsa-sigver-acvp.json` | ML-DSA-44 and ML-DSA-65 verification vectors from NIST ACVP |
| `convert-acvp-sigver.py` | Converter (Python standard library only). Run with `python3 -I` |
| `leaf_rule.tsv` | Leaf rule vectors (stride 3, 84 rows: round, first round, slot, leaf or reject reason). Every lab check of the leaf rule reads this one file; the slot (0 vote, 1 timeout, 2 seal) is not the trailer code (1, 2, 3) |
| `roster/roster-gate.json` | Roster gate vectors (own format `xone-pq-roster-vectors/1`): quorum over the actual roster at 108, 89, 73, 72, 60, 41 and 40, and the floor, margin and concentration gate. Rows `d9-` use the decided floor of 90. Spec: `docs/plans/pq/clean-sheet-final/roster-gate.md` |
| [`profile-falcon1024.json`](profile-falcon1024.json) | FN-DSA 0.4.0 vectors for the Falcon-1024 profile pair, including vote, timeout, seal and proof of possession |
| [`intent-preimage.json`](intent-preimage.json) | Consensus intent bytes of section 8.1 of the signing profile (own format `xone-pq-intent-vectors/1`): 12 cases, each with every input field, the preimage, the 36-byte typed message, the 32 bytes the ECDSA half signs and the 40-byte message of the 160-bit leanXMSS pair. Vote, timeout and seal, the round-only timeout, distinct bytes in every field, all-zero and all-maximum values. Seven cases equal rows of `labs/pq/b0/testdata/typed_message.tsv`. Runner: `crates/xone-pq-profile/tests/intent_vectors.rs` |
| [`profile-falcon512.json`](profile-falcon512.json) | FN-DSA 0.4.0 vote vector for the chain 5053 profile, with a synthetic genesis and a public test key |

The Falcon-1024 fixture stores 1,280-byte signatures with profile header `0x2a`. Restore
`0x3a` before calling the pinned FN-DSA verifier. The 1,793-byte public key carries NTT
coefficients and the verifier uses little-endian hash-to-point. For Falcon-512 the corresponding
headers are `0x29` and `0x39`. Use each message's designated FN-DSA context. See the
[profile verifier](../../../crates/xone-pq-profile/src/pair.rs) and the
[implementation notes](../../../docs/pq/implementations.md).

For the Falcon-512 vector, feed `msg36` and `context` to the profile verifier in raw message mode.
The stored `mu` records the message representative for the round-3 comparison. The EVM verifier
rejects this vector with either `msg36` or `mu` as its input message.

## File format (`xone-pq-vectors/1`)

One JSON object:

| Field | Meaning |
|---|---|
| `format` | `"xone-pq-vectors/1"` |
| `suite` | Name of the suite |
| `status` | `"DRAFT"` until the profile is final |
| `source` | Where the vectors came from: `repo`, `commit`, `dir`, `files` (name and SHA-256 of each upstream file), `selection` (how the subset was chosen) |
| `vectors` | Array of vectors |

One vector:

| Field | Meaning |
|---|---|
| `id` | Unique string. Clients report results by `id` |
| `alg` | `ML-DSA-44`, `ML-DSA-65` (later: `leanXMSS-<set>`) |
| `class` | How to verify, see below |
| `negative_class` | `null` for NIST vectors. For profile vectors, one of the negative classes below |
| `pk`, `sig` | Public key and signature, lower-case hex. May have the wrong length on purpose |
| `msg`, `ctx` | Message and context string, hex (classes `acvp-pure`, `acvp-prehash`; `msg` also for `acvp-internal`) |
| `hash_alg` | Pre-hash function name, class `acvp-prehash` only. The client hashes `msg` and verifies with the matching OID |
| `mu` | 64-byte message representative, class `acvp-external-mu` only |
| `expect` | `"accept"` or `"reject"` |
| `upstream` | `vsId`, `tgId`, `tcId` of the NIST test case |

Classes in this file:

| Class | Verify with |
|---|---|
| `acvp-pure` | FIPS 204 `ML-DSA.Verify(pk, msg, sig, ctx)` (pure mode) |
| `acvp-prehash` | `HashML-DSA.Verify` with `hash_alg` (digest of `msg`, then OID) |
| `acvp-internal` | `ML-DSA.Verify_internal(pk, msg, sig)`: `msg` is used as `M'` with no context framing |
| `acvp-external-mu` | Verify starting from `mu` |

## How a client reports results

The client prints or writes one JSON object:

```json
{"suite":"ml-dsa-sigver-acvp","client":"<name and version>","verifier":"<library and version>",
 "results":[{"id":"...","result":"accept"}, {"id":"...","result":"reject"}, {"id":"...","result":"skip","reason":"..."}],
 "counts":{"accept":0,"reject":0,"skip":0,"mismatch":0}}
```

Rules:
- Every vector `id` appears exactly once.
- `result` is `accept`, `reject` or `skip`. A malformed or wrong-length input is `reject`, never `skip` and never a crash.
- `skip` needs a `reason`. A skipped vector is **never a pass**. The gate lists skips by class and the owner of the client must accept each one.
- `mismatch` counts vectors where `result` differs from `expect`. The gate needs `mismatch` = 0 and the skip list agreed.
- A client that disagrees with `expect` is not "fixed" by editing the vector. Find which side is wrong first.

## Negative classes required

The NIST file has accept and reject cases, but NIST does not say why a reject case fails. The classes below are for the profile vector files, which cannot be built until the signing profile is final. Each profile negative vector is made from a valid one by changing exactly one thing.

| `negative_class` | Change from the valid vector |
|---|---|
| `wrong-context` | Verify with a different context string |
| `wrong-round` | Round field changed in the signed message |
| `wrong-chain` | Chain id changed |
| `wrong-key` | Public key of another key pair |
| `malformed-encoding` | Public key or signature that does not decode (for example a bad hint) |
| `wrong-length` | Public key or signature too short or too long |
| `wrong-message-type` | Signature made for another message type, verified as this one |

Later additions in the same style: wrong epoch, wrong profile id, wrong key-set version, context longer than 255 bytes, pure signature given to a pre-hash verifier and the reverse.

## `ml-dsa-sigver-acvp.json`: provenance and selection

- Upstream: `usnistgov/ACVP-Server`, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, directory `gen-val/json-files/ML-DSA-sigVer-FIPS204`.
- `prompt.json` SHA-256 `c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb`
- `expectedResults.json` SHA-256 `09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013`
- Selection: parameter sets ML-DSA-44 and ML-DSA-65 only (ML-DSA-87 dropped). Each of the 8 groups has 15 cases (3 accept, 12 reject). To keep the file near 1.3 MB, each group keeps all 3 accept cases and the first 7 reject cases in upstream order: 80 vectors. 40 cases were dropped by this sampling, all rejects.
- Licence: the ACVP-Server repository publishes no licence file. Treat the file as NIST public data of unconfirmed licence; the existing lab ACVP data in this repository is handled the same way.

Counts in the file (all pass):

| Class | ML-DSA-44 accept / reject | ML-DSA-65 accept / reject |
|---|---|---|
| `acvp-pure` | 3 / 7 | 3 / 7 |
| `acvp-prehash` | 3 / 7 | 3 / 7 |
| `acvp-internal` | 3 / 7 | 3 / 7 |
| `acvp-external-mu` | 3 / 7 | 3 / 7 |

Total 80: 24 accept, 56 reject.

## Rust test

`labs/pq/tests/g1_vectors.rs` runs the file against `fips204` 0.5.0 (pure, pre-hash) and `ml-dsa` 0.1.2 (pure, internal, external-mu). For `acvp-pure` both libraries must agree with each other and with NIST. It fails on any difference from `expect` and fails if the skip count is not the recorded number.

```
cd labs/pq && cargo test -p pq-lab --test g1_vectors -- --nocapture
```

Skips: **0**. The libraries can express all four classes. (`fips204` has internal and mu hooks behind a feature this lab does not turn on, so those two classes run on `ml-dsa` only. They are therefore checked by one library, not two.)

## leanXMSS: first lab check (MEASURED, G1 stays OPEN)

This is a first lab check of leanXMSS. It is not a vector file. It closes nothing in G1.

- Upstream: `leanEthereum/leanVM`, crate `crates/lean_xmss`, commit `c61a17c4349fc810cb3715cf6d7ae71a871da365`. This commit is the release tag `bindings-v0.23.0-beta.3`. The dependency is pinned by commit, not by tag or branch.
- Test: `labs/pq/leanvm/tests/g1_leanxmss.rs`. It is in the `labs/pq/leanvm` workspace, not in `pq-lab`, because nothing in the xOneRS workspace may depend on leanVM. The older pin in that workspace (`351f7ae4`) is not changed.
- The test uses pruned test keys. A pruned key covers a small range of leaves. Its public key is **not** the specification key. The specification key needs the full tree of 2^32 leaves. The test does not build it.

```
cd labs/pq/leanvm && cargo test --release --test g1_leanxmss -- --nocapture
```

What the test checks at this commit:

| Check | Result |
|---|---|
| Sizes | Public key 36 bytes. Signature 1,894 bytes. |
| Round trip | Sign and verify at one leaf. One changed message byte is rejected. One changed byte in each part of the signature is rejected. |
| Retry | The same message at the same leaf gives the same signature bytes. |
| Leaf rule | The upstream verify does not know rounds. A local check compares the leaf index in the signature with `1 + 3 * (round - r_f) + kind` (`kind`: 0 vote, 1 timeout, 2 seal). A valid signature at the wrong leaf is rejected by this check. The formula never gives leaf 0. |
| Other range | The same seed over another leaf range gives another public key. |
| Out of range | Signing outside the range of the key panics. It does not return an error. |
| Key build time | 2^12 leaves: 166 ms. 2^16 leaves: 2,716 ms. One run, one thread, release build, the build host. No bound is asserted. |

The leaf rule is the rule under review. It is not agreed. The test only shows that the rule can be checked outside the primitive.

Not covered by this check:
- Hybrid signatures (ECDSA and leanXMSS together).
- A second independent implementation. Only the upstream Rust crate ran.
- The open timeout message (findings N41 and N42).
- Signer state on disk: nothing here stops a second use of a leaf after a restart.
- The specification key and the upstream known-answer vectors.

Later work: `conformance/pq-sig/leanxmss.tsv` holds hybrid ECDSA and leanXMSS rows for votes, timeouts
and seals with the leaf rule, run by the B0 lab, the node library and a Solidity reference verifier of
the primitive written from the specification (`labs/pq/xcheck/leanxmss/run.sh`). The upstream public
vectors at the same leanVM commit run through the node's primitive path there too. See
`labs/pq/b0/README.md`.

## Not done in this pass (OPEN)

**Scope of this pass: ML-DSA verification only.** It does not cover leanXMSS (see the lab check above for the only leanXMSS work), and it does not cover any signing state. The leaf map (which leaf a vote, a timeout and a seal use), the reserved leaf 0 for the proof of possession, and the rule that one PQ key cannot serve two signers are not in this file. They are under review and are not agreed.

The harness fails closed: it requires exactly 80 vectors (24 accept, 56 reject), unique ids, and a verdict of `accept` or `reject` on every vector. The 80-pass total is corpus coverage by one library. Only the pure class is checked by two libraries.

The G1 request asks for more than this pass covers. Each item below is OPEN, and nothing here counts as done:
- Hybrid vectors (ECDSA and post-quantum together, "one half valid" cases) for votes, timeouts and seals. They need the final profile.
- The negative classes above as actual vectors (wrong context, round, chain, key, malformed, length, message type), and the repeated-hint, out-of-range, non-empty-context and wrong-epoch cases.
- Vectors for leanXMSS (see `../signing-profile.md` section 6).
- `conformance/pq-sig/<candidate>.tsv` and a runner for each client. Only one runner exists: the Rust lab test below. No other client has run this file.
- The full Wycheproof ML-DSA set in CI.
- The cross-client differential fuzz, nightly, with two independent verifiers per candidate.
- The 40 NIST reject cases dropped by sampling.
