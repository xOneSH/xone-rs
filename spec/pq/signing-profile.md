# PQ signing profile (DRAFT)

Status: DRAFT, 10 Dec 2026. Track G1 of the post-quantum qualification plan (white paper sections 3, 4 and 10). This page approves no fork, no cutover and no public claim. Mainnet stays on hold.

This page is a **proposal**. The post-quantum code that already runs on devnet 5051 (hybrid consensus code, the role-key registry, tx type 0x50, `spec/consensus/pq-votes-qc-tc.md`, `spec/consensus/pq-registry.md`) is not a requirement and is not evidence for anything here. No message format on this page was copied from it.

Every statement carries one label: **TARGET** (what the profile wants to be true), **ARITHMETIC** (computed from pinned numbers), **SOURCE-READ** (read from a standard or from code), **MEASURED** (run and observed) or **OPEN** (not decided or not known). Section 1 and the tables in sections 2 and 3 are TARGET (a proposal). Section 4 is SOURCE-READ (FIPS 204; the sizes are also MEASURED against the NIST file and the library). Sections 5 and 6 are OPEN. Branched from main as of 10 Dec 2026.

Goal of G1 (TARGET): every client gives the same accept or reject result on one shared vector file (`spec/pq/vectors/`). If two clients sign different bytes, no certificate forms and the chain stops at the fork.

## 1. Rules for all signed objects

1. Every object is signed with ECDSA and with one post-quantum signature. Both must verify. There is no classical-only fallback after the fork F.
2. Every object names: the chain id, the fork or profile id, the message type, and the key-set version. Objects tied to a round also name the round and the epoch.
3. A signature for one message type, round, epoch, chain, profile or key set must never verify for another.
4. The verifier rebuilds the signed bytes from the object. It never signs or verifies bytes it received from the sender.
5. A context string that is too long, a wrong length, or a malformed key or signature means reject. It never means skip.

## 2. Signed objects and the fields each must bind

`X` = must be bound. `-` = not applicable. "Block info" is what the object votes for or seals.

| Object | Chain id | Profile id | Msg type | Round | Epoch | Key-set version | Block info or predecessor | Other fields |
|---|---|---|---|---|---|---|---|---|
| Vote | X | X | X | X | X | X | X: block hash, number and round of the proposed block | gap number. SOURCE-READ by reviewers at `XinFinOrg/XDPoSChain` `03a7b9f`: the reference vote signs the proposed block info and the gap number |
| Timeout | X | X | X | X | X | X (OPEN, see the note below) | - (SOURCE-READ at `03a7b9f`: the reference timeout signs the round and the gap number only; the high QC is not a signed field) | gap number |
| Seal | X | X | X | X | X | X | X: predecessor (parent) hash and the header fields the seal covers | signer address |
| Attendance record (exploratory candidate of the attendance design; **not** a validator-signed object in the first profile) | X | X | X | - | X | X | - | challenge id, signer key id |
| Owner binding: commitment | X | X | X | - | - | - | - | owner address, hash of the post-quantum key plus salt, nonce |
| Owner binding: reveal | X | X | X | - | - | - | - | owner address, the commitment hash, the post-quantum key, nonce |
| Reward claim | X | X | X | - | X (range of epochs claimed) | - | - | owner address, liability record id, one-use nonce, destination |

Notes (the first three lines are SOURCE-READ from the white paper or OPEN where marked):
- The commitment is made "with its present authority" (white paper section 5), so its first signature is classical. The reveal is signed by the post-quantum key. Which algorithm signs which part is not decided here.
- Attendance is an exploratory candidate only. In the first profile a validator key signs votes, timeouts, seals and the registration proof of possession, and nothing else (white paper section 12.2). The attendance row stays in this table so that the open design is visible; it gets no vectors until the attendance design decides that such an object exists and who signs it. No penalty attaches to it until the attendance tests pass.
- OPEN, timeout bytes: in the reference client the gap number of a timeout comes from the signer's local head, so one round can have two different timeout messages, and the committee a node uses can change when the epoch-switch block arrives (two open review findings on the timeout gap number and the committee). What exactly the timeout binds, including the key-set version column, is not final. No timeout vector is frozen before that is agreed and tested at an epoch boundary.
- The seal row says "header fields the seal covers": the exact header encoding is a client matter and must be pinned with the vectors before G1 passes.

## 3. Proposed signed bytes (not decided)

Proposal, for review. The aim is one fixed layout that two clients can build without choices.

```
context   = "xone-pq/v1/" || message_type_name          (ASCII, at most 255 bytes)
message   = chain_id      u64 big-endian
         || profile_id    u32 big-endian
         || message_type  u8
         || epoch         u64 big-endian   (0 if not applicable)
         || round         u64 big-endian   (0 if not applicable)
         || keyset_version u32 big-endian
         || keyset_hash   32 bytes         (hash of the ordered key set; hash function OPEN)
         || payload                         (fixed layout per object, see section 2)
```

The message type appears twice (context and message). That is on purpose: a library that ignores the context still cannot confuse two types.

Candidate context strings (proposal; the final strings are OPEN, section 5):

| Object | Candidate context string |
|---|---|
| Vote | `xone-pq/v1/vote` |
| Timeout | `xone-pq/v1/timeout` |
| Seal | `xone-pq/v1/seal` |
| Attendance | `xone-pq/v1/attendance` |
| Owner commitment | `xone-pq/v1/owner-commit` |
| Owner reveal | `xone-pq/v1/owner-reveal` |
| Reward claim | `xone-pq/v1/reward-claim` |

## 4. FIPS 204 facts that matter

Source: NIST FIPS 204. Sizes were checked against the library constants and against the NIST ACVP vector file in this directory (every 44 and 65 public key and signature in it has these lengths).

| Parameter set | Public key | Signature |
|---|---|---|
| ML-DSA-44 | 1,312 bytes | 2,420 bytes |
| ML-DSA-65 | 1,952 bytes | 3,309 bytes |

- FIPS 204 defines two signing modes. **Pure ML-DSA** signs the message `M` directly (`ML-DSA.Sign`). **HashML-DSA** signs a digest `PH(M)` together with the digest's OID (`HashML-DSA.Sign`). A pure signature does not verify as a HashML-DSA signature, and the reverse.
- Both modes take a **context string** of 0 to 255 bytes. A longer context is an error. The context is part of what is signed: a different context gives a different result.
- Signing may be **hedged** (fresh random bytes `rnd`) or **deterministic** (`rnd` = 32 zero bytes). FIPS 204 allows both. Verification does not depend on which was used, so the choice is a signer-side choice and does not change any vector's result.
- A verifier must reject a public key or signature of the wrong length, and a signature that fails the decoding checks (for example a malformed hint). These are rejects, not errors to skip.
- NIST also defines "internal" interfaces (`ML-DSA.Verify_internal`, and a variant that takes the message representative `mu`). They are in the ACVP file. They are not an interface that consensus code should use. They are in the vector file only to test the verifier's core.

## 5. OPEN choices (not decided here)

Each one needs an owner decision. Nothing below is a recommendation.

**OPEN-1: pure ML-DSA or HashML-DSA (pre-hash).**
- Pure: one signing path, simpler profile, the signer needs the full message. Cost: the message bytes must be present at the verifier (they are small for a vote, so this costs little); hardware modules that only accept a digest cannot be used.
- Pre-hash: a signer can sign a digest, for example inside a hardware module or remote signer. Cost: a second code path, the digest function and its OID become part of the profile, and a library bug in one path can hide behind the other. Extra risk: a collision in the digest function breaks the signature.
- Cross-cutting: whichever is chosen, every client must reject signatures of the other kind. The vector file has both kinds.

**OPEN-2: the final context strings.** Section 3 is a candidate. Open points: the exact naming, whether the profile id belongs in the context or only in the message, and whether one string covers a group of types. Cost of putting more in the context: longer strings (limit 255 bytes) and less reuse. Cost of putting less: more weight on the message layout alone.

**OPEN-3: the leanXMSS parameter set.** See section 6. The 1,894-byte signature figure in the plan is a prerelease value and is not final.

**OPEN-4: the exact byte layout in section 3** (field order, widths, the key-set hash function). Cost of changing it later: every vector and every client changes together.

**OPEN-5: how the reveal and commitment are signed** (which algorithm signs which part, section 2 notes).

## 6. leanXMSS (no vectors in this pass)

No leanXMSS vector exists in this pass. To add it we need:
1. A pinned specification and release of leanXMSS (the parameter set, hash function, tree height, signature layout).
2. At least two independent verifier implementations (the plan asks for two for each candidate).
3. A statement of how the one-time-key index and the anti-reuse rule enter the signed bytes and the verify result. The direction under review is in white paper section 12.2 (one fixed leaf per round and message kind from a pinned origin, leaf 0 for the proof of possession, and an equality check on the carried index outside the primitive). It is a direction, not a rule of this profile.
   - Leaf bounds (required for either leaf rule; signer and verifier): compute the leaf with checked arithmetic. Refuse when the round is before the pinned origin, when the kind is not assigned, on any arithmetic error, and when the leaf is outside the key's authorised range or past its last leaf. Leaf 0 is the registration leaf and never verifies as a vote, a timeout or a seal. A refusal returns a defined verdict. It does not crash, and it does not consume signer state. Release and debug builds must give the same result. Each arithmetic step is checked on its own; a check in a later step is not a reason to leave an earlier one unchecked. The verifier takes the key's authorised range as an input and tests it as its own named step, and its verdict says which bound failed (the range or the numeric limit).
   - One intent, two encodings: both candidates, and both halves of a hybrid signature, must authenticate the same typed consensus intent and the same authority (object kind, chain, genesis and fork, signing profile, committee context). Each scheme then encodes that intent as its primitive requires; the pinned leanXMSS library signs a fixed 36-byte message. The exact encodings are not decided here. Whether the existing ECDSA form covers the same fields is an open check. A mismatch holds the object; it does not waive a check. A registration proof of possession is a separate purpose and can never be accepted as a consensus message. Required negative vectors for the object table: a registration signature offered as a vote, as a timeout and as a seal, each refused; a vote offered as a registration, refused; a signature made for another chain, genesis or fork, refused. If an encoding carries the object kind in two places, the two must be equal, and a mismatch is a refusal. A leanXMSS signature is stateful, so a vector set must also include "same index used twice" cases for the signer side (white paper section 4).
4. Known-answer values from the specification authors, or a reference implementation to generate them, with the same class list as section 7 of `vectors/README.md`.

The parameter set is **not final**. Any size, such as the 1,894 bytes in the plan, must be replaced by the pinned release value before a vector is written.

## 7. Verifier implementations under test

For ML-DSA in this pass: `fips204` 0.5.0 and `ml-dsa` 0.1.2, both already pinned in this workspace. Two independent implementations for each candidate are still to be named for the differential fuzz; this pass does not run that fuzz.

## 8. ML-DSA-65 convention of the lab code (B0 and the profile crate)

Status: one convention for every lab path that signs or verifies the ECDSA + ML-DSA-65 profile pair, so
the two runners of `conformance/pq-sig/mldsa65.tsv` agree. It is the lab's working choice for OPEN-1 and
OPEN-2, recorded so it cannot drift; the chain decision on both stays OPEN.

| Choice | Lab convention | Where it is fixed |
|---|---|---|
| Mode | Pure ML-DSA (`ML-DSA.Sign` / `ML-DSA.Verify`), no pre-hash | `crates/xone-pq-profile/src/pair.rs` (`verify_with_context`), `keys.rs` (`MlDsaKey`) |
| Message | The 36-byte typed message (keccak256 of the preimage, then the 4-byte trailer) | `crates/xone-pq-profile/src/msg.rs`, `labs/pq/b0/src/lib.rs` |
| Context | The kind's tag: `xone-pq/v1/vote`, `xone-pq/v1/timeout`, `xone-pq/v1/seal` (section 3 candidates) | `Kind::tag` in both crates; every corpus row carries it and both runners compare it with their own constant |
| Randomness | Signer hedged (fresh `rnd`); a verifier accepts any `rnd` | `MlDsaKey::sign` (operating-system randomness); corpus rows `V04`, `V05` |
| ECDSA half | Signs the first 32 bytes of the typed message | `crates/xone-consensus/src/v2/profile.rs` `ProfileScheme`, B0 `Classical::sign` |

Not this convention, and not B0 evidence: `crates/xone-primitives/src/crypto_hybrid.rs` signs
`hybrid_message` with an **empty** context (never active), and the devnet `crates/xone-consensus/src/v2/hybrid.rs`
uses its own message and domain tags. Corpus row `N10` shows that an empty-context signature is a reject
under this convention.

### 8.1. Lab consensus intent encoding

**SOURCE-READ.** This layout describes the lab implementation in
[`Intent::preimage` and `Intent::msg36`](../../crates/xone-pq-profile/src/msg.rs).
The production format decision stays open under OPEN-4.

Concatenate the fields below in order. Use unsigned big-endian integers at the stated widths.
The ASCII tag has no terminator. All hashes are raw bytes.

| Field | Encoding |
|---|---|
| Tag length | `u8`, number of bytes in the tag |
| Tag | `xone-pq/v1/vote`, `xone-pq/v1/timeout` or `xone-pq/v1/seal` |
| Kind code | `u8`, 1 for vote, 2 for timeout, 3 for seal |
| Chain ID | `u64` |
| Genesis hash | 32 bytes |
| Fork ID | `u32` |
| Profile ID | `u32` |
| Epoch | `u64` |
| Round | `u64` |
| Gap block number | `u64` |
| Key-set version | `u32` |
| Key-set hash | 32 bytes |
| Payload | 32 bytes |

The [intent builders](../../crates/xone-consensus/src/v2/profile.rs) use Keccak-256 of the RLP
block info for a vote, the V2 header seal hash for a seal, and 32 zero bytes for a timeout.
For the round-only timeout form the selected profile supplies the profile ID. Keep the chain ID,
genesis hash, fork ID and round, and set epoch, gap, key-set version, key-set hash and payload to zero.

The 36-byte typed message is `Keccak-256(preimage) || 0x584401 || kind_code`. ECDSA signs the
first 32 bytes. ML-DSA-65 signs all 36 bytes and uses the tag as its context. The
[leanXMSS-160 adapter](../../crates/xone-pq-profile/src/pair.rs) appends four zero bytes to the
typed message and passes the resulting 40 bytes to the primitive. Binding chain ID, genesis and
fork in the signed bytes makes network separation independent of the operator's key-use rule.

A second client can rebuild every byte from [`vectors/intent-preimage.json`](vectors/intent-preimage.json)
alone: each case lists all input fields (integers as decimal strings) with the preimage, the typed message, the
ECDSA digest and the 40-byte leanXMSS-160 message. Twelve cases cover each kind, the round-only timeout, distinct
bytes in every field (a swapped or mis-sized field changes the preimage), and all-zero and all-maximum values.

The [typed-message vectors](../../labs/pq/b0/testdata/typed_message.tsv) include a vote, timeout
and seal, mutations of the vote's chain ID, genesis and fork ID, and a round-only timeout.
The [profile test](../../crates/xone-pq-profile/tests/vectors.rs) gives the inputs for the first
six rows. The round-only vector uses round 1800 and profile ID 2 with the same chain ID, genesis
and fork ID. The [G1 signature corpus](../../conformance/pq-sig/README.md) gives verification
verdicts for ML-DSA-65 and leanXMSS over the typed messages. Independent client parity remains
still open work.
