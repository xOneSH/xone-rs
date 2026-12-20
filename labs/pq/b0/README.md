# B0 lab: shared XDPoS fixture contract, two candidates

Lab and test code only. No chainspec row, node code or fork date selects anything here. Mainnet
stays on hold. This is not a post-quantum claim. Neither candidate is a default, and ML-DSA-44
is not a candidate.

One contract (`src/lib.rs`) runs unchanged against both candidates:

| Candidate | Build | Test binary |
|---|---|---|
| leanXMSS | leanVM `c61a17c4349fc810cb3715cf6d7ae71a871da365` (tag `bindings-v0.23.0-beta.3`), crate `lean_xmss` | `tests/leanxmss.rs` |
| ML-DSA-65 | `fips204` 0.5.0 signs (hedged, kind context string); `ml-dsa` 0.1.2 cross-verifies every verdict | `tests/mldsa65.rs` |

Both halves of every hybrid signature (ECDSA secp256k1 and the candidate) must verify.

## Contract

- **Typed message, 36 bytes**: `keccak256(preimage) || 0x58 0x44 0x01 || kind_code`. The preimage
  is a length-prefixed domain tag per kind, the kind code, chain id, genesis hash, fork id,
  profile id, epoch, round, gap, key-set version, key-set hash and payload, all fixed-width big
  endian. The verifier rebuilds the bytes from the object and checks the trailer kind code.
  Known answers: `testdata/typed_message.tsv` (both binaries check the same file).
- **Leaf rule**: `leaf = 1 + stride * (round - R_F) + slot`, checked arithmetic only. Stride 3
  (vote, timeout, seal) and the open stride-4 timeout-parity candidate. Refused: round before
  `R_F`, unassigned slot, any overflow, a leaf past `u32::MAX` (never wraps), a leaf outside the
  key's range (refused before the library is called; no signer state is consumed). Leaf 0 (proof
  of possession) never verifies as a consensus message.
- **Stride-4 timeout slot**: `1 + (((gap + Gap) / Epoch) mod 2)` with `Epoch` 900 and `Gap` 450.
  The index is derived from the signed gap; no field is added to the message. The first gap is
  clamped to 0, so the real gaps run 0, 450, 1350, 2250 and so on, and gaps 0 and 450 take
  different slots (`gap / Epoch` alone would give both the same slot), and so different
  leaves. The signing-view rows of the vector file name the head of the signer's view; the
  admission verdict of a certificate under a verifier's head is not modelled here.
  The gap comes from a block number, as in the reference `GapBlockNumber`: the switch block's
  number, or the head's number plus one at a prospective switch. Never from a round: block
  numbers fall behind rounds at every timeout. The gap index is not the epoch number; two
  consecutive epochs can share a gap, and then their boundary timeouts carry the same bytes.
  There is one gap path, `gap_block_number`. The lab chain runs block numbers 53 behind rounds
  (`LAB_OFFSET`), so a gap read off a round fails the vectors. Vectors:
  `testdata/timeout_slot.tsv`, whose signer rows name the head's round and take their gap from
  `send_timeout_gap_in_view`.
- **Durable signer**: the record is written and synced (and the directory synced when the log is
  created) before a signature leaves the process. Same message at a used slot returns the stored
  bytes; another message is refused, also after a restart and after a real process abort between
  record and signature. A record with no signature line found at open burns its leaf: nothing is
  signed at that leaf again, not even the same message. Only a missing or empty log means an empty
  history: any other open or read error, a torn last line, a duplicate record or signature line, or
  a stored signature that does not verify for its record fails closed. A model of a power cut drops
  the bytes not yet synced, or keeps a torn prefix of them: a reserved record survives, and every
  torn prefix of a record makes the signer refuse to open.
- **Restore floor**: a restore takes the highest certified round from the chain, the highest round
  recorded in the backup and the backup's own floor lines, keeps the largest, and refuses every
  round at or below it plus one, for every kind; a byte-identical replay of a message the backup
  already signed is refused too. The sum does not wrap: a floor of `u64::MAX` refuses every round.
  The floor is written to the log and synced before any signing, so a restart keeps it; a corrupt
  floor line fails closed and the highest of several floor lines wins. With no chain floor the
  restored signer does not start. Any store error on append, sync or read refuses with no signature;
  a failed signature line burns its leaf. Opening the log creates it when it is missing (a missing
  directory fails closed). The file store holds an exclusive lock on the log for the life of the
  handle (any lock error other than a lock held elsewhere also fails closed): a second signer or a
  restore on the same host is refused while the first holds it, and a log changed under a handle is
  refused at its next write. The drill restores 40 distinct seats of 108: they refuse every kind at
  the floor plus one, the 68 online seats sign, and no timeout certificate of the 108 forms (68 is
  below the quorum of 73; the same 68 do form one over the 68 alone). A fence across hosts needs the
  custody design and is not modelled.
- **Quorum**: `ceil(n * 0.667)` in integers, `(n * 667).div_ceil(1000)`: 73 at 108, 60 at 89,
  49 at 73 and 72, 41 at 60, 28 at 41. Each roster has a refused `q - 1` and an accepted `q` case.
- **Certificates**: order-independent. Entries are verified first, then a signer with two
  different verified messages for one round is ambiguous, then members are counted.
- **Timeout fixture**: F1 to F7 run in a small lab model of the candidate rule, not the XDPoS
  engine, with two committees (epoch 1 and epoch 2) and two signer views. F8 (two independent
  clients) and F9 (competing switch blocks) are reported as blocked.

## Candidate (12 Dec 2026 review): round-only timeout and leaf 0 (Q-B, Q-C)

`round_only_cases` runs on both candidates. The round-only form, the leaf rule and the key range
are candidate (12 Dec 2026 review), none decided
(ballot ETH-XDC-PQ v2).

- **Round-only timeout**: `round_only_timeout` keeps the domain tag, kind, chain id, genesis, fork
  id, profile id (`ROUND_ONLY_PROFILE` = 2 marks the form) and round. It zeroes every field a signer
  reads from its head view: epoch, gap, key-set version, key-set hash and payload. One case per
  field shows the field changes the legacy bytes and not the round-only bytes. One case per context
  field shows it is still signed.
- **Head change in one round**: the same round seen from two forks with different block lags
  (`LabChain::FLAT` and `NO_LAG`) gives two reference gaps. The legacy form asks for two messages at
  one leaf and the durable signer refuses the second. The round-only resend returns the same bytes.
- **T1**: a fixed boundary round picks the form (legacy below it, round-only from it on). Both forms
  share one slot per (signer, round), in `TimeoutSlots` and at the signer's leaf. `build_tc_forms`
  refuses a certificate with an entry for another round, an entry in the wrong form (so no
  mixed-form certificate), or a signer with two messages. It counts committee members only.
- **T2**: the verifier takes the committee of `Epoch::of_round(round)` from the committee table;
  no head view and no signed gap is an input. The first round of epoch 2 is judged by the epoch-2
  committee and the last round of epoch 1 by the epoch-1 committee (each refused by the other).
  An epoch without a committee, a committee that lists one address twice, or an unknown member
  refuses the certificate. A repeated entry counts once.
- **Resend**: the round-only resend returns the same bytes after a restart, and a second message
  in the slot is still refused.
- **Leaf 0** (`Kind::Pop`, not in `Kind::ALL`): `pop_intent` binds the domain tag, chain id, genesis,
  fork id, owner and post-quantum public key. The durable signer signs it at leaf 0 only once: a
  resend returns the original bytes, a second message (another chain) is refused, also after a
  restart. `verify_pop` checks that the owner is the address of the classical key that signed
  (`eth_address`, with the known answer for private key 1), that the intent binds this owner and
  this post-quantum key, both halves, and, for leanXMSS, a carried leaf of 0. Refusals: another
  owner, another key, chain id, genesis, fork id, profile id, and a signature under the vote,
  timeout or seal domain tag. A proof of
  possession has no consensus leaf, never verifies as a consensus message, and a signer log with
  a consensus message at leaf 0 fails closed.
- **Process abort**: for both candidates, a real child process reserves a vote, a round-only
  timeout or a proof of possession and aborts before signing. After the reopen the record is there,
  a second message is refused and the reserved one is burned.
- **Review closure cases** (`review_closure_cases`, both candidates unless noted):
  `Q-B-epoch-cross-*`: two views of one round with different epoch fields: the legacy second
  message is refused, the round-only resend is byte-identical, also after a restart.
  `Q-B-rule4-*`: under leaf rule 4 the round-only message alone is one message, but the legacy and
  round-only forms take different leaves (`Q-B-rule4-forms-take-different-leaves`), so
  `Q-B-rule4-one-slot-per-signer-round-across-forms` is recorded as blocked (fail-expected).
  `T2-signer-offered-twice-counted-once`, `T2-committee-lists-member-twice-refused-not-counted-twice`:
  duplicate addresses. `T1-tc-all-legacy-at-boundary-refused`, `T1-tc-all-legacy-after-boundary-refused`.
  `RO-*-refused` and `POP-*-refused`: a swapped ECDSA half, a swapped post-quantum half and a
  post-quantum half over another message. `POP-message-names-other-owner-refused`,
  `POP-not-accepted-as-{vote,timeout,seal}` and `POP-{vote,timeout,seal}-not-accepted-as-proof`.
  `LOG-range-header-recorded`, `LOG-range-mismatch-refused` (stateful; not applicable to ML-DSA-65,
  which has `LOG-range-header-refused-for-stateless`).
- **Resend after a real abort**: a child process signs a proof of possession or a round-only
  timeout and aborts before returning (`*_sign_abort_resend` in both test binaries); after the reopen
  the resend verifies and carries the signature stored in the log, and a second message is refused.
- **Key range in the log**: a stateful log carries a `K <lo> <hi>` header before its first record;
  a log whose recorded range differs from the key's range is refused (`Refusal::KeyRange`). A log
  written before the header existed has none and is accepted; its range cannot be checked.
- Limits: exclusivity of one key per network across separate log files or hosts is not modelled
  (the lab sees one log file at a time, so a second fresh log for the same key is not refused).
- Not modelled: which committee has authority at the switch round under another head view (B4),
  the migration of live nodes across the boundary, and a second client (F8).

## Relation to the first leanXMSS lab check

The draft first leanXMSS lab check (`labs/pq/leanvm/tests/g1_leanxmss.rs`, same leanVM pin) has its
own copy of the stride-3 leaf rule, where its `kind` parameter is the slot (0 vote, 1 timeout,
2 seal). Here the slot is separate from `Kind::code()` (1, 2, 3: the trailer byte). This crate's
`LeafRule` is meant to be the one canonical lab rule: whichever lands second should point at it,
and the other check's parameter should be renamed `slot`.

Every case returns pass, fail, blocked or not applicable. Blocked is never counted as a pass.

## ML-DSA-65 provider pins and code lineage

Both pins are exact (`=`) in this lab and in `crates/xone-pq-profile`. Checksums are from
`Cargo.lock` (identical in the root lock and `labs/pq/b0/Cargo.lock`). Source repository and commit
are from each crate's `.cargo_vcs_info.json` and `Cargo.toml` in the crates.io package. This is
SOURCE-READ provenance, not a security verdict.

| Crate | Version | crates.io sha256 | Source repository | Commit | Path in repo | License |
|---|---|---|---|---|---|---|
| `ml-dsa` | 0.1.2 | `6f6d49c3f3f0e10e18ca975ffda66f8da0ec36521c1d911adcbc521bf0743f5c` | `github.com/RustCrypto/signatures` | `25e6bf946725ace2af69b15874c29131acc7db60` | `ml-dsa` | Apache-2.0 OR MIT |
| `fips204` | 0.5.0 | `a823e139c2d539b1b735d31cdce8b0b356671585eac3d54dec79d1d15052093b` | `github.com/integritychain/fips204` | `66129c49273f3daa1338f9634acdf84ee8d1faf8` | (root) | MIT OR Apache-2.0 |

The two are separate code bases by different authors (RustCrypto, and Eric Schorn's `fips204`), so a
verdict they share is a two-implementation check at the library level. Independence of review,
audit and client is not claimed. `ml-dsa` 0.1.2 documents that it has not been independently audited.

NIST ACVP vectors: `conformance/pq-sig/acvp/` (pin `usnistgov/ACVP-Server` `c719d09ba78c58c8a2083f0967c23fafb2e088bc`,
`tr1` is a test revision; file digests and source `prompt.json` / `expectedResults.json` digests are in
each file). Runner: `crates/xone-pq-profile/tests/mldsa65_acvp.rs`, both providers.

| Vector type | Groups | Result path |
|---|---|---|
| keyGen | all ML-DSA-65 (25 cases) | both providers: public key; `fips204`: secret key too |
| sigGen external pure, seed key | 5 (deterministic), 29 (supplied `rnd`) | both providers, byte equality with NIST; both verify |
| sigGen external pure, expanded key | 7, 31 | `fips204` only (see below); both verify |
| sigVer external pure | 3 (accept and reject) | both providers |
| sigGen/sigVer HashML-DSA (`preHash`) | 6, 8, 30, 32; 4 | NOT RUN: not the path of `keys.rs`; `ml-dsa` 0.1.2 has no prehash API |
| sigGen/sigVer internal, `externalMu` | 17-20, 41-44; 9, 10 | NOT RUN: `fips204` has no internal or mu API; not the xOne path |
| `ml-dsa` with expanded secret key | 7, 31 | NOT RUN: `from_expanded` is deprecated and can panic on a bad key |

The committed files hold only the ML-DSA-65 groups (all of them, run or not). The ACVP groups do not
contain the xOne 36-byte typed action; the shared corpus `conformance/pq-sig/mldsa65.tsv` does. A
public-vector pass is neither formal validation nor F8/F9.

## leanXMSS qualification evidence

Classes: MEASURED (run on the commit of this change), SOURCE-READ, OPEN. A lab verdict qualifies only
what it measures. Nothing here activates a profile, picks a scheme or changes a built-in network.

**Pin and lineage (SOURCE-READ).** `lean_xmss` 0.1.0 from `github.com/leanEthereum/leanVM`, crate
`crates/lean_xmss`, commit `c61a17c4349fc810cb3715cf6d7ae71a871da365` (tag `bindings-v0.23.0-beta.3`),
licence MIT OR Apache-2.0. A git dependency has no crates.io checksum: `Cargo.lock` (root and this lab)
records `source = "git+https://github.com/leanEthereum/leanVM?rev=c61a17c4…#c61a17c4…"`, so the commit
is the pin. Only `crates/xone-pq-profile`, `labs/pq/eip8483-reg`, `labs/pq/leanvm` (dev) and this lab
name it; no release tree reaches it (`no_ship`, `ci/pq-profile-dep-receipts.sh`). Public key 36 bytes,
signature 1,894 bytes, message 36 bytes, one tree of height 32; signing is deterministic.

| Qualification item | Evidence | Class |
|---|---|---|
| Shared B0 corpus on the pin | `conformance/pq-sig/leanxmss.tsv`, 21 rows (9 primitive accepts, 5 profile accepts, 3 hybrid accepts), written and re-run by `b0_leanxmss_shared_corpus`; the node runner `pq_sig_corpus.rs` gives every row's verdict through `PqPair::verify` and its own leaf rule | MEASURED |
| Both halves, typed action, kind trailer, leaf rule | corpus classes: one half valid, another kind's trailer, wrong leaf, leaf 0, round before the key's first round, another chain id, epoch and fork id | MEASURED |
| Valid and rejected cases compared independently | `labs/pq/xcheck/leanxmss/run.sh`: the Solidity reference verifier `LeanXmssReference.sol` (MIT) of `ethereum/leanxmss-evm-verifier` at `b7378cb34a98ad8d5670fdc3204780e74929a2a9` (same leanVM commit; file sha256 `416a44e3…6828`), written from the specification with no Rust binding, gives the `prim` column of all 21 rows (forge 1.9.0, solc 0.8.38) | MEASURED, primitive only |
| Public vectors at the pin | the same repository's `vectors/` (756 cases, `SHA256SUMS` checked, its digest pinned in `run.sh`; not vendored) through the node's primitive path, `crates/xone-pq-profile/tests/leanxmss_evm_vectors.rs`: 233 verify at their listed leaf, 500 rejected, 23 refused by length | MEASURED |
| Restored leaf range (survivor case) | `LOG-range-header-recorded`, `LOG-range-mismatch-refused` here; `crates/xone-pq-profile/tests/leaflog_evidence.rs` restore over a log of another range | MEASURED (earlier changes) |
| Restart, durable reservation, idempotent resend, exhaustion, rotation | `*_process_abort_recovery`, `*_sign_abort_resend` here; `leaflog_evidence.rs`, `leaflog_abort.rs`, `leaflog/tests.rs` in the profile crate | MEASURED (earlier changes) |
| Exclusive ownership | one log, one host: exclusive lock, second handle refused. Across log files or hosts: needs the custody design | OPEN |
| Leaf stride, timeout form, old/new committee context | candidates only (stride 3 here; stride 4 and the round-only form are recorded, not chosen) | OPEN, owner decision |
| Authenticated prior roster and role-key handoff | roster and quorum work owns it | OPEN |
| F8: a second, independent XDPoS client over the same corpus | the Solidity reference checks the primitive only: not the typed message, the leaf rule, the ECDSA half, envelope parsing or committee membership | OPEN (external) |
| F9: competing switch blocks against a reference engine | not modelled | OPEN (external) |

The Solidity reference is a separate code base, but it was written by the maintainers of the vectors,
which leanVM itself generates; agreement is a two-implementation check of the primitive, not an
independent client, audit or review. The node runner and this lab call the same `lean_xmss` crate.

Run: `labs/pq/xcheck/leanxmss/run.sh` (git, forge, cargo and network).

## ML-DSA-65 qualification ledger

One row per item of the ML-DSA-65 qualification list. MEASURED: a test in this tree runs it and must pass. SOURCE-READ: read in
the code, not run as a test. OPEN: not done here. A row is lab evidence only: no network activates the
profile, and no row is a security verdict or an F8/F9 pass. The run (commit, toolchain, commands and
counts) is in the pull request that last changed this table.

| Qualification item | Status | Evidence |
|---|---|---|
| Exact `-65` parameter set, 1,952 B key, 3,309 B signature | MEASURED | `crates/xone-pq-profile/tests/pair.rs` `pair_sizes_match_library`; `b0_mldsa65_measure` |
| Provider pins and code lineage | SOURCE-READ | the pins table above |
| NIST ACVP keyGen, sigGen (groups 5, 29; 7, 31 with `fips204` only), sigVer (group 3) on the external pure interface | MEASURED | `crates/xone-pq-profile/tests/mldsa65_acvp.rs`, both providers |
| Shared corpus of the 36-byte typed action with the kind tags as context | MEASURED | `conformance/pq-sig/mldsa65.tsv`, 24 rows; `b0_mldsa65_shared_corpus`, `pq_sig_corpus.rs` |
| Both directions: `fips204` signs and `ml-dsa` verifies, and the reverse | MEASURED | `b0_mldsa65_common_cases`, `b0_mldsa65_reverse_common_cases`, `mldsa_context_binds_kind` |
| Encoding and rejection agreement, both halves required, key and role binding | MEASURED | corpus rows `N01`-`N19`; B0 common cases (hybrid rule) |
| Hedged signatures verified both ways, not compared as bytes | MEASURED | corpus rows `V04`, `V05`; `b0_mldsa65_rnd_zero_is_the_deterministic_signature` |
| Key or signature of a wrong length (outside ACVP) | MEASURED | `mldsa_wrong_length_key_or_signature_refused` (empty, one byte short, one byte long) |
| A failed source of randomness (outside ACVP) | MEASURED | `keys::tests::mldsa_failed_randomness_gives_no_signature`: no signature, no fallback without randomness |
| Signer fence: clean state | MEASURED | `crates/xone-consensus/tests/pq_profile_sign.rs` `vote_timeout_seal_roundtrip_both_pairs` |
| Signer fence: stale state (a restored safety record or leaf log) | MEASURED | `stale_record_or_stale_leaf_log_never_signs_another_action` |
| Signer fence: unavailable state (lost log, failed write, remote backend) | MEASURED | `lost_leaf_log_refuses_signing`, `crash_between_record_and_signature_never_resigns`, `remote_backend_refused_under_profile` |
| A permitted retry returns the stored decision, also after a restart | MEASURED | `retry_returns_identical_bytes`; B0 process-abort cases (`*_process_abort_recovery`, `*_sign_abort_resend`) |
| Bytes by role with the leanXMSS roster and workload | MEASURED | `labs/pq/profile-smoke/BYTE-BUDGET.md` (encoded vote, timeout, QC, TC, extra), `labs/pq/profile-smoke/COMPARISON.md` |
| Pure or prehash interface, context and signing mode as a chain rule | OPEN | the lab uses pure ML-DSA, the kind tag as context and hedged signing; the chain decision stays OPEN in `spec/pq/signing-profile.md` section 8 (OPEN-1, OPEN-2) |
| Lost-key recovery and validator custody | OPEN | tracked separately; no production signer here |
| F8: a second, independent XDPoS client verifies the same corpus | OPEN, external | needs a client outside this repository; B0 reports it as blocked |
| F9: replay through the reference engine with authenticated handoff | OPEN, external | needs the reference client; B0 reports it as blocked |
| Independent audit of `ml-dsa` 0.1.2 | OPEN, external | its documentation says it is not audited |

## Run

```
cd labs/pq/b0
RUSTUP_TOOLCHAIN=1.100.1 cargo test --release -- --nocapture --test-threads=1
RUSTUP_TOOLCHAIN=1.100.1 cargo test -- --nocapture --test-threads=1   # debug: same transcript
```

Set `B0_RECEIPT_DIR` to write the per-case transcripts and the measurements. Timings are
one-host lab timings and are measured in release builds only. Storage figures elsewhere are
decimal GB (10^9 bytes).
