# leanXMSS key-range rotation on a running chain

**Status: proposed design, step 1 of the key-range rotation work. Not implemented. Not active anywhere.** No field, key or
rule in this document exists in code yet. Lab profile path only. Chain ids 50 and
51 are out of scope: the profile row is refused there and this design does not change that.

## 1. Problem

A leanXMSS key signs each leaf once, and only leaves inside its range. Under the fixed leaf rule the
leaf is a function of the round (`crates/xone-pq-profile/src/msg.rs`, `LeafRule::leaf_for_slot`):

    leaf = 1 + stride * (round - origin_round) + slot        (stride 3 or 4)

Every validator uses the same leaf in the same round, so the whole committee comes to the end of its
range in the same round (`LeafRule::last_round`). After that round no vote, timeout or seal can be
signed and the chain stops. Timeouts use rounds too, so a chain that times out a lot reaches the end
sooner than its block count suggests.

| Range | Rounds at stride 3 | At a 2 s round | Key build (one call, lab measurement) |
|---|---|---|---|
| 16,384 leaves (profile keygen default) | 5,461 | about 3 h | about 0.5 s |
| 131,073 leaves | 43,691 | about 24 h | 4.0 to 4.3 s measured |
| one year | about 15.8 M | 365 days | about 47 M leaves, about 25 to 30 min (linear from the row above) |

The build cost grows with the length of the range, so one very long range is a slow start at every
restart (the lab leanXMSS key cache helps only when the cache file is present). Short ranges that rotate
are cheaper to build and limit what a stolen key can sign.

## 2. What exists

- The key range per validator: `PqKeyRow.leaves = (first_leaf, last_leaf)` in the profile row, in
  `keyset_hash`.
- `keyset_version` in the profile row and in every signed message (`msg.rs`, `Intent`). A signature
  under version 1 is not valid under version 2.
- A pruned key over a range has its own public key (`keys.rs`, `LeanKey::pruned`). A new range is a
  new public key, not an extension of the old one.
- The leaf log records its range in its header and refuses a log of another range. One log
  per key.
- The epoch of a message on the profile path is a function of its round
  (`v2/profile.rs`, `epoch_number = switch_epoch + round / epoch_len`), with the switch-committee rule
  (`headView` or `fromRound`) for timeouts near a switch.
- The node logs the last round its key can sign at start.

## 3. Design

### 3.1 A keyset is valid for a range of epochs

A keyset is `(keyset_version, keys, from_epoch)`. A message is checked against the keyset whose
`from_epoch` is the highest one at or below the message's epoch, the same epoch the committee is
chosen by today (the switch-committee rule). There is no overlap and no "either key" window: one
epoch, one keyset. This keeps the verify path one lookup and keeps a signature bound to one version.

### 3.2 Activation only at an epoch switch, by round

Because the epoch comes from the round, the switch point is exact and known in advance:
`first_round(E) = (E - switch_epoch) * epoch_len`. No block height has to be guessed.

### 3.3 Range rules (checked when the keyset is accepted)

For the old keyset `K` and the next keyset `K'` with `from_epoch = E`:

1. **Old range reaches the switch, with a margin.** `last_round(K) >= first_round(E) - 1 + M`. The
   margin `M` covers a `headView` timeout: its epoch is the head's, and the head can be behind the
   round. Proposed `M` = one epoch of rounds. With `fromRound`, `M` = 0 is enough but one epoch is
   still proposed, for safety.
2. **New range starts at or before the switch.** For every key of `K'`:
   `first_leaf <= leaf_for_slot(first_round(E), 0)` under `K'`'s leaf rule. A later first leaf would
   leave rounds that no key can sign.

   **Each key set restarts the leaf count** (`originRound` of the key set, added in step 4). Leaf 0 of
   every key is its proof of possession (EIP-8483), so every key covers leaves `0..=last`. With one
   count for the whole chain, a key of the second year would cover two years of leaves and its build
   cost would grow with the age of the chain. With `originRound = first_round(E)` the new key covers
   only its own run (leaf 1 is the switch round). The old key keeps the old origin, and the verifier
   reads the rule of the key set it checks.
3. **New range is long enough.** `last_round(K') >= first_round(E) + R`, with `R` the planned run
   before the next rotation. Proposed `R` = at least two rotation periods, so one missed rotation
   still leaves time.
4. **Same committee.** `K'` has one row per address of `K`, unless the roster changes at the same
   epoch (that is the roster work's rule, not this one).
5. **New keys.** No public key of `K'` is in `K`. Leaf reuse is per key, so a reused key with a new
   range would make the leaf log's single-range rule unsafe.
6. **Proof of possession.** Each row of `K'` carries its leaf-0 proof (`xone_pq_profile::pop`), as
   genesis rows do now.

A keyset that breaks a rule is refused and never becomes active.

### 3.4 How the next keyset reaches the chain

| Option | How | Ready when | Limits |
|---|---|---|---|
| **A. Scheduled in the genesis profile row** | The row gains `nextKeysets: [{keysetVersion, fromEpoch, keys}]`. `keyset_hash` and the `xprof` tag (RLPx Hello profile check) cover the whole list. | Now: no registry needed. | Every future key is fixed at genesis. A chain that runs past the last scheduled keyset still stops. Lab and fixed-length devnets only. |
| **B. Registered on chain** | Each validator sends its next key, range and proof of possession to the role-key registry before a deadline. The epoch switch reads the registry and makes the next keyset. | After the pre-break commitment registry accepts a leanXMSS key with a range. | Needs the registry, a deadline rule and a rule for a validator that does not register (3.6). |

**Recommendation:** build A first. It needs no registry, it lets the lab chain cross a rotation (the
rotation loop this design targets), and the range rules of 3.3 are the same in both. Build B on top when the commitment registry lands. A
real network (the isolated XDC leanXMSS devnet and later) needs B.

### 3.5 Producer and signer

- `--mine.pq-profile-key` takes one keystore file per key set, comma-separated. The node matches each
  key to its key set by its public key and its address, and says at start which key sets it holds,
  the last round of each, and which key sets of its address it has no key for.
- Each key has its own leaf log (`pq-leaf.log` for the genesis set, `pq-leaf-v<N>.log` after it), so
  the restart fence and the restore floor stay per key and do not change. A lost log is detected
  when every log is empty while the safety record has signed.
- The signer signs each message with the key of the key set the verifier checks it against: the key
  set of the message's epoch. From `first_round(E)` that is `K'`, except a `headView` timeout whose
  head is still in the old epoch: it is checked against `K`, so it is signed with `K`. That is what the
  margin of rule 1 is for. Leaves stay single-use, because each key has its own log and the leaf comes
  from the round. (Corrected in step 3: the first version of this note said `K` never signs after the
  switch, which would leave those timeouts unsigned.)
- **Warning.** The node logs a warning when the current round is within `W` epochs of
  `last_round(K)` and no next keyset is accepted. Proposed `W` = the rotation period divided by 4.
- **Fail closed.** If the next key is missing or its log is not readable at the switch, the node
  stops signing and says why. It does not fall back to the old key.

### 3.6 A validator that misses the rotation

- Option A: its row is in the schedule, but it may not have the secret loaded. It cannot sign from
  epoch `E`. It counts as missing, the same as an offline validator. The chain lives while 2/3 of
  the committee signs.
- Option B: a validator with no accepted next key is treated like a revoked key from epoch `E` (as
  the `pqStrictBlock` rule treats an unregistered key). Whether it is also penalised or removed is
  the owner's call. It is out of scope here.

## 4. Steps (one pull request each)

1. This note.
2. Record and activation (option A): `nextKeysets` in the profile row, the 3.3 checks at load, the
   keyset lookup by epoch in verify.
3. Producer switch: keystore per version, a leaf log per key, the switch at `first_round(E)`, the
   warning and the fail-closed stop.
4. Tests: a restart on each side of the switch, a validator without the next key, a keyset that
   breaks each rule of 3.3, and a `headView` timeout inside the margin.
5. Lab run: `labs/pq/profile-smoke/multihost.py`, 21 validators, 1,024-leaf ranges, two rotations.
   Red: the chain stops at the end of the first range. Green: it crosses both rotations with no
   missed round caused by the switch.

Option B is a separate pull request after the commitment registry.

## 5. Open points for the owner

- Rotation period on a real network (one day is a 4 s key build at stride 3).
- The margin `M` and the planned run `R` (3.3).
- What happens to a validator that misses a rotation under option B (3.6).
