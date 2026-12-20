# Role-key recovery for a lost ML-DSA-65 key (design note)

Status: design for a later registry version. Devnet scope only. The registry contract of the devnet
(`crates/xone-primitives/contracts/PqRoleRegistry.sol`) does not change in this note, and no public
network gets a registry change from it.

## 1. The gap

The devnet registry has three change paths for a role key (seal 0, vote 1, timeout 2):

| Path | Who signs | Covers |
| --- | --- | --- |
| `register` | ECDSA key and a proof of possession by the new key | the first key of a role |
| `rotate` | ECDSA key, the current key, and a proof by the new key | a planned key change |
| `revoke` | ECDSA key and the current key (`xone pq revoke`) | a stolen key, whose holder can still sign |

All three need a key that the validator holds. When the current ML-DSA-65 key of a role is lost:

- `rotate` and `revoke` cannot be signed.
- A revoked role stays revoked, and `register` refuses it.
- The consensus verifiers refuse an ECDSA-only vote, timeout or seal from a validator that has a
  registered key (`v2::hybrid::HybridScheme`). So the validator signs nothing that counts.
- The only exit today is the 0x88 `resign`, then a new candidate. The stake stays locked for the
  resign period, and the validator set changes for an event that concerns one key.

Below 73 working signers the chain stops. One bad release of a key tool, or one lost backup at
several operators, can remove several seats at once.

## 2. What is already on main

This note does not repeat the key-specific revocation, which is already on main:

- `PqRoleRegistry.revoke(role, auth)`, signed by the current key, sent by the ECDSA key, effective
  at `targetEpoch()`. The candidate and its other roles do not change.
- `xone pq revoke --role <seal|vote|timeout>` and the shared revoke statement in
  `xone_primitives::pq_registry`.
- A revoked role maps to an empty key in the consensus key map, so no signature of that role
  counts, also no ECDSA-only signature.

That work covers a stolen key. It does not cover a lost key, and it does not bring a revoked role
back. This note is for those two cases.

## 3. Recovery rule

A later registry version adds one function:

```text
recover(validator, role, newKey, pop)
```

1. **Who may start it.** Only the owner of the candidate in the 0x88 validator contract
   (`getCandidateOwner(validator)`). The registry reads the owner with a STATICCALL at the time of
   the call. The coinbase (the validator's ECDSA key) cannot start a recovery. The reason: an
   attacker who has the node process has the coinbase key; the owner key is a separate key that is
   not on the node.
2. **New-key proof.** `pop` is the proof of possession of `newKey` with the tag
   `xone/pq-role-pop` and a new op value 3 (recover), over the same statement as a rotation: chain
   id, registry, validator, role, op, target epoch, `keccak256(current key)` or zero, and
   `keccak256(newKey)`. A recovery never adds a key that nobody holds.
3. **Delay.** The new key is valid from `targetEpoch() + 2` or later, so at least two full epochs
   after the epoch that a normal change would reach. The registry stores the pending recovery in the
   next free record, with `valid_from_epoch` set to that epoch.
4. **Event.** `RoleKeyRecovery(validator, role, owner, keccak256(newKey), validFromEpoch)` is
   emitted at the call. Monitoring (`docs/ops/pq-monitoring.md`) alerts on it.
5. **Cancel.** During the delay, the current key of the role can cancel the pending recovery with
   op 4 (cancel recovery), sent by the ECDSA key, as a rotation is. A validator that still holds its
   key can therefore stop a recovery that a stolen owner key started. The owner can also cancel its
   own pending recovery.
6. **Effect at the boundary.** At `validFromEpoch`, the new key counts and the old record ends
   (`valid_to_epoch = validFromEpoch`). This is the same two-record rule as a rotation, so the
   consensus reader (`pq_registry::read`, `v2::hybrid::registry_keys`) needs no change.
7. **Revoked role.** `recover` is the one path that may open a new record for a revoked role.
   The revoked record stays ended, and the history of the role stays readable.
8. **Rate.** At most one change per validator and role per target epoch, as today. A pending
   recovery blocks `rotate` for that role until it takes effect or is cancelled.

## 4. Why it adds no downgrade

A recovery path is also an attack path. The rule must not bring back a classical-only route to a
seat.

- At every height, a role that had a key still has a key: the old key until `validFromEpoch`, then
  the new key. The role is never "no PQ key" in the section 3.3 table of
  `docs/pq/proposals/validators-qc-tc.md`, so an ECDSA-only vote, timeout or seal never counts
  for that validator.
- A revoked role stays at an empty key until the recovery takes effect. Nothing counts in that
  window, also no ECDSA-only signature.
- The new key comes with a proof of possession, so the owner cannot point the role at a key that
  nobody holds, and cannot set a key of a different algorithm: the registry accepts only
  `ALG_MLDSA65` with a 1,952-byte key.
- The ECDSA key alone can never start a recovery. The owner key alone gets a new PQ key only
  after two epochs, in public (the event), and the current key can cancel it.

## 5. Order of work

1. Protect the stake owner first. If the owner key is weak (for example a self-owned candidate,
   section 3.1 of `validators-qc-tc.md`), owner authority adds nothing over the coinbase key. The
   stake issue must land before `recover` is enabled on any devnet row.
2. Add `recover` and the cancel op to the devnet registry, with the V-B tests of
   `crates/xone-evm/tests/pq_devnet_registry.rs` for: owner only, the delay, the event, cancel by
   the current key, a revoked role, and a second change in the same epoch.
3. Add `xone pq recover` (owner key) and `xone pq cancel-recovery` (current key).
4. Add the drill: a validator deletes its vote key, the owner starts a recovery, the validator
   keeps its seat after two epochs.

## 6. Keep the key out of the node

Recovery is for a lost key. The node process should also not hold the role keys, so that an
attacker who gets that process does not get them. On a PQ devnet the three role keys can sit in
the reference remote signer (`xone pq signer`), and the node runs with `--signer.remote` and no
`--mine.pq-key` (`docs/ops/remote-signer.md`, section "ML-DSA-65 role keys"). The safety
record stays in the node, and it is the only gate to a signature. The backup and restore drill for
the three role keys is in `docs/ops/keys.md`.

## 7. Open questions for the owner

- The delay: two epochs (about one hour at 900 blocks of 2 s) or longer.
- Whether a recovery also needs a co-signature by the coinbase key while the validator is hybrid.
- Whether a cancel by the current key should also lock out further recoveries for some epochs.
