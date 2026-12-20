//! Devnet only (slice 1): the storage layout of the masternode PQ role-key registry and its
//! pure reader. The registry is a devnet-only system contract installed as a genesis predeploy at
//! [`PQ_ROLE_REGISTRY_ADDRESS`]; no named network has it, and nothing here links a PQ library.
//! Layout and rules: `docs/pq/proposals/validators-qc-tc.md` section 3.1. Consensus reads it at
//! the gap snapshot (`xone-consensus` feature `pq-devnet`).
//!
//! Each `(validator, role)` has [`RECORDS`] records, so a rotation can write the next key while the
//! current one stays valid up to the epoch boundary. Record `k` starts at
//! `base = keccak256(keccak256(validator_word || role) || k)`:
//! - `base`: `alg_id << 128 | valid_from_epoch << 64 | valid_to_epoch`, zero when empty;
//! - `base + 1 + i`: the `i`-th 32-byte word of the public key (the last word zero-padded on the
//!   right), `pq_sizes(alg_id).public_key` bytes in all (1,952 for ML-DSA-65).
//!
//! A record is valid in epoch `e` when `valid_from_epoch <= e` and (`valid_to_epoch == 0` or
//! `e < valid_to_epoch`).
//!
//! The epoch `e` is [`epoch_index`], a block-number index, not the XDPoS v2 round epoch: the
//! contract sees only `block.number`, and v2 epoch switches go by round, so two switch blocks in
//! one `epoch`-block window share a gap block and therefore one key set.

use alloy_primitives::{address, Address, Bytes, B256, U256};

use crate::crypto_hybrid::pq_sizes;
use crate::pq_tx::word;

/// The predeploy of the role-key registry. Provisional, devnet genesis only; no precompile row
/// executes it (`crates/xone-evm/tests/pq_address_reservations.rs`).
pub const PQ_ROLE_REGISTRY_ADDRESS: Address = address!("0000000000000000000000000000000000005051");

/// Runtime bytecode (hex, no `0x`) of `contracts/PqRoleRegistry.sol`, the code a devnet genesis
/// puts at [`PQ_ROLE_REGISTRY_ADDRESS`] (`xone network init --pq` installs the same runtime).
/// Compiled with solc `0.8.28+commit.7893614a` (static Linux binary, sha256 `9a0fb7e0db2c0641...`,
/// as listed in binaries.soliditylang.org `list.json`), flags `--optimize --optimize-runs 200
/// --evm-version paris --bin-runtime --metadata-hash none`.
/// - source sha256: `57cbcac4060bcc201e99be473bba6d3ad42d579271aedd7b2ea2780b618b0ec9`
/// - this hex text sha256: `0af60effc57722a5fd110b27b314c270d5d7de8ea0c520313aa377a4b1856faf`
/// - runtime bytes sha256: `e0875ca35f6a464bbb0159c22a81f83de202e5732d1740525c7edcf2523d8daa`
///
/// The source's "NOT YET COMPILED" header predates this output; the file is kept byte-identical
/// to the compiled input so its pinned sha256 holds. Behaviour tests: V-B10 to V-B13 in
/// `crates/xone-evm/tests/pq_devnet_registry.rs`.
pub const PQ_ROLE_REGISTRY_RUNTIME_HEX: &str =
    include_str!("../contracts/PqRoleRegistry.bin-runtime");

/// Records per `(validator, role)`: the current key and the next one.
pub const RECORDS: u8 = 2;

/// The registry epoch of the epoch-switch block `switch_block`: `switch_block / epoch`, the index
/// whose gap block is `switch_block - switch_block % epoch - gap` (XDPoS v2 `getSnapshot`). The
/// predeploy stamps a change sent in block `n` with the first index whose gap block is at or after
/// `n`, `(n + gap - 1) / epoch + 1`, so the reader at that gap block's post-state sees it. A v2
/// switch is by round; two switches in the same window read the same snapshot and the same index.
pub fn epoch_index(switch_block: u64, epoch: u64) -> u64 {
    switch_block.checked_div(epoch).unwrap_or(0)
}

/// The roles of section 3.1, one key each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Seal,
    Vote,
    Timeout,
    SignTx,
}

impl From<Role> for u8 {
    fn from(r: Role) -> u8 {
        match r {
            Role::Seal => 0,
            Role::Vote => 1,
            Role::Timeout => 2,
            Role::SignTx => 3,
        }
    }
}

/// One registry record of a `(validator, role)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleKey {
    pub alg_id: u16,
    pub public_key: Bytes,
    pub valid_from_epoch: u64,
    /// Exclusive; 0 is open-ended.
    pub valid_to_epoch: u64,
}

impl RoleKey {
    fn valid_in(&self, epoch: u64) -> bool {
        self.valid_from_epoch <= epoch && (self.valid_to_epoch == 0 || epoch < self.valid_to_epoch)
    }
}

/// The key of a `(validator, role)` in one epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyState {
    /// No record valid now or before: the validator signs classical.
    Unregistered,
    Active(RoleKey),
    /// A record ended and none is valid now: no signature of this role counts.
    Revoked,
}

/// The header slot of record `k` of `(validator, role)`.
pub fn record_slot(validator: Address, role: Role, k: u8) -> B256 {
    word(
        word(validator.into_word(), U256::from(u8::from(role))),
        U256::from(k),
    )
}

fn slot_at(base: B256, i: usize) -> B256 {
    B256::from(U256::from_be_bytes(base.0).wrapping_add(U256::from(i)))
}

/// The header word of a record: `alg_id << 128 | valid_from_epoch << 64 | valid_to_epoch`.
fn head(alg_id: u16, valid_from_epoch: u64, valid_to_epoch: u64) -> U256 {
    (U256::from(alg_id) << 128) | (U256::from(valid_from_epoch) << 64) | U256::from(valid_to_epoch)
}

/// The slot writes that put `key` in record `k` of `(validator, role)`.
pub fn writes(validator: Address, role: Role, k: u8, key: &RoleKey) -> Vec<(B256, U256)> {
    let base = record_slot(validator, role, k);
    let head = head(key.alg_id, key.valid_from_epoch, key.valid_to_epoch);
    let mut w = vec![(base, head)];
    for (i, chunk) in key.public_key.chunks(32).enumerate() {
        let mut b = [0u8; 32];
        b[..chunk.len()].copy_from_slice(chunk);
        w.push((slot_at(base, 1 + i), U256::from_be_bytes(b)));
    }
    w
}

fn record<E>(base: B256, sload: &impl Fn(B256) -> Result<U256, E>) -> Result<Option<RoleKey>, E> {
    let head = sload(base)?;
    if head.is_zero() {
        return Ok(None);
    }
    let field = |shift: usize| u64::try_from((head >> shift) & U256::from(u64::MAX)).unwrap_or(0);
    let alg_id = u16::try_from((head >> 128) & U256::from(u16::MAX)).unwrap_or(0);
    // an unknown id reads as an empty key: present, so it fails closed in the verifier
    let len = pq_sizes(alg_id).map_or(0, |s| s.public_key);
    let mut key = Vec::with_capacity(len.next_multiple_of(32));
    for i in 0..len.div_ceil(32) {
        key.extend_from_slice(&sload(slot_at(base, 1 + i))?.to_be_bytes::<32>());
    }
    key.truncate(len);
    Ok(Some(RoleKey {
        alg_id,
        public_key: key.into(),
        valid_from_epoch: field(64),
        valid_to_epoch: field(0),
    }))
}

/// The key of `(validator, role)` in `epoch`, read through `sload` from
/// [`PQ_ROLE_REGISTRY_ADDRESS`]. When both records are valid, the later `valid_from_epoch` wins.
pub fn read(validator: Address, role: Role, epoch: u64, sload: impl Fn(B256) -> U256) -> KeyState {
    match try_read(validator, role, epoch, |slot| {
        Ok::<_, core::convert::Infallible>(sload(slot))
    }) {
        Ok(state) => state,
        Err(never) => match never {},
    }
}

/// Read the epoch key from a storage source that can fail.
pub fn try_read<E>(
    validator: Address,
    role: Role,
    epoch: u64,
    sload: impl Fn(B256) -> Result<U256, E>,
) -> Result<KeyState, E> {
    let mut records = Vec::new();
    for k in 0..RECORDS {
        records.extend(record(record_slot(validator, role, k), &sload)?);
    }
    if let Some(r) = records
        .iter()
        .filter(|r| r.valid_in(epoch))
        .max_by_key(|r| r.valid_from_epoch)
    {
        return Ok(KeyState::Active(r.clone()));
    }
    Ok(
        match records
            .iter()
            .any(|r| r.valid_to_epoch != 0 && r.valid_to_epoch <= epoch)
        {
            true => KeyState::Revoked,
            false => KeyState::Unregistered,
        },
    )
}

/// The second-family backup of the vote key (`docs/pq/proposals/validators-qc-tc.md`
/// section 3.7): SLH-DSA-SHA2-128s, the only id a backup may name. The vote and timeout roles share it.
pub const BACKUP_ALG: u16 = 0x0004;

/// The record index of the backup commitment on the vote role, next to the [`RECORDS`] key records.
/// Its header word has the layout of a key record (id, `valid_from_epoch`, `valid_to_epoch`) and
/// the next slot holds the commitment `C` ([`backup_commitment`]).
pub const BACKUP_RECORD: u8 = RECORDS;

/// `C = keccak256(alg_id (2 bytes, big endian) || pk)` (`docs/pq/proposals/dormant-backup.md`
/// section 3 rule 1).
pub fn backup_commitment(alg_id: u16, pk: &[u8]) -> B256 {
    alloy_primitives::keccak256([&alg_id.to_be_bytes()[..], pk].concat())
}

/// The slot writes that store the backup commitment `c` of `validator` for `alg_id`, valid in epochs
/// `valid_from_epoch..valid_to_epoch` (0 is open-ended).
pub fn backup_writes(
    validator: Address,
    alg_id: u16,
    c: B256,
    valid_from_epoch: u64,
    valid_to_epoch: u64,
) -> Vec<(B256, U256)> {
    let base = record_slot(validator, Role::Vote, BACKUP_RECORD);
    vec![
        (base, head(alg_id, valid_from_epoch, valid_to_epoch)),
        (slot_at(base, 1), U256::from_be_bytes(c.0)),
    ]
}

/// The backup commitment of `validator` valid in `epoch`. `None` when there is none, when it is out
/// of its window, or when it names another id than [`BACKUP_ALG`] (id 6, stateful, included): no
/// backup, so nothing of the validator counts once the switch row is active.
pub fn read_backup(validator: Address, epoch: u64, sload: impl Fn(B256) -> U256) -> Option<B256> {
    let base = record_slot(validator, Role::Vote, BACKUP_RECORD);
    let h = sload(base);
    let field = |shift: usize| u64::try_from((h >> shift) & U256::from(u64::MAX)).unwrap_or(0);
    let window = RoleKey {
        alg_id: u16::try_from((h >> 128) & U256::from(u16::MAX)).unwrap_or(0),
        public_key: Bytes::new(),
        valid_from_epoch: field(64),
        valid_to_epoch: field(0),
    };
    (!h.is_zero() && window.alg_id == BACKUP_ALG && window.valid_in(epoch))
        .then(|| B256::from(sload(slot_at(base, 1)).to_be_bytes::<32>()))
}

/// Whether `pk` of `alg_id` reveals the commitment `c`: the id is [`BACKUP_ALG`], the key has the
/// exact size of the id and `keccak256(alg_id || pk) == c`. The signature is checked by the caller.
pub fn reveals(c: B256, alg_id: u16, pk: &[u8]) -> bool {
    alg_id == BACKUP_ALG
        && pq_sizes(alg_id).is_some_and(|s| s.public_key == pk.len())
        && backup_commitment(alg_id, pk) == c
}

/// Tag of the new-key proof of possession (`register`, `rotate`).
pub const POP_TAG: &str = "xone/pq-role-pop";
/// Tag of the current-key authorisation (`rotate`, `revoke`).
pub const CHANGE_TAG: &str = "xone/pq-role-change";

/// The bytes a registry proof signs (ML-DSA-65 pure, empty context), as `PqRoleRegistry._check`
/// frames them: `u8(len(tag)) || tag || u64be(chain_id) || abi.encode(registry, validator, role,
/// op, target_epoch, cur, next)`. `op` is 0 register, 1 rotate, 2 revoke; `cur` and `next` are
/// `keccak256` of the current and new key, or zero.
#[allow(clippy::too_many_arguments)]
pub fn role_message(
    tag: &str,
    chain_id: u64,
    validator: Address,
    role: u8,
    op: u8,
    target_epoch: u64,
    cur: B256,
    next: B256,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(1 + tag.len() + 8 + 7 * 32);
    m.push(u8::try_from(tag.len()).unwrap_or(u8::MAX));
    m.extend_from_slice(tag.as_bytes());
    m.extend_from_slice(&chain_id.to_be_bytes());
    for w in [
        PQ_ROLE_REGISTRY_ADDRESS.into_word(),
        validator.into_word(),
        B256::from(U256::from(role)),
        B256::from(U256::from(op)),
        B256::from(U256::from(target_epoch)),
        cur,
        next,
    ] {
        m.extend_from_slice(w.as_slice());
    }
    m
}

/// The bytes the current key of a role signs to revoke itself (op 2): [`role_message`] with
/// [`CHANGE_TAG`], `cur` the `keccak256` of `current_pk` and `next` zero. `xone pq revoke` and the
/// registry tests both build the statement here, so one change moves both.
pub fn revoke_message(
    chain_id: u64,
    validator: Address,
    role: u8,
    target_epoch: u64,
    current_pk: &[u8],
) -> Vec<u8> {
    role_message(
        CHANGE_TAG,
        chain_id,
        validator,
        role,
        2,
        target_epoch,
        alloy_primitives::keccak256(current_pk),
        B256::ZERO,
    )
}

/// ABI calldata of `sig(uint8 role, bytes...)`: the role word, one offset word per part, then
/// each part as its length word and its bytes zero-padded to 32.
fn role_calldata(sig: &str, role: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut head = alloy_primitives::keccak256(sig)[..4].to_vec();
    head.extend_from_slice(B256::from(U256::from(role)).as_slice());
    let mut tail = vec![];
    for p in parts {
        let offset = 32 * (1 + parts.len()) + tail.len();
        head.extend_from_slice(B256::from(U256::from(offset)).as_slice());
        tail.extend_from_slice(B256::from(U256::from(p.len())).as_slice());
        tail.extend_from_slice(p);
        tail.resize(tail.len().next_multiple_of(32), 0);
    }
    [head, tail].concat()
}

/// Calldata of `register(uint8 role, bytes key, bytes pop)`.
pub fn register_calldata(role: u8, key: &[u8], pop: &[u8]) -> Vec<u8> {
    role_calldata("register(uint8,bytes,bytes)", role, &[key, pop])
}

/// Calldata of `revoke(uint8 role, bytes auth)`: the key-specific revocation of the role's current
/// key. `auth` is that key's signature over [`role_message`] with [`CHANGE_TAG`], op 2, `cur` the
/// `keccak256` of the current key and `next` zero. No new-key proof: a revocation adds no key.
pub fn revoke_calldata(role: u8, auth: &[u8]) -> Vec<u8> {
    role_calldata("revoke(uint8,bytes)", role, &[auth])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashMap;

    use sha2::{Digest, Sha256};

    use super::*;

    fn sha256_hex(b: &[u8]) -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    }

    /// The embedded runtime and the committed source are the pinned compiler input and output.
    #[test]
    fn runtime_and_source_are_pinned() {
        let hex = PQ_ROLE_REGISTRY_RUNTIME_HEX;
        assert_eq!(
            sha256_hex(hex.as_bytes()),
            "0af60effc57722a5fd110b27b314c270d5d7de8ea0c520313aa377a4b1856faf"
        );
        let code = alloy_primitives::hex::decode(hex).unwrap();
        assert_eq!(
            sha256_hex(&code),
            "e0875ca35f6a464bbb0159c22a81f83de202e5732d1740525c7edcf2523d8daa"
        );
        // CBOR tail of `--metadata-hash none`: {"solc": 0.8.28}
        assert!(hex.ends_with("a164736f6c634300081c000a"));
        assert_eq!(
            sha256_hex(include_bytes!("../contracts/PqRoleRegistry.sol")),
            "57cbcac4060bcc201e99be473bba6d3ad42d579271aedd7b2ea2780b618b0ec9"
        );
    }

    fn key(n: u8, from: u64, to: u64) -> RoleKey {
        RoleKey {
            alg_id: 0x0002,
            public_key: vec![n; 1_952].into(),
            valid_from_epoch: from,
            valid_to_epoch: to,
        }
    }

    fn reader(st: &HashMap<B256, U256>) -> impl Fn(B256) -> U256 + '_ {
        |s| st.get(&s).copied().unwrap_or(U256::ZERO)
    }

    /// Pinned `(pk, C)` of `labs/pq/tests/backup_vote_key.rs`: SLH-DSA-SHA2-128s keys from a
    /// fixed-seed keyGen and `C = keccak256(0x0004 || pk)`. A change of the preimage changes every value.
    const BACKUP_VECTORS: [(&str, &str); 3] = [
        (
            "545454545454545454545454545454546c131f28da300b5bc90389790bee13eb",
            "8bc784ffa7637a5345e956d9cb32d6b84ce0d30143476183f76f6e222affa267",
        ),
        (
            "57575757575757575757575757575757b010b91fd5394b716554aade39852213",
            "dd6e003474f1da7fb587b1bf98b25d92e47a33d83081f007d8a9c0168fe5cc87",
        ),
        (
            "565656565656565656565656565656560c2ccf9c5240fca38ae69f9265da2da4",
            "c76d10fc53c4d3e4eb8ce2ffe877ab84972738278e485fd23c9d8585203f3136",
        ),
    ];

    #[test]
    fn backup_commitment_vectors_and_reveal_rules() {
        use alloy_primitives::hex;
        for (pk, c) in BACKUP_VECTORS {
            let (pk, c) = (
                hex::decode(pk).unwrap(),
                B256::from_slice(&hex::decode(c).unwrap()),
            );
            assert_eq!(backup_commitment(BACKUP_ALG, &pk), c);
            assert!(reveals(c, BACKUP_ALG, &pk));
            // another id, a wrong length, a flipped bit: refused
            for id in [0x0002, 0x0003, 0x0006, 0x0000, 0xEFFF] {
                assert!(!reveals(backup_commitment(id, &pk), id, &pk), "id {id}");
            }
            assert!(!reveals(c, BACKUP_ALG, &pk[..31]));
            let mut flip = pk.clone();
            flip[31] ^= 1;
            assert!(!reveals(c, BACKUP_ALG, &flip));
        }
        let (a, b) = (BACKUP_VECTORS[0].0, BACKUP_VECTORS[1].0);
        let c = backup_commitment(BACKUP_ALG, &hex::decode(a).unwrap());
        assert!(!reveals(c, BACKUP_ALG, &hex::decode(b).unwrap()));
    }

    /// The backup sits in its own record of the vote role: no key record, no other role and no
    /// other validator reads it, and it counts only inside its window and for id 4.
    #[test]
    fn backup_layout_window_and_id() {
        let v = Address::with_last_byte(1);
        let c = B256::repeat_byte(0xC5);
        let mut st: HashMap<_, _> = writes(v, Role::Vote, 0, &key(7, 0, 0))
            .into_iter()
            .collect();
        st.extend(backup_writes(v, BACKUP_ALG, c, 3, 9));
        assert_eq!(st.len(), 62 + 2);
        assert_eq!(
            read(v, Role::Vote, 5, reader(&st)),
            KeyState::Active(key(7, 0, 0))
        );
        assert_eq!(read_backup(v, 2, reader(&st)), None);
        assert_eq!(read_backup(v, 3, reader(&st)), Some(c));
        assert_eq!(read_backup(v, 8, reader(&st)), Some(c));
        assert_eq!(read_backup(v, 9, reader(&st)), None);
        assert_eq!(
            read_backup(Address::with_last_byte(2), 5, reader(&st)),
            None
        );
        for k in 0..RECORDS {
            assert_ne!(
                record_slot(v, Role::Vote, BACKUP_RECORD),
                record_slot(v, Role::Vote, k)
            );
        }
        assert_ne!(
            record_slot(v, Role::Vote, BACKUP_RECORD),
            record_slot(v, Role::Timeout, BACKUP_RECORD)
        );
        // id 6 (stateful) and any id but 4 read as no backup
        for id in [0x0002, 0x0006, 0x0005, 0xEFFF] {
            let st: HashMap<_, _> = backup_writes(v, id, c, 0, 0).into_iter().collect();
            assert_eq!(read_backup(v, 1, reader(&st)), None, "id {id}");
        }
    }

    #[test]
    fn a_failed_key_word_read_propagates() {
        let validator = Address::with_last_byte(1);
        let key_writes = writes(validator, Role::Vote, 0, &key(7, 3, 9));
        let missing_word = key_writes[20].0;
        let storage: HashMap<_, _> = key_writes.into_iter().collect();
        let load = reader(&storage);
        let state = try_read(validator, Role::Vote, 3, |slot| {
            if slot == missing_word {
                Err(slot)
            } else {
                Ok(load(slot))
            }
        });
        assert_eq!(state, Err(missing_word));
    }

    #[test]
    fn layout_round_trips_and_slots_are_distinct() {
        let v = Address::with_last_byte(1);
        let st: HashMap<_, _> = writes(v, Role::Vote, 0, &key(7, 3, 9))
            .into_iter()
            .collect();
        assert_eq!(st.len(), 1 + 61);
        assert_eq!(
            read(v, Role::Vote, 3, reader(&st)),
            KeyState::Active(key(7, 3, 9))
        );
        // another role, record or validator reads nothing
        assert_eq!(read(v, Role::Seal, 3, reader(&st)), KeyState::Unregistered);
        assert_eq!(
            read(Address::with_last_byte(2), Role::Vote, 3, reader(&st)),
            KeyState::Unregistered
        );
        assert_ne!(record_slot(v, Role::Vote, 0), record_slot(v, Role::Vote, 1));
        assert_ne!(
            record_slot(v, Role::Vote, 0),
            record_slot(v, Role::Timeout, 0)
        );
        assert_ne!(PQ_ROLE_REGISTRY_ADDRESS, crate::pq_tx::PQ_REGISTRY_ADDRESS);
    }

    /// A change sent in block `n` is stamped with the first index whose gap block is at or after
    /// `n` (the predeploy's `targetEpoch`), and every switch block of that window reads it.
    #[test]
    fn change_target_matches_the_switch_block_index() {
        let (epoch, gap) = (900u64, 450u64);
        let target = |n: u64| (n + gap - 1) / epoch + 1;
        let gap_block = |idx: u64| idx * epoch - gap;
        for n in [1, 449, 450, 451, 899, 900, 1349, 1350, 1351, 10_000] {
            let idx = target(n);
            // the gap block of idx is at or after n, the one before it is not
            assert!(gap_block(idx) >= n && (idx - 1) * epoch < n + gap, "{n}");
            // any switch block of window idx (v2 switches by round) maps back to idx
            for b in [idx * epoch, idx * epoch + 1, idx * epoch + epoch - 1] {
                assert_eq!(epoch_index(b, epoch), idx);
                assert_eq!(b - b % epoch - gap, gap_block(idx));
            }
        }
        assert_eq!(epoch_index(5, 0), 0);
    }

    /// Windows: not before `valid_from_epoch`, revoked from `valid_to_epoch`, a rotation hands over
    /// at the boundary.
    #[test]
    fn windows_rotation_and_revocation() {
        let v = Address::with_last_byte(1);
        let mut st: HashMap<_, _> = writes(v, Role::Seal, 0, &key(1, 5, 0))
            .into_iter()
            .collect();
        assert_eq!(read(v, Role::Seal, 4, reader(&st)), KeyState::Unregistered);
        assert_eq!(
            read(v, Role::Seal, 5, reader(&st)),
            KeyState::Active(key(1, 5, 0))
        );
        st.extend(writes(v, Role::Seal, 0, &key(1, 5, 8)));
        st.extend(writes(v, Role::Seal, 1, &key(2, 8, 0)));
        assert_eq!(
            read(v, Role::Seal, 7, reader(&st)),
            KeyState::Active(key(1, 5, 8))
        );
        assert_eq!(
            read(v, Role::Seal, 8, reader(&st)),
            KeyState::Active(key(2, 8, 0))
        );
        st.extend(writes(v, Role::Seal, 1, &key(2, 8, 10)));
        assert_eq!(read(v, Role::Seal, 10, reader(&st)), KeyState::Revoked);
        // an unknown algorithm id is present with an empty key
        let st: HashMap<_, _> = writes(
            v,
            Role::Vote,
            0,
            &RoleKey {
                alg_id: 0x7777,
                public_key: Bytes::new(),
                valid_from_epoch: 0,
                valid_to_epoch: 0,
            },
        )
        .into_iter()
        .collect();
        assert!(matches!(
            read(v, Role::Vote, 0, reader(&st)),
            KeyState::Active(k) if k.public_key.is_empty()
        ));
    }

    /// The proof-of-possession bytes of a registration, against a vector built outside
    /// Rust (foundry `cast abi-encode` / `cast keccak`, framed as `PqRoleRegistry._check`):
    /// chain 5051, the validator registered at blocks 39,078-39,080, role 2, target epoch 45, key
    /// 1,952 bytes of 0x42.
    #[test]
    fn pop_message_matches_the_registry_framing() {
        let key = vec![0x42u8; 1952];
        let next = alloy_primitives::keccak256(&key);
        assert_eq!(
            next,
            alloy_primitives::b256!(
                "975dc00adca30e9e13088cd4124af1f2103efbd8c2d39fb05652eff78fa75d15"
            )
        );
        let m = role_message(
            POP_TAG,
            5051,
            address!("1e2016D196888907E9052DB934159bC7504B7131"),
            2,
            0,
            45,
            B256::ZERO,
            next,
        );
        assert_eq!(m.len(), 249);
        assert_eq!(&m[..17], b"\x10xone/pq-role-pop");
        assert_eq!(
            alloy_primitives::keccak256(&m),
            alloy_primitives::b256!(
                "5807165ede067643e3c13a1324f675647bcf25ed19ce3a93aaa6999d84e5207a"
            )
        );
    }

    /// `revoke(uint8,bytes)`: selector, role word, one offset (0x40), the length and the padded
    /// bytes. The pinned runtime accepts it (`crates/xone-evm/tests/pq_devnet_registry.rs`).
    #[test]
    fn revoke_calldata_matches_the_abi() {
        let data = revoke_calldata(2, &[0xab; 33]);
        assert_eq!(
            &data[..4],
            &alloy_primitives::keccak256("revoke(uint8,bytes)")[..4]
        );
        assert_eq!(data.len(), 4 + 32 * 3 + 64);
        assert_eq!(U256::from_be_slice(&data[4..36]), U256::from(2));
        assert_eq!(U256::from_be_slice(&data[36..68]), U256::from(0x40));
        assert_eq!(U256::from_be_slice(&data[68..100]), U256::from(33));
        assert_eq!(&data[100..133], &[0xab; 33]);
        assert!(data[133..].iter().all(|b| *b == 0));
    }

    /// The revoke statement is the change-tag message with op 2, the hash of the current key and
    /// a zero next key, and each input moves it.
    #[test]
    fn revoke_message_is_the_op_2_change_statement() {
        let v = Address::with_last_byte(9);
        let pk = [0x5a; 1_952];
        let m = revoke_message(7, v, 1, 42, &pk);
        let want = role_message(
            CHANGE_TAG,
            7,
            v,
            1,
            2,
            42,
            alloy_primitives::keccak256(pk),
            B256::ZERO,
        );
        assert_eq!(m, want);
        assert_eq!(m.len(), 1 + CHANGE_TAG.len() + 8 + 7 * 32);
        let w = |i: usize| &m[1 + CHANGE_TAG.len() + 8 + 32 * i..][..32];
        assert_eq!(w(3), B256::from(U256::from(2)).as_slice());
        assert_eq!(w(5), alloy_primitives::keccak256(pk).as_slice());
        assert_eq!(w(6), [0u8; 32]);
        for other in [
            revoke_message(8, v, 1, 42, &pk),
            revoke_message(7, Address::with_last_byte(10), 1, 42, &pk),
            revoke_message(7, v, 2, 42, &pk),
            revoke_message(7, v, 1, 43, &pk),
            revoke_message(7, v, 1, 42, &[0x5b; 1_952]),
        ] {
            assert_ne!(m, other);
        }
    }

    /// `cast calldata "register(uint8,bytes,bytes)" 1 0xaabbcc 0x0102`.
    #[test]
    fn register_calldata_matches_the_abi() {
        assert_eq!(
            alloy_primitives::hex::encode(register_calldata(1, &[0xaa, 0xbb, 0xcc], &[1, 2])),
            "260888b4\
             0000000000000000000000000000000000000000000000000000000000000001\
             0000000000000000000000000000000000000000000000000000000000000060\
             00000000000000000000000000000000000000000000000000000000000000a0\
             0000000000000000000000000000000000000000000000000000000000000003\
             aabbcc0000000000000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000000000000000000000002\
             0102000000000000000000000000000000000000000000000000000000000000"
        );
    }
}
