//! Lab model of the dormant second-family backup vote key of `docs/pq/proposals/validators-qc-tc.md`
//! section 3.7: registration, commitment, reveal, and the "never counts before the switch" rule.
//!
//! In memory, in the test only. No registry contract, no fork row, no chain spec row and no id is
//! enabled: the model is a pure function over a record, with the epoch of the switch passed in by the
//! test. The commitment rule is the one of `docs/pq/proposals/dormant-backup.md` section 3 rule 1.
//! Nothing here shows that the design is safe or that any scheme is final.

use alloy_primitives::{hex, keccak256, B256};
use fips205::slh_dsa_sha2_128s as slh;
use fips205::traits::{KeyGen, SerDes};
use xone_primitives::pq_limits::{limits, SigSizes, HYBRID_SLH128S, OVERHEADS};
use xone_primitives::pq_sizes;

const ID_MLDSA65: u16 = 2;
const ID_MLDSA87: u16 = 3;
const ID_SLH: u16 = 4;
const ID_LEAN_XMSS: u16 = 6;
/// Blocks per epoch (`docs/pq/proposals/validators-qc-tc.md` section 3.4: 900-block epochs).
const EPOCH: u64 = 900;

#[derive(Debug, PartialEq, Eq)]
enum Reject {
    /// Stateful id (6): never a backup vote key.
    Stateful,
    /// The design backs up with id 4 only; any other id (also an unassigned one) is refused.
    NotBackupFamily,
    /// Same family as the primary vote key: not a second family.
    SameFamily,
    /// Wrong public-key length for the id.
    BadKeyLen,
    /// `keccak256(alg_id || pk)` differs from the registered commitment.
    WrongKey,
    /// The reveal names another id than the registered one.
    WrongFamily,
    /// Reveal before the switch counts for nothing.
    NotSwitched,
    NoBackup,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Family {
    Lattice,
    HashStateless,
}

fn family(id: u16) -> Option<Family> {
    match id {
        ID_MLDSA65 | ID_MLDSA87 => Some(Family::Lattice),
        ID_SLH => Some(Family::HashStateless),
        _ => None,
    }
}

/// `C = keccak256(alg_id (2 bytes, big endian) || pk)`.
fn commitment(alg_id: u16, pk: &[u8]) -> B256 {
    let mut pre = alg_id.to_be_bytes().to_vec();
    pre.extend_from_slice(pk);
    keccak256(pre)
}

/// One registry entry of a validator for the vote role.
struct VoteEntry {
    alg_id: u16,
    key: Vec<u8>,
    backup: Option<(u16, B256)>,
}

impl VoteEntry {
    fn new(alg_id: u16, key: Vec<u8>) -> Self {
        Self {
            alg_id,
            key,
            backup: None,
        }
    }

    /// Registration at R: only `(alg_id_2, C)` is stored, and the first write is final here.
    fn register_backup(&mut self, alg_id_2: u16, c: B256) -> Result<(), Reject> {
        if alg_id_2 == ID_LEAN_XMSS {
            return Err(Reject::Stateful);
        }
        if alg_id_2 != ID_SLH {
            return Err(Reject::NotBackupFamily);
        }
        if family(self.alg_id) == family(alg_id_2) {
            return Err(Reject::SameFamily);
        }
        self.backup.get_or_insert((alg_id_2, c));
        Ok(())
    }

    /// The reveal: the full key and id, valid only if they match the commitment and the switch has run.
    fn reveal(&self, alg_id: u16, pk: &[u8], switched: bool) -> Result<(), Reject> {
        let (id2, c) = self.backup.ok_or(Reject::NoBackup)?;
        if alg_id == ID_LEAN_XMSS {
            return Err(Reject::Stateful);
        }
        if alg_id != id2 {
            return Err(Reject::WrongFamily);
        }
        if pq_sizes(alg_id).map(|s| s.public_key) != Some(pk.len()) {
            return Err(Reject::BadKeyLen);
        }
        if commitment(alg_id, pk) != c {
            return Err(Reject::WrongKey);
        }
        if !switched {
            return Err(Reject::NotSwitched);
        }
        Ok(())
    }

    /// The `(alg_id, key)` a vote at `height` is checked against, given a switch row at `switch_height`
    /// (proposed, Unscheduled: a parameter of the test only). Reveals open at `S`; the backup family
    /// counts from the first epoch start at or after `S + WINDOW`, read at the epoch start, so every
    /// block of an epoch uses the same family. Before that the primary key is the only one. After it,
    /// only a valid revealed backup counts; with none, nobody counts (`None`).
    fn counted(
        &self,
        height: u64,
        switch_height: Option<u64>,
        revealed: Option<&[u8]>,
    ) -> Option<(u16, Vec<u8>)> {
        let epoch_start = height / EPOCH * EPOCH;
        let Some(s) = switch_height else {
            return Some((self.alg_id, self.key.clone()));
        };
        if epoch_start < effective_epoch_start(s) {
            return Some((self.alg_id, self.key.clone()));
        }
        let (id2, _) = self.backup?;
        let pk = revealed?;
        self.reveal(id2, pk, true).ok()?;
        Some((id2, pk.to_vec()))
    }
}

/// Lab parameter: the reveal window `W` (the real one is set by the activation spec, not here).
const WINDOW: u64 = EPOCH;

/// The first epoch start at or after `S + W`.
fn effective_epoch_start(s: u64) -> u64 {
    (s + WINDOW).div_ceil(EPOCH) * EPOCH
}

/// A fixed-seed SLH-DSA-SHA2-128s public key (the ACVP keyGen call, seeds of repeated bytes).
fn slh_pk(seed: u8) -> Vec<u8> {
    let (pk, _sk) = slh::KG::keygen_from_seed(&[seed; 16], &[seed ^ 0xff; 16], &[seed ^ 0x55; 16]);
    pk.into_bytes().to_vec()
}

fn validator() -> VoteEntry {
    VoteEntry::new(ID_MLDSA65, vec![0xA5; 1_952])
}

/// Pinned commitments for `keccak256(0x0004 || pk)`, pk from `slh_pk(seed)`. A change of the preimage
/// (id width, order, hash) changes every value.
const VECTORS: [(u8, &str, &str); 3] = [
    (
        0x01,
        "545454545454545454545454545454546c131f28da300b5bc90389790bee13eb",
        "8bc784ffa7637a5345e956d9cb32d6b84ce0d30143476183f76f6e222affa267",
    ),
    (
        0x02,
        "57575757575757575757575757575757b010b91fd5394b716554aade39852213",
        "dd6e003474f1da7fb587b1bf98b25d92e47a33d83081f007d8a9c0168fe5cc87",
    ),
    (
        0x03,
        "565656565656565656565656565656560c2ccf9c5240fca38ae69f9265da2da4",
        "c76d10fc53c4d3e4eb8ce2ffe877ab84972738278e485fd23c9d8585203f3136",
    ),
];

#[test]
fn commitment_vectors_are_pinned() {
    for (seed, pk_hex, c_hex) in VECTORS {
        let pk = slh_pk(seed);
        assert_eq!(pk.len(), 32);
        assert_eq!(hex::encode(&pk), pk_hex, "pk seed {seed:#x}");
        assert_eq!(
            hex::encode(commitment(ID_SLH, &pk)),
            c_hex,
            "C seed {seed:#x}"
        );
        // the id is part of the preimage: another id gives another value
        assert_ne!(commitment(ID_MLDSA65, &pk), commitment(ID_SLH, &pk));
    }
    // fixed-key shape: id then key, two bytes of id
    let pre = [&ID_SLH.to_be_bytes()[..], &[0u8; 32]].concat();
    assert_eq!(commitment(ID_SLH, &[0u8; 32]), keccak256(pre));
}

#[test]
fn backup_never_counts_before_the_switch() {
    let mut v = validator();
    let pk = slh_pk(1);
    let primary = Some((ID_MLDSA65, v.key.clone()));
    v.register_backup(ID_SLH, commitment(ID_SLH, &pk)).unwrap();
    // no switch row: the primary key counts at every height, revealed or not
    for h in [0, 899, 900, 5_000_000] {
        assert_eq!(v.counted(h, None, Some(&pk)), primary);
    }
    // a switch row at S = 1,800: reveals open then, the family changes at 2,700 (first epoch start at or after S + W, W = one epoch)
    assert_eq!(effective_epoch_start(1_800), 2_700);
    for h in [0, 1_800, 2_699] {
        assert_eq!(v.counted(h, Some(1_800), Some(&pk)), primary, "height {h}");
    }
    // a reveal before S is refused
    assert_eq!(v.reveal(ID_SLH, &pk, false), Err(Reject::NotSwitched));
    // after the switch a validator with no valid revealed backup has no counted key
    assert_eq!(v.counted(2_700, Some(1_800), None), None);
    assert_eq!(v.counted(2_700, Some(1_800), Some(&slh_pk(2))), None);
    assert_eq!(validator().counted(2_700, Some(1_800), Some(&pk)), None);
    // after the switch and a valid reveal, the backup counts
    assert_eq!(v.counted(2_700, Some(1_800), Some(&pk)), Some((ID_SLH, pk)));
}

#[test]
fn wrong_pk_or_family_is_rejected() {
    let mut v = validator();
    let pk = slh_pk(1);
    v.register_backup(ID_SLH, commitment(ID_SLH, &pk)).unwrap();
    assert_eq!(v.reveal(ID_SLH, &slh_pk(2), true), Err(Reject::WrongKey));
    let mut flipped = pk.clone();
    flipped[0] ^= 1;
    assert_eq!(v.reveal(ID_SLH, &flipped, true), Err(Reject::WrongKey));
    assert_eq!(v.reveal(ID_SLH, &pk[..31], true), Err(Reject::BadKeyLen));
    assert_eq!(
        v.reveal(ID_MLDSA65, &[0u8; 1_952], true),
        Err(Reject::WrongFamily)
    );
    assert_eq!(v.reveal(ID_SLH, &pk, true), Ok(()));
    // a bad reveal never counts, before or after the switch
    assert_eq!(v.counted(3_600, Some(1_800), Some(&slh_pk(2))), None);
    assert_eq!(
        v.counted(0, Some(1_800), Some(&slh_pk(2))),
        Some((ID_MLDSA65, v.key.clone()))
    );
    // registration: same family as the primary, and any id except 4, is refused
    let mut w = VoteEntry::new(ID_SLH, pk.clone());
    assert_eq!(
        w.register_backup(ID_SLH, commitment(ID_SLH, &pk)),
        Err(Reject::SameFamily)
    );
    for id in [ID_MLDSA65, ID_MLDSA87, 0, 1, 5, 7, 0xEFFF] {
        assert_eq!(
            v.register_backup(id, B256::ZERO),
            Err(Reject::NotBackupFamily),
            "id {id}"
        );
    }
    // no backup registered: a reveal is refused
    assert_eq!(validator().reveal(ID_SLH, &pk, true), Err(Reject::NoBackup));
}

#[test]
fn switch_happens_only_at_an_epoch_boundary() {
    let mut v = validator();
    let pk = slh_pk(3);
    v.register_backup(ID_SLH, commitment(ID_SLH, &pk)).unwrap();
    let fam = |h: u64, s: u64| v.counted(h, Some(s), Some(&pk)).map(|c| c.0);
    // S = 1,000 (mid-epoch), W = 900: S + W = 1,900, so the first epoch start at or after is 2,700
    assert_eq!(effective_epoch_start(1_000), 2_700);
    for h in 1_000..2_700 {
        assert_eq!(fam(h, 1_000), Some(ID_MLDSA65), "height {h}");
    }
    for h in [2_700, 2_701, 3_599, 3_600] {
        assert_eq!(fam(h, 1_000), Some(ID_SLH), "height {h}");
    }
    // S on an epoch start: S + W is an epoch start and is used as it is
    assert_eq!(effective_epoch_start(900), 1_800);
    assert_eq!(fam(1_799, 900), Some(ID_MLDSA65));
    assert_eq!(fam(1_800, 900), Some(ID_SLH));
    // within one epoch the family never changes, for any S
    for s in [0, 1, 899, 900, 1_000] {
        for e in 0..6u64 {
            let first = fam(e * EPOCH, s);
            assert!(
                (0..EPOCH).all(|i| fam(e * EPOCH + i, s) == first),
                "S {s} epoch {e}"
            );
        }
    }
}

#[test]
fn stateful_id_6_is_refused() {
    let mut v = validator();
    assert_eq!(
        v.register_backup(ID_LEAN_XMSS, commitment(ID_LEAN_XMSS, &[0u8; 32])),
        Err(Reject::Stateful)
    );
    assert!(v.backup.is_none());
    let pk = slh_pk(1);
    v.register_backup(ID_SLH, commitment(ID_SLH, &pk)).unwrap();
    assert_eq!(
        v.reveal(ID_LEAN_XMSS, &[0u8; 32], true),
        Err(Reject::Stateful)
    );
    // a primary of id 6 does not make a backup of id 4 a "second family" by accident: it is a
    // different family from every stateless one, but the design never records it as a vote key
    assert_eq!(family(ID_LEAN_XMSS), None);
}

#[test]
fn first_backup_write_is_final() {
    let mut v = validator();
    let (a, b) = (slh_pk(1), slh_pk(2));
    v.register_backup(ID_SLH, commitment(ID_SLH, &a)).unwrap();
    v.register_backup(ID_SLH, commitment(ID_SLH, &b)).unwrap(); // no-op, keeps the first
    assert_eq!(v.reveal(ID_SLH, &a, true), Ok(()));
    assert_eq!(v.reveal(ID_SLH, &b, true), Err(Reject::WrongKey));
}

/// Arithmetic from `xone_primitives::pq_limits` (FIPS 205 Table 2: 7,856 B signature), the numbers of
/// `docs/pq/qc-size-decision.md` for SLH-DSA-128s with the ECDSA half, at 108 signers.
#[test]
fn caps_for_slh_dsa_votes_are_arithmetic_from_pq_limits() {
    let l = limits(HYBRID_SLH128S, 108, OVERHEADS);
    assert_eq!(
        (l.vote, l.timeout, l.cert_items, l.cert_bytes, l.sync_info),
        (8_192, 8_192, 108, 855_892, 1_712_128)
    );
    let q = limits(HYBRID_SLH128S, 73, OVERHEADS);
    assert_eq!((q.cert_bytes, q.sync_info), (578_552, 1_157_120));
    // the same formula with no ECDSA half (the PQ-only phase): 7,856 B per item
    let pure = SigSizes {
        name: "SLH-DSA-128s only",
        sig_len: 7_856,
    };
    let p = limits(pure, 108, OVERHEADS);
    assert_eq!(
        (p.sig_item, p.cert_bytes, p.vote, p.sync_info),
        (7_859, 108 * 7_859 + 100, 8_192, 1_697_792)
    );
}
