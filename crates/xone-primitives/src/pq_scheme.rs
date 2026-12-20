//! The one table of reserved post-quantum signature schemes. Every per-id fact (name, sizes, state,
//! account use, verify gas) is a field of one [`PqSchemeInfo`] row in [`SCHEMES`], and
//! [`AlgorithmId::RESERVED_PQ`](crate::AlgorithmId::RESERVED_PQ), [`pq_sizes`](crate::pq_sizes),
//! the account rule of `pq_tx`, the hybrid rows of `pq_limits` and the devnet verifiers of
//! `xone-evm` read it. A new scheme is one row here and one verifier where the crypto lives.
//!
//! Reserved is not active: [`AlgorithmId::from_id`](crate::AlgorithmId::from_id) refuses every id
//! of this table, and [`never_active`](crate::never_active) stays the activation rule of a shipping
//! build. No PQ library is linked here; a [`PqScheme`] is implemented by the crate that holds the
//! crypto (`xone-evm` behind `pq-devnet`).

/// One reserved PQ signature scheme. Sizes are the exact encoded lengths: a key or signature of
/// any other length is refused before it is hashed or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqSchemeInfo {
    pub id: u16,
    /// The long name of [`crate::AlgorithmId::RESERVED_PQ`], pinned by its tests.
    pub name: &'static str,
    pub public_key: usize,
    pub signature: usize,
    /// A stateful scheme must never sign twice at one leaf.
    pub stateful: bool,
    /// May authorize a transaction. Always `false` for a stateful scheme: a replace-by-fee or a
    /// resend is a second signature at the same leaf.
    pub account: bool,
    /// Base gas of one verify on the devnet EVM path; `None` for a scheme with no EVM verifier.
    pub verify_base_gas: Option<u64>,
    /// The measured base gas that replaces [`verify_base_gas`] from the genesis row `pqFixedVerifyBlock`
    /// (`XdcRules::pq_fixed_verify`); `None` when the row does not move this scheme. A chain
    /// without the row, and a block before it, charge [`verify_base_gas`] (`docs/pq/precompile-devnet.md`).
    pub fixed_verify_gas: Option<u64>,
    /// NIST security category (1, 2, 3 or 5) of the parameter set: FIPS 204 and 205 Table 2 and the
    /// NIST round 3 Falcon submission. `None` for a scheme with no NIST category (leanXMSS); a
    /// chain policy with a minimum category refuses it (`xone_chainspec::PqPolicy`).
    pub category: Option<u8>,
}

/// Gas of one 32-byte word of the message of a verify, on top of the base gas of the scheme.
pub const VERIFY_WORD_GAS: u64 = 6;

impl PqSchemeInfo {
    /// `base + 6 * ceil(msg_len / 32)`, the precompile schedule. `None` with no EVM verifier.
    pub fn verify_gas(&self, msg_len: usize) -> Option<u64> {
        self.verify_gas_at(msg_len, false)
    }

    /// [`Self::verify_gas`] with the base gas of a block: the measured [`Self::fixed_verify_gas`] when
    /// `fixed` (`XdcRules::pq_fixed_verify`) and the scheme has one, else [`Self::verify_base_gas`].
    pub fn verify_gas_at(&self, msg_len: usize, fixed: bool) -> Option<u64> {
        let words = u64::try_from(msg_len.div_ceil(32)).unwrap_or(u64::MAX);
        self.base_gas_at(fixed)
            .map(|base| base.saturating_add(VERIFY_WORD_GAS.saturating_mul(words)))
    }

    /// The base gas of one verify: [`Self::fixed_verify_gas`] when `fixed` and set, else [`Self::verify_base_gas`].
    pub const fn base_gas_at(&self, fixed: bool) -> Option<u64> {
        match (fixed, self.fixed_verify_gas) {
            (true, Some(g)) => Some(g),
            _ => self.verify_base_gas,
        }
    }
}

/// FIPS 204 Table 2, category 3. Gas: the 7 Dec 2026 devnet decision.
pub const ML_DSA_65: PqSchemeInfo = PqSchemeInfo {
    id: 0x0002,
    name: "ML-DSA-65 (FIPS 204, category 3; pure ML-DSA over the preimage)",
    public_key: 1_952,
    signature: 3_309,
    stateful: false,
    account: true,
    verify_base_gas: Some(16_000),
    fixed_verify_gas: None,
    category: Some(3),
};
/// FIPS 204 Table 2, category 5. Gas: the 24,000 devnet placeholder, and from `pqFixedVerifyBlock` the
/// measured 30,000: the highest of three paired release runs at the ECRECOVER rate rounded up to
/// 1,000 (`docs/pq/precompile-lab.md` section 10).
pub const ML_DSA_87: PqSchemeInfo = PqSchemeInfo {
    id: 0x0003,
    name: "ML-DSA-87 (FIPS 204, category 5; pure ML-DSA over the preimage)",
    public_key: 2_592,
    signature: 4_627,
    stateful: false,
    account: true,
    verify_base_gas: Some(24_000),
    fixed_verify_gas: Some(30_000),
    category: Some(5),
};
/// FIPS 205 Table 2, category 1. Gas: the fixed 60,000 of the 0x0115 precompile.
pub const SLH_DSA_SHA2_128S: PqSchemeInfo = PqSchemeInfo {
    id: 0x0004,
    name: "SLH-DSA-SHA2-128s (FIPS 205 section 11 SHA2 set, category 1)",
    public_key: 32,
    signature: 7_856,
    stateful: false,
    account: true,
    verify_base_gas: Some(60_000),
    fixed_verify_gas: None,
    category: Some(1),
};
/// The older leanXMSS profile (`docs/pq/algorithm-ids.md`): validator keys only, no EVM verifier.
pub const LEAN_XMSS_2L16: PqSchemeInfo = PqSchemeInfo {
    id: 0x0006,
    name:
        "leanXMSS-Keccak256-2L16 (stateful; EthLib c4474ed4, spec note 4af2cddd, leanVM 351f7ae4)",
    public_key: 32,
    signature: 2_404,
    stateful: true,
    account: false,
    verify_base_gas: None,
    fixed_verify_gas: None,
    category: None,
};
/// FIPS 204 Table 2, category 2. Gas: the 12,000 devnet placeholder, and from `pqFixedVerifyBlock` the
/// measured 13,000, as [`ML_DSA_87`] (`docs/pq/precompile-lab.md` section 10).
pub const ML_DSA_44: PqSchemeInfo = PqSchemeInfo {
    id: 0x0008,
    name: "ML-DSA-44 (FIPS 204, category 2; pure ML-DSA over the preimage)",
    public_key: 1_312,
    signature: 2_420,
    stateful: false,
    account: true,
    verify_base_gas: Some(12_000),
    fixed_verify_gas: Some(13_000),
    category: Some(2),
};
/// Falcon-512 as NIST round 3 specifies it (SHAKE256 hash-to-point, compressed `s2`): a 0x09
/// header and 512 14-bit coefficients; a 0x29 header, the 40-byte salt and `s2` zero-padded to
/// 625 bytes. Devnet gas placeholder: as ML-DSA-65.
pub const FALCON_512: PqSchemeInfo = PqSchemeInfo {
    id: 0x0009,
    name:
        "Falcon-512 (NIST round 3, category 1; SHAKE256 hash-to-point, 666-byte padded signature)",
    public_key: 897,
    signature: 666,
    stateful: false,
    account: true,
    verify_base_gas: Some(16_000),
    fixed_verify_gas: None,
    category: Some(1),
};

/// Falcon-1024 as NIST round 3 specifies it, the degree-1024 form of [`FALCON_512`]: a 0x0a header
/// and 1,024 14-bit coefficients; a 0x2a header, the 40-byte salt and `s2` zero-padded to 1,239
/// bytes. Category 5. Devnet gas placeholder: four times [`FALCON_512`], as the schoolbook product does
/// four times the multiply-adds at N = 1,024.
pub const FALCON_1024: PqSchemeInfo = PqSchemeInfo {
    id: 0x000a,
    name:
        "Falcon-1024 (NIST round 3, category 5; SHAKE256 hash-to-point, 1,280-byte padded signature)",
    public_key: 1_793,
    signature: 1_280,
    stateful: false,
    account: true,
    verify_base_gas: Some(64_000),
    fixed_verify_gas: None,
    category: Some(5),
};

/// A stateless SLH-DSA row of FIPS 205 Table 2. The gas of SLH-DSA-SHAKE-128s, -192s, -256s and
/// -256f is measured: the highest of three release runs of verify time over ECRECOVER time, times
/// 3,000, rounded up to 1,000 (`docs/pq/precompile-lab.md` section 9). The gas of the other sets is a
/// devnet placeholder: 60,000 (the SHA2-128s figure) times the verify hash calls of the set over
/// those of 128s (about 2,100), rounded.
const fn slh_row(
    id: u16,
    name: &'static str,
    public_key: usize,
    signature: usize,
    gas: u64,
    category: u8,
) -> PqSchemeInfo {
    PqSchemeInfo {
        id,
        name,
        public_key,
        signature,
        stateful: false,
        account: true,
        verify_base_gas: Some(gas),
        fixed_verify_gas: None,
        category: Some(category),
    }
}
/// The other FIPS 205 sets, ids `0x000b..=0x0015`: the SHA2 sets (section 11.2), then the SHAKE sets
/// (section 11.1), each by size and then `s` before `f`. 128, 192 and 256 are categories 1, 3 and 5.
pub const SLH_DSA_SHA2_128F: PqSchemeInfo = slh_row(
    0x000b,
    "SLH-DSA-SHA2-128f (FIPS 205 section 11 SHA2 set, category 1)",
    32,
    17_088,
    170_000,
    1,
);
pub const SLH_DSA_SHA2_192S: PqSchemeInfo = slh_row(
    0x000c,
    "SLH-DSA-SHA2-192s (FIPS 205 section 11 SHA2 set, category 3)",
    48,
    16_224,
    85_000,
    3,
);
pub const SLH_DSA_SHA2_192F: PqSchemeInfo = slh_row(
    0x000d,
    "SLH-DSA-SHA2-192f (FIPS 205 section 11 SHA2 set, category 3)",
    48,
    35_664,
    250_000,
    3,
);
pub const SLH_DSA_SHA2_256S: PqSchemeInfo = slh_row(
    0x000e,
    "SLH-DSA-SHA2-256s (FIPS 205 section 11 SHA2 set, category 5)",
    64,
    29_792,
    125_000,
    5,
);
pub const SLH_DSA_SHA2_256F: PqSchemeInfo = slh_row(
    0x000f,
    "SLH-DSA-SHA2-256f (FIPS 205 section 11 SHA2 set, category 5)",
    64,
    49_856,
    255_000,
    5,
);
pub const SLH_DSA_SHAKE_128S: PqSchemeInfo = slh_row(
    0x0010,
    "SLH-DSA-SHAKE-128s (FIPS 205 section 11.1 SHAKE set, category 1)",
    32,
    7_856,
    159_000,
    1,
);
pub const SLH_DSA_SHAKE_128F: PqSchemeInfo = slh_row(
    0x0011,
    "SLH-DSA-SHAKE-128f (FIPS 205 section 11.1 SHAKE set, category 1)",
    32,
    17_088,
    170_000,
    1,
);
pub const SLH_DSA_SHAKE_192S: PqSchemeInfo = slh_row(
    0x0012,
    "SLH-DSA-SHAKE-192s (FIPS 205 section 11.1 SHAKE set, category 3)",
    48,
    16_224,
    227_000,
    3,
);
pub const SLH_DSA_SHAKE_192F: PqSchemeInfo = slh_row(
    0x0013,
    "SLH-DSA-SHAKE-192f (FIPS 205 section 11.1 SHAKE set, category 3)",
    48,
    35_664,
    250_000,
    3,
);
pub const SLH_DSA_SHAKE_256S: PqSchemeInfo = slh_row(
    0x0014,
    "SLH-DSA-SHAKE-256s (FIPS 205 section 11.1 SHAKE set, category 5)",
    64,
    29_792,
    331_000,
    5,
);
pub const SLH_DSA_SHAKE_256F: PqSchemeInfo = slh_row(
    0x0015,
    "SLH-DSA-SHAKE-256f (FIPS 205 section 11.1 SHAKE set, category 5)",
    64,
    49_856,
    649_000,
    5,
);

/// Every reserved PQ signature scheme, in id order. ML-KEM-768 (`0x0005`) is a KEM and has no
/// row: it is reserved by [`crate::AlgorithmId::RESERVED_PQ`] alone.
/// 160-bit single-tree leanXMSS (leanEthereum/leanVM#1182): hot validator keys and 0x0101 verifier.
pub const LEAN_XMSS_160: PqSchemeInfo = PqSchemeInfo {
    id: 0x0016,
    name: "leanXMSS-Keccak256-160 (stateful; h=32, w=4, T=160, 40-byte key, 2,264-byte signature)",
    public_key: 40,
    signature: 2_264,
    stateful: true,
    account: false,
    verify_base_gas: None,
    fixed_verify_gas: None,
    category: None,
};

pub const SCHEMES: [PqSchemeInfo; 19] = [
    ML_DSA_65,
    ML_DSA_87,
    SLH_DSA_SHA2_128S,
    LEAN_XMSS_2L16,
    ML_DSA_44,
    FALCON_512,
    FALCON_1024,
    SLH_DSA_SHA2_128F,
    SLH_DSA_SHA2_192S,
    SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_256S,
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_192F,
    SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256F,
    LEAN_XMSS_160,
];

/// The row of `id`, or `None` for an id with no signature scheme.
pub fn scheme(id: u16) -> Option<&'static PqSchemeInfo> {
    SCHEMES.iter().find(|s| s.id == id)
}

/// Why a PQ signature did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqReject {
    /// A length is not the scheme's, or the key or signature does not decode.
    Malformed,
    /// Key and signature decode and the signature does not verify.
    Invalid,
}

/// The verifier of one [`SCHEMES`] row: pure mode, empty context, the message itself (never a
/// digest of it). An implementation checks the exact lengths of [`PqSchemeInfo`] first.
pub trait PqScheme: Sync {
    fn info(&self) -> &'static PqSchemeInfo;
    fn verify(&self, public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), PqReject>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{pq_sizes, AlgorithmId};

    /// Ids are unique, in order and never 1 (secp256k1) or 5 (ML-KEM-768), and every row is in
    /// `RESERVED_PQ` with its name, so the reserved list is the table plus the KEM.
    #[test]
    fn the_table_is_the_reserved_list_plus_the_kem() {
        let ids: Vec<u16> = SCHEMES.iter().map(|s| s.id).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "{ids:?}");
        assert!(!ids.contains(&1) && !ids.contains(&5));
        let reserved: Vec<(u16, &str)> = SCHEMES.iter().map(|s| (s.id, s.name)).collect();
        assert_eq!(AlgorithmId::RESERVED_PQ[..SCHEMES.len()], reserved[..]);
        assert_eq!(AlgorithmId::RESERVED_PQ.len(), SCHEMES.len() + 1);
        assert_eq!(AlgorithmId::RESERVED_PQ[SCHEMES.len()].0, 0x0005);
    }

    /// No stateful scheme may authorize a transaction, and only a scheme with an EVM verifier can.
    #[test]
    fn a_stateful_scheme_is_never_an_account_scheme() {
        for s in SCHEMES {
            assert!(!(s.stateful && s.account), "{}", s.name);
            assert!(!s.account || s.verify_base_gas.is_some(), "{}", s.name);
        }
    }

    /// `pq_sizes` is the table, for every u16.
    #[test]
    fn pq_sizes_is_the_table_for_every_u16() {
        for id in 0..=u16::MAX {
            let row = scheme(id).map(|s| (s.public_key, s.signature));
            assert_eq!(
                pq_sizes(id).map(|s| (s.public_key, s.signature)),
                row,
                "{id:#06x}"
            );
        }
    }

    /// The sizes and gas, written out apart from the table (FIPS 204 and 205 Table 2, NIST round 3
    /// Falcon-512 and Falcon-1024, leanVM 351f7ae4).
    #[test]
    fn rows_are_pinned() {
        let got: Vec<_> = SCHEMES
            .iter()
            .map(|s| {
                (
                    s.id,
                    s.public_key,
                    s.signature,
                    s.stateful,
                    s.account,
                    s.verify_base_gas,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (0x0002, 1_952, 3_309, false, true, Some(16_000)),
                (0x0003, 2_592, 4_627, false, true, Some(24_000)),
                (0x0004, 32, 7_856, false, true, Some(60_000)),
                (0x0006, 32, 2_404, true, false, None),
                (0x0008, 1_312, 2_420, false, true, Some(12_000)),
                (0x0009, 897, 666, false, true, Some(16_000)),
                (0x000a, 1_793, 1_280, false, true, Some(64_000)),
                (0x000b, 32, 17_088, false, true, Some(170_000)),
                (0x000c, 48, 16_224, false, true, Some(85_000)),
                (0x000d, 48, 35_664, false, true, Some(250_000)),
                (0x000e, 64, 29_792, false, true, Some(125_000)),
                (0x000f, 64, 49_856, false, true, Some(255_000)),
                (0x0010, 32, 7_856, false, true, Some(159_000)),
                (0x0011, 32, 17_088, false, true, Some(170_000)),
                (0x0012, 48, 16_224, false, true, Some(227_000)),
                (0x0013, 48, 35_664, false, true, Some(250_000)),
                (0x0014, 64, 29_792, false, true, Some(331_000)),
                (0x0015, 64, 49_856, false, true, Some(649_000)),
                (0x0016, 40, 2_264, true, false, None),
            ]
        );
    }

    /// The category of every row, written out apart from the table, is the one its name states;
    /// leanXMSS has none. Every id fits the 64-bit account mask of a chain policy.
    #[test]
    fn categories_are_pinned_and_match_the_names() {
        let got: Vec<(u16, Option<u8>)> = SCHEMES.iter().map(|s| (s.id, s.category)).collect();
        assert_eq!(
            got,
            [
                (0x0002, Some(3)),
                (0x0003, Some(5)),
                (0x0004, Some(1)),
                (0x0006, None),
                (0x0008, Some(2)),
                (0x0009, Some(1)),
                (0x000a, Some(5)),
                (0x000b, Some(1)),
                (0x000c, Some(3)),
                (0x000d, Some(3)),
                (0x000e, Some(5)),
                (0x000f, Some(5)),
                (0x0010, Some(1)),
                (0x0011, Some(1)),
                (0x0012, Some(3)),
                (0x0013, Some(3)),
                (0x0014, Some(5)),
                (0x0015, Some(5)),
                (0x0016, None),
            ]
        );
        for s in SCHEMES {
            assert!(s.id < 64, "{}", s.name);
            match s.category {
                Some(c) => {
                    assert!(matches!(c, 1 | 2 | 3 | 5), "{}", s.name);
                    assert!(s.name.contains(&format!("category {c}")), "{}", s.name);
                }
                None => assert!(!s.name.contains("category"), "{}", s.name),
            }
        }
    }

    /// The SHA-256 of the parameters of one row: id, name, key size, signature size, stateful flag,
    /// account flag and category, each length-prefixed or fixed-width. Gas is left out on purpose: it
    /// has its own fork row ([`PqSchemeInfo::fixed_verify_gas`]) and is pinned in `rows_are_pinned`.
    fn parameter_digest(s: &PqSchemeInfo) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(s.id.to_be_bytes());
        h.update(u32::try_from(s.name.len()).unwrap().to_be_bytes());
        h.update(s.name.as_bytes());
        h.update(u64::try_from(s.public_key).unwrap().to_be_bytes());
        h.update(u64::try_from(s.signature).unwrap().to_be_bytes());
        h.update([u8::from(s.stateful), u8::from(s.account)]);
        h.update(match s.category {
            Some(c) => [1, c],
            None => [0, 0],
        });
        alloy_primitives::hex::encode(h.finalize())
    }

    /// A scheme id means one parameter set for ever. Each row is pinned by a digest of its
    /// parameters. Editing a released row (its name, sizes, flags or category) fails this test; the
    /// change is a new row with a new id. Adding a row appends its line here, and nothing else moves.
    #[test]
    fn released_rows_are_frozen() {
        let got: Vec<(u16, String)> = SCHEMES
            .iter()
            .map(|s| (s.id, parameter_digest(s)))
            .collect();
        let want: [(u16, &str); 19] = [
            (
                0x0002,
                "335cdc6255165716cac380746af5fdccded5fbf6da26fc8e44dd2eafcc8b6813",
            ),
            (
                0x0003,
                "1e3a030d20ecc8dea52352ed313e500f4bb41f4ef15721f4880de6f44957d579",
            ),
            (
                0x0004,
                "9ab1c2dd2186c9d291dd69e010846d8f6679e084acef1c728f1dab7d29ee3e4f",
            ),
            (
                0x0006,
                "e103d3e47ea9df51a9fbaeb261a6b6f194f3f38fd45e5a86efea5dec79358e8a",
            ),
            (
                0x0008,
                "47a13c29118f1f7fa9910d76e4ff17c3ec968555452e36f35dc3d790b887b546",
            ),
            (
                0x0009,
                "616e300ed77569213926f30717df6222dfe92fcf1b8ffe16ee8e053fc945656a",
            ),
            (
                0x000a,
                "4bb3729edc7c2690f3ba973ab988d54e60c7af790c8207ef6f04e814a74d0723",
            ),
            (
                0x000b,
                "c6042c865214e4a1e6e12fa2633a79b0ff9edc3f9f1b877fce4674016c5d5ecf",
            ),
            (
                0x000c,
                "250b7c15528e93856c2a168e9e611acb14fde0ae8930c9c1afeea07f778d5e47",
            ),
            (
                0x000d,
                "a60f2cca7c69f5a29706b8ca9cefa6561ea59010dc1c85716c98022d2adf68c0",
            ),
            (
                0x000e,
                "2ab54f95fee48f7243a116e8b644eeb91f476cccff49141856f1781017c57e53",
            ),
            (
                0x000f,
                "511953e73bc0fbabbe67a80e8f9cdb3238fbbc73ff6dc9769a61a8ad3f19ffbe",
            ),
            (
                0x0010,
                "be4cb8771a2b4f805cf85e8823633bec9bee68bd81c6520165c7d7ece221a692",
            ),
            (
                0x0011,
                "f080211980a745d3b3d1f3622758960ea4214c1376c0e4cc5b59b557fac04ef6",
            ),
            (
                0x0012,
                "e3ef7b35723ed857525be4ec9fda8ff6e2543ace2eb9c115a94992c58b748293",
            ),
            (
                0x0013,
                "0de61b35896ec9e5566673174c6d47f8fd5e0b2f64ab528d036f6a1a0ff5d034",
            ),
            (
                0x0014,
                "6ed772a0cc79be892b10949978c08e6124cfa2de7f5317bd2ac2ae94fe79c62c",
            ),
            (
                0x0015,
                "6bb12a689f74dc501eaaa56bdac7f768858f7c0009544f96f4ae7cbd82dd9397",
            ),
            (
                0x0016,
                "094432c6752994f05a60dcce95e39e1babfa5cd49d7823305ee6db6e390a6ce4",
            ),
        ];
        for (g, w) in got.iter().zip(want) {
            assert_eq!(
                (g.0, g.1.as_str()),
                w,
                "row {:#06x} was edited in place",
                g.0
            );
        }
        assert_eq!(
            got.len(),
            want.len(),
            "a row was added or removed: update the list"
        );
    }

    /// `pqFixedVerifyBlock` moves ML-DSA-87 and ML-DSA-44 only; every other scheme costs the same
    /// before and after it (`docs/pq/precompile-lab.md` section 10).
    #[test]
    fn the_fixed_verify_row_moves_only_ml_dsa_87_and_44() {
        let moved: Vec<_> = SCHEMES
            .iter()
            .filter_map(|s| s.fixed_verify_gas.map(|g| (s.id, s.verify_base_gas, g)))
            .collect();
        assert_eq!(
            moved,
            [
                (0x0003, Some(24_000), 30_000),
                (0x0008, Some(12_000), 13_000)
            ]
        );
        for s in SCHEMES {
            assert_eq!(s.verify_gas(32), s.verify_gas_at(32, false), "{}", s.name);
            if s.fixed_verify_gas.is_none() {
                assert_eq!(s.verify_gas_at(32, true), s.verify_gas(32), "{}", s.name);
            }
        }
        assert_eq!(ML_DSA_87.verify_gas_at(32, false), Some(24_006));
        assert_eq!(ML_DSA_87.verify_gas_at(32, true), Some(30_006));
        assert_eq!(ML_DSA_44.verify_gas_at(33, false), Some(12_012));
        assert_eq!(ML_DSA_44.verify_gas_at(33, true), Some(13_012));
        assert_eq!(ML_DSA_65.verify_gas_at(32, true), Some(16_006));
    }

    #[test]
    fn verify_gas_is_base_plus_six_per_word() {
        assert_eq!(ML_DSA_65.verify_gas(0), Some(16_000));
        assert_eq!(ML_DSA_65.verify_gas(1), Some(16_006));
        assert_eq!(ML_DSA_65.verify_gas(32), Some(16_006));
        assert_eq!(ML_DSA_65.verify_gas(33), Some(16_012));
        assert_eq!(LEAN_XMSS_2L16.verify_gas(32), None);
    }
}
