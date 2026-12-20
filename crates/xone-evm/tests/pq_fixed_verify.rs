//! Devnet fixed-layout verify precompiles (feature `pq-devnet`): ML-DSA-87 at 0x0026 in the
//! EIP-8051 layout `msg(32) ++ sig ++ pk` and ML-DSA-44 at 0x0114 in the BEP-736 layout
//! (0x0101 is vacated and reserved for the XDPoS PQ v0.5 generic `PQ_VERIFY` precompile)
//! `pk ++ msg(32) ++ sig`. Decision record: `docs/pq/precompile-devnet.md` ("Fixed-layout verifiers").
//!
//! - present only from the genesis row `pqFixedVerifyBlock` (which needs `pqTxBlock`), on both engines;
//!   absent before it, on a chain with `pqTxBlock` and no such row, and on every named network (QNet
//!   included, which has `pqBlock` but no `pqTxBlock`);
//! - the type `0x50` verify gas of ML-DSA-87 and ML-DSA-44 is the placeholder before the row and the
//!   measured figure from it;
//! - every Wycheproof ML-DSA-44 and ML-DSA-87 row (`labs/pq/testdata/mldsa_wycheproof.tsv`, empty
//!   context) gives its verdict when the message is 32 bytes, and 0 for any other message length;
//! - a tampered key, message or signature, a cut or padded input, the other draft's order and the
//!   other set's input give 0, never a revert; the gas is the fixed figure of the scheme row and a
//!   shortfall halts before any decode;
//! - the answer equals the type `0x50` verifier on the same bytes.
//!
//! Run with `--features pq-devnet`, and with `--features evm2-backend,pq-devnet` for the engine
//! comparison.
#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // integration test: a panic is the failure report

use alloy_primitives::{hex, Address};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::precompiles::{pq_devnet_verify, row, Outcome, PrecompileRow};
use xone_evm::spec::rules;

const WYCHEPROOF: &str = include_str!("../../../labs/pq/testdata/mldsa_wycheproof.tsv");

fn addr(n: u16) -> Address {
    let mut a = [0u8; 20];
    a[18..].copy_from_slice(&n.to_be_bytes());
    Address::from(a)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    /// EIP-8051: `msg(32) ++ sig ++ pk`.
    Eip8051,
    /// BEP-736: `pk ++ msg(32) ++ sig`.
    Bep736,
}

/// One fixed-layout precompile, as literals from the drafts and `docs/pq/scheme-registry.md`.
struct Fixed {
    name: &'static str,
    set: &'static str,
    id: u16,
    address: u16,
    layout: Layout,
    pk: usize,
    sig: usize,
    gas: u64,
}

const FIXED: [Fixed; 2] = [
    Fixed {
        name: "VERIFY_MLDSA87",
        set: "87",
        id: 0x0003,
        address: 0x0026,
        layout: Layout::Eip8051,
        pk: 2_592,
        sig: 4_627,
        gas: 30_000,
    },
    Fixed {
        name: "MLDSA44VERIFY",
        set: "44",
        id: 0x0008,
        address: 0x0114,
        layout: Layout::Bep736,
        pk: 1_312,
        sig: 2_420,
        gas: 13_000,
    },
];

impl Fixed {
    fn input(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
        match self.layout {
            Layout::Eip8051 => [msg, sig, pk].concat(),
            Layout::Bep736 => [pk, msg, sig].concat(),
        }
    }

    /// Byte ranges of key, message and signature in the layout.
    fn parts(&self) -> [(&'static str, usize); 3] {
        match self.layout {
            Layout::Eip8051 => [("message", 0), ("signature", 32), ("key", 32 + self.sig)],
            Layout::Bep736 => [
                ("key", 0),
                ("message", self.pk),
                ("signature", self.pk + 32),
            ],
        }
    }
}

struct Case {
    tc: String,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    valid: bool,
}

/// Wycheproof rows of one set: `set, tcId, pk, msg, sig, result`.
fn rows(set: &str) -> Vec<Case> {
    WYCHEPROOF
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|c| c[0] == set)
        .map(|c| Case {
            tc: c[1].to_string(),
            pk: hex::decode(c[2]).unwrap(),
            msg: hex::decode(c[3]).unwrap(),
            sig: hex::decode(c[4]).unwrap(),
            valid: c[5] == "valid",
        })
        .collect()
}

/// The first valid row with a 32-byte message.
fn valid(f: &Fixed) -> Case {
    rows(f.set)
        .into_iter()
        .find(|c| c.valid && c.msg.len() == 32 && c.pk.len() == f.pk && c.sig.len() == f.sig)
        .unwrap()
}

/// A devnet spec on Net2040 rules: `pqBlock` 1801 and, when given, `pqTxBlock` and `pqFixedVerifyBlock`.
fn spec(pq_tx: Option<u64>, fixed: Option<u64>) -> ChainSpec {
    let mut s = Network::Net2040.spec();
    s.pq_block = ForkBlock::At(1801);
    s.pq_consensus_block = ForkBlock::At(2700);
    s.pq_tx_block = pq_tx.map_or(ForkBlock::Never, ForkBlock::At);
    s.pq_fixed_verify_block = fixed.map_or(ForkBlock::Never, ForkBlock::At);
    s
}

fn row_at(s: &ChainSpec, n: u64) -> PrecompileRow {
    row(s, &rules(s, n).unwrap(), n)
}

fn on() -> PrecompileRow {
    row_at(&spec(Some(1802), Some(1802)), 19_800)
}

fn word(o: &Option<Outcome>) -> (u64, u8) {
    match o {
        Some(Outcome::Success(gas, out))
            if out.len() == 32 && out[..31].iter().all(|b| *b == 0) =>
        {
            (*gas, out[31])
        }
        other => panic!("not a 32-byte success: {other:?}"),
    }
}

fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn present_from_the_pq_fixed_verify_block_only_and_on_no_named_network() {
    let both = |r: &PrecompileRow| FIXED.map(|f| r.executing().contains(&addr(f.address)));
    let warm = |r: &PrecompileRow| FIXED.map(|f| r.warm().contains(&addr(f.address)));
    let absent = |s: &ChainSpec, n: u64| {
        let r = row_at(s, n);
        assert!(r.pq_devnet || n < 1801, "block {n}");
        assert!(!r.pq_fixed_verify, "block {n}");
        assert_eq!(both(&r), [false, false], "executing at {n}");
        assert_eq!(warm(&r), [false, false], "warm at {n}");
        for f in &FIXED {
            assert!(r.call(&addr(f.address), &[], 1 << 30).is_none(), "{n}");
        }
    };
    // pqBlock alone (the QNet shape), and pqBlock with pqTxBlock and no pqFixedVerifyBlock (the shape of
    // a devnet that already passed its pqTxBlock): the 0x0113 / 0x0115 verifiers and none of these
    for s in [spec(None, None), spec(Some(1802), None)] {
        for n in [1801, 1802, 2801, 19_800, 1 << 40] {
            absent(&s, n);
        }
    }
    // pqFixedVerifyBlock 2801 after pqTxBlock 1802: fork - 1, fork, fork + 1
    let s = spec(Some(1802), Some(2801));
    for (n, want) in [
        (1800, false),
        (1801, false),
        (1802, false),
        (2800, false),
        (2801, true),
        (2802, true),
        (19_800, true),
    ] {
        let r = row_at(&s, n);
        assert_eq!(r.pq_fixed_verify, want, "block {n}");
        assert_eq!(rules(&s, n).unwrap().pq_fixed_verify, want, "rules at {n}");
        assert_eq!(both(&r), [want, want], "executing at {n}");
        assert_eq!(warm(&r), [want, want], "warm at {n}");
        for f in &FIXED {
            assert_eq!(r.call(&addr(f.address), &[], 1 << 30).is_some(), want);
        }
    }
    // the row at pqTxBlock itself
    let s = spec(Some(1802), Some(1802));
    for (n, want) in [(1801, false), (1802, true), (1803, true)] {
        assert_eq!(row_at(&s, n).pq_fixed_verify, want, "block {n}");
    }
    // the legacy pqDevnet switch sets pqBlock, not pqTxBlock or pqFixedVerifyBlock
    let mut s = Network::Net2040.spec();
    s.set_pq_devnet(true);
    assert_eq!(both(&row_at(&s, 19_800)), [false, false]);
    // no named network has these, QNet (chain 5051) included at and after its pqBlock 1
    let mut checked = 0;
    for net in Network::ALL {
        let s = net.spec();
        assert_eq!(s.pq_fixed_verify_block, ForkBlock::Never, "{}", net.name());
        for n in [0u64, 1, 1_800, 1_801, 19_800, 100_000_000, 1 << 40] {
            let Ok(ru) = rules(&s, n) else { continue };
            let r = row(&s, &ru, n);
            assert!(
                !r.pq_fixed_verify && !ru.pq_fixed_verify,
                "{} at {n}",
                net.name()
            );
            assert_eq!(both(&r), [false, false], "{} at {n}", net.name());
            checked += 1;
        }
    }
    assert!(checked >= Network::ALL.len());
}

/// A spec built by hand, which the genesis parser refuses: the row needs `pqBlock`, `pqTxBlock` and
/// `pqFixedVerifyBlock` all at once, so each missing one leaves the addresses and the gas out.
#[test]
fn a_hand_built_spec_needs_pq_block_pq_tx_block_and_the_fixed_row_together() {
    let at = ForkBlock::At;
    let never = ForkBlock::Never;
    let mk = |pq: ForkBlock, tx: ForkBlock, fixed: ForkBlock| {
        let mut s = Network::Net2040.spec();
        s.pq_block = pq;
        s.pq_tx_block = tx;
        s.pq_fixed_verify_block = fixed;
        s
    };
    // (case, spec, block, the row has the addresses, the rules flag that prices the type 0x50 verify)
    for (name, s, n, row_on, rules_on) in [
        (
            "pqTxBlock and the row, no pqBlock",
            mk(never, at(5), at(5)),
            10_000,
            false,
            true,
        ),
        (
            "the row, no pqTxBlock",
            mk(at(1), never, at(5)),
            10_000,
            true,
            true,
        ),
        (
            "pqTxBlock, no row",
            mk(at(1), at(5), never),
            10_000,
            false,
            false,
        ),
        ("all three", mk(at(1), at(5), at(5)), 10_000, true, true),
        ("before pqBlock", mk(at(8), at(5), at(5)), 6, false, true),
        ("from pqBlock", mk(at(8), at(5), at(5)), 8, true, true),
    ] {
        let ru = rules(&s, n).unwrap();
        let r = row(&s, &ru, n);
        assert_eq!(ru.pq_fixed_verify, rules_on, "{name}: rules");
        assert_eq!(r.pq_fixed_verify, row_on, "{name}: row");
        for f in &FIXED {
            assert_eq!(r.executing().contains(&addr(f.address)), row_on, "{name}");
            assert_eq!(r.warm().contains(&addr(f.address)), row_on, "{name}");
        }
    }
}

/// The type `0x50` verify price of ML-DSA-87 and ML-DSA-44 is the placeholder with the flag off and the
/// measured one with it on; every other scheme has the same price either way.
#[test]
fn the_type_0x50_verify_gas_follows_the_rules_flag() {
    use xone_evm::precompiles::pq_devnet_verify_gas as gas;
    for (id, off, on) in [(0x0003, 24_006, 30_006), (0x0008, 12_006, 13_006)] {
        assert_eq!(
            (gas(id, 32, false), gas(id, 32, true)),
            (off, on),
            "{id:#06x}"
        );
    }
    for (id, base) in [
        (0x0002, 16_000),
        (0x0004, 60_000),
        (0x0009, 16_000),
        (0x000a, 64_000),
    ] {
        assert_eq!(
            (gas(id, 32, false), gas(id, 32, true)),
            (base + 6, base + 6),
            "{id:#06x}"
        );
    }
    // the precompile price is the measured one, whatever the verify of a transaction costs
    for f in &FIXED {
        assert_eq!(gas(f.id, 0, true), f.gas);
    }
}

/// A signature of `fips204` made with a non-empty context, and a HashML-DSA (pre-hash) signature, are
/// not pure empty-context signatures: both addresses answer 0 for them and 1 for the pure one.
#[test]
fn a_context_or_pre_hash_signature_gives_zero() {
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
    big_stack(|| {
        let r = on();
        let msg = [0x5au8; 32];
        // SHA2-512 (DER OID, 11 bytes) and a 64-byte digest, as HashML-DSA signs them
        let oid = hex::decode("0609608648016503040203").unwrap();
        let digest = [msg, msg].concat();
        macro_rules! sigs {
            ($m:ident) => {{
                let (pk, sk) = fips204::$m::KG::keygen_from_seed(&[3; 32]);
                let sign =
                    |ctx: &[u8]| sk.try_sign_with_seed(&[1; 32], &msg, ctx).unwrap().to_vec();
                (
                    pk.into_bytes().to_vec(),
                    sign(&[]),
                    sign(b"xone"),
                    sk.try_hash_sign_with_seed(&[1; 32], &digest, &[], &oid)
                        .unwrap()
                        .to_vec(),
                )
            }};
        }
        let sets = [sigs!(ml_dsa_87), sigs!(ml_dsa_44)];
        for (f, (pk, pure, ctx, pre)) in FIXED.iter().zip(sets) {
            let ask =
                |sig: &[u8]| word(&r.call(&addr(f.address), &f.input(&pk, &msg, sig), 1 << 30));
            assert_eq!(ask(&pure), (f.gas, 1), "{} pure", f.name);
            assert_eq!(ask(&ctx), (f.gas, 0), "{} context", f.name);
            assert_eq!(ask(&pre), (f.gas, 0), "{} pre-hash", f.name);
            assert!(!pq_devnet_verify(f.id, &pk, &msg, &ctx));
            assert!(!pq_devnet_verify(f.id, &pk, &msg, &pre));
        }
    });
}

#[test]
fn every_wycheproof_row_gives_its_verdict_at_the_fixed_gas() {
    big_stack(|| {
        let r = on();
        for f in &FIXED {
            let (mut ones, mut zeros, mut other_len) = (0, 0, 0);
            for c in rows(f.set) {
                let input = f.input(&c.pk, &c.msg, &c.sig);
                let got = word(&r.call(&addr(f.address), &input, 1 << 30));
                // a message of any other length makes another input length: refused as malformed
                let want = u8::from(c.valid && c.msg.len() == 32);
                assert_eq!(got, (f.gas, want), "{} tc {}", f.name, c.tc);
                if c.msg.len() != 32 {
                    other_len += 1;
                } else if c.valid {
                    ones += 1;
                } else {
                    zeros += 1;
                }
            }
            // per set: two valid and one invalid 32-byte row, the rest with other lengths
            assert_eq!((ones, zeros), (2, 1), "{}", f.name);
            assert!(other_len >= 9, "{}", f.name);
        }
    });
}

#[test]
fn malformed_and_tampered_inputs_give_zero_and_never_revert() {
    big_stack(|| {
        let r = on();
        for (i, f) in FIXED.iter().enumerate() {
            let c = valid(f);
            let ok = f.input(&c.pk, &c.msg, &c.sig);
            assert_eq!(ok.len(), f.pk + 32 + f.sig);
            assert_eq!(word(&r.call(&addr(f.address), &ok, 1 << 30)), (f.gas, 1));
            let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
            for (part, at) in f.parts() {
                let mut v = ok.clone();
                v[at + 3] ^= 1;
                cases.push((format!("tampered {part}"), v));
            }
            let mut long = ok.clone();
            long.push(0);
            cases.extend([
                ("short by one byte".into(), ok[..ok.len() - 1].to_vec()),
                ("one byte too long".into(), long),
                ("empty".into(), Vec::new()),
                ("zeros".into(), vec![0; ok.len()]),
                ("0xff".into(), vec![0xff; ok.len()]),
                (
                    "pk ++ sig ++ msg (the 0x0113 order)".into(),
                    [c.pk.as_slice(), &c.sig, &c.msg].concat(),
                ),
            ]);
            let other = &FIXED[1 - i];
            let oc = valid(other);
            cases.push((
                "the other set's valid input".into(),
                other.input(&oc.pk, &oc.msg, &oc.sig),
            ));
            for (name, input) in cases {
                assert_eq!(
                    word(&r.call(&addr(f.address), &input, 1 << 30)),
                    (f.gas, 0),
                    "{}: {name}",
                    f.name
                );
            }
        }
    });
}

#[test]
fn the_gas_is_charged_first_and_a_shortfall_halts() {
    big_stack(|| {
        let r = on();
        for f in &FIXED {
            let c = valid(f);
            let ok = f.input(&c.pk, &c.msg, &c.sig);
            for input in [ok.as_slice(), &[]] {
                assert_eq!(word(&r.call(&addr(f.address), input, f.gas)).0, f.gas);
                for limit in [0, 1, f.gas - 1] {
                    assert!(
                        matches!(r.call(&addr(f.address), input, limit), Some(Outcome::Halt)),
                        "{} at {limit}",
                        f.name
                    );
                }
            }
        }
    });
}

#[test]
fn the_answer_equals_the_type_0x50_verifier_on_the_same_bytes() {
    big_stack(|| {
        let r = on();
        for f in &FIXED {
            let mut n = 0;
            for c in rows(f.set).into_iter().filter(|c| c.msg.len() == 32) {
                let pre =
                    word(&r.call(&addr(f.address), &f.input(&c.pk, &c.msg, &c.sig), 1 << 30)).1;
                assert_eq!(
                    pre == 1,
                    pq_devnet_verify(f.id, &c.pk, &c.msg, &c.sig),
                    "{} tc {}",
                    f.name,
                    c.tc
                );
                assert_eq!(pre == 1, c.valid, "{} tc {}", f.name, c.tc);
                n += 1;
            }
            assert_eq!(n, 3, "{}", f.name);
        }
    });
}

#[cfg(feature = "evm2-backend")]
#[test]
fn both_engines_have_the_same_sets_and_answers() {
    use evm2::evm::precompile::PrecompileProvider;
    use xone_evm::evm2_precompiles::{call, XdcEvm2Precompiles};
    big_stack(|| {
        use xone_evm::precompiles::pq_devnet_verify_gas as gas;
        // fork - 1, fork and fork + 1 with the key; the key absent (pqTxBlock 1802 only)
        let keyed = spec(Some(2801), Some(2801));
        let absent = spec(Some(1802), None);
        for (s, n, on) in [
            (&keyed, 2800, false),
            (&keyed, 2801, true),
            (&keyed, 2802, true),
            (&absent, 2800, false),
            (&absent, 2801, false),
            (&absent, 2802, false),
            (&absent, 19_800, false),
        ] {
            let r = row_at(s, n);
            let p = XdcEvm2Precompiles::new(&r).unwrap();
            let revm: std::collections::BTreeSet<_> = r.executing();
            let evm2: std::collections::BTreeSet<_> = p.addresses().into_iter().collect();
            assert_eq!(revm, evm2, "executing at {n}");
            let evm2_warm: std::collections::BTreeSet<_> = p.warm().into_iter().collect();
            assert_eq!(r.warm(), evm2_warm, "warm at {n}");
            for f in &FIXED {
                let a = addr(f.address);
                assert_eq!(
                    (revm.contains(&a), evm2.contains(&a)),
                    (on, on),
                    "{} at {n}",
                    f.name
                );
                if !on {
                    let c = valid(f);
                    let input = f.input(&c.pk, &c.msg, &c.sig);
                    assert!(r.call(&a, &input, 1 << 30).is_none(), "{} at {n}", f.name);
                    assert_eq!(r.call(&a, &input, 1 << 30), call(&r, &a, &input, 1 << 30));
                }
            }
            // the type 0x50 verify price of the same block: old gas without the key or before it
            let fixed = rules(s, n).unwrap().pq_fixed_verify;
            assert_eq!(fixed, on, "rules at {n}");
            let want = if on {
                (30_006, 13_006)
            } else {
                (24_006, 12_006)
            };
            assert_eq!(
                (gas(0x0003, 32, fixed), gas(0x0008, 32, fixed)),
                want,
                "gas at {n}"
            );
        }
        let r = on();
        let mut compared = 0;
        for f in &FIXED {
            let c = valid(f);
            let ok = f.input(&c.pk, &c.msg, &c.sig);
            let mut bad = ok.clone();
            bad[f.parts()[1].1] ^= 1;
            for input in [ok.clone(), bad, ok[..ok.len() - 1].to_vec(), Vec::new()] {
                for limit in [1 << 30, f.gas, f.gas - 1, 0] {
                    let a = addr(f.address);
                    assert_eq!(
                        r.call(&a, &input, limit),
                        call(&r, &a, &input, limit),
                        "{} len {} limit {limit}",
                        f.name,
                        input.len()
                    );
                    compared += 1;
                }
            }
        }
        assert_eq!(compared, 32);
    });
}

/// 0x0101 is vacated and reserved for the XDPoS PQ v0.5 generic `PQ_VERIFY` precompile: even on
/// a `pqFixedVerifyBlock` row, 0x0101 is neither executing nor warm on revm (and evm2 when enabled).
#[test]
fn address_0x0101_is_vacated_on_pq_fixed_verify_rows() {
    let r = on();
    let reserved = addr(0x0101);
    assert!(!r.executing().contains(&reserved));
    assert!(!r.warm().contains(&reserved));
    assert!(r.call(&reserved, &[], 1 << 20).is_none());
    assert!(r.executing().contains(&addr(0x0114)));
    assert!(r.warm().contains(&addr(0x0114)));
}
