#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The byte budget of inline XDPoS certificates for the two B0 validator profiles, counted from the
//! bytes the production encoders emit (receipt: docs/pq/xdpos-byte-budget-receipt.md).
//!
//! The signatures are exact-length fixtures: 65 B ECDSA plus 1,894 B leanXMSS (pair item 1,959 B) or
//! 3,309 B ML-DSA-65 (pair item 3,374 B). Every other byte is real: the RLP of Vote, Timeout,
//! QuorumCert, TimeoutCert, SyncInfo, the V2 extra, the header with its seal and the eth BlockHeaders
//! frame. Two field shapes are used. "lab" has small round, number and gap values (the shape of the
//! lab chains). "wide" sets every integer to u64::MAX, the longest RLP an integer can take, and is the
//! shape every cap is checked against. A cap is the one in force on a profile chain:
//! `pq_limits::limits(item, 108, OVERHEADS)`, the value `activate_profile` hands to every consumer.

use alloy_primitives::{Bytes, U256};
use xone_net::eth::{codes, encode, BftMessage, Framing, Message};
use xone_primitives::pq_limits::{limits, Limits, SigSizes, MAX_HEADERS_FETCH, OVERHEADS};
use xone_primitives::{
    BlockInfo, ExtraFieldsV2, Header, QuorumCert, SyncInfo, Timeout, TimeoutCert, Vote,
};

const ECDSA: usize = 65;
/// B0 single-tree leanXMSS signature, bindings v0.23.0-beta.3 at c61a17c.
const LEANXMSS_SIG: usize = 1_894;
/// FIPS 204 Table 2, ML-DSA-65.
const MLDSA65_SIG: usize = 3_309;
/// 108 masternodes (maxMasternodesV2) and its quorum, 73.
const COMMITTEE: usize = 108;
const QUORUM: usize = 73;
/// `SOFT_LIMIT` of `headers_answer` (crates/xone-node/src/services/chain.rs).
const SOFT_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy)]
enum Shape {
    Lab,
    Wide,
}

impl Shape {
    fn int(self, lab: u64) -> u64 {
        match self {
            Shape::Lab => lab,
            Shape::Wide => u64::MAX,
        }
    }
    fn tag(self) -> &'static str {
        match self {
            Shape::Lab => "lab",
            Shape::Wide => "wide",
        }
    }
}

const PROFILES: [(&str, usize); 2] = [
    ("leanxmss", ECDSA + LEANXMSS_SIG),
    ("mldsa65", ECDSA + MLDSA65_SIG),
];

fn sigs(item: usize, n: usize) -> Vec<Bytes> {
    (0..n)
        .map(|i| {
            let mut b = vec![0x5a; item];
            b[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            Bytes::from(b)
        })
        .collect()
}

fn info(s: Shape) -> BlockInfo {
    BlockInfo {
        hash: [7; 32].into(),
        round: s.int(76),
        number: s.int(60),
    }
}

fn qc(item: usize, n: usize, s: Shape) -> QuorumCert {
    QuorumCert {
        proposed_block_info: info(s),
        signatures: sigs(item, n),
        gap_number: s.int(0),
    }
}

fn tc(item: usize, n: usize, s: Shape) -> TimeoutCert {
    TimeoutCert {
        round: s.int(76),
        signatures: sigs(item, n),
        gap_number: s.int(0),
    }
}

fn vote(item: usize, s: Shape) -> Vote {
    Vote {
        proposed_block_info: info(s),
        signature: sigs(item, 1).remove(0),
        gap_number: s.int(0),
    }
}

fn timeout(item: usize, s: Shape) -> Timeout {
    Timeout {
        round: s.int(76),
        signature: sigs(item, 1).remove(0),
        gap_number: s.int(0),
    }
}

fn extra(item: usize, n: usize, s: Shape) -> Vec<u8> {
    ExtraFieldsV2 {
        round: s.int(76),
        quorum_cert: qc(item, n, s),
    }
    .encode_extra()
}

/// A non-epoch V2 header: the QC in `extra_data` and the seal (one pair item) in `validator`.
fn header(item: usize, n: usize, s: Shape, epoch_switch: bool) -> Header {
    Header {
        number: s.int(60),
        gas_limit: 420_000_000,
        gas_used: 441_000,
        timestamp: 1_797_000_000,
        difficulty: U256::from(1),
        parent_hash: [3; 32].into(),
        extra_data: extra(item, n, s).into(),
        validator: Bytes::from(vec![0x6b; item]),
        validators: Bytes::from(vec![0x11; if epoch_switch { COMMITTEE * 20 } else { 0 }]),
        ..Default::default()
    }
}

fn rlp_len(v: &impl alloy_rlp::Encodable) -> usize {
    alloy_rlp::encode(v).len()
}

/// The count one BlockHeaders answer holds: `headers_answer` takes the first header, then stops
/// before a header that takes the sum past `SOFT_LIMIT`, and never takes more than 192.
fn served(header_len: usize) -> usize {
    MAX_HEADERS_FETCH.min((SOFT_LIMIT / header_len).max(1))
}

fn caps(item: usize) -> Limits {
    let scheme = SigSizes {
        name: "profile",
        sig_len: item,
    };
    limits(scheme, COMMITTEE, OVERHEADS)
}

/// Every encoded size of one profile at `n` signers, as (row, bytes).
fn measure(name: &str, item: usize, n: usize, s: Shape) -> Vec<(String, usize)> {
    let k = |row: &str| format!("{name} {} n={n} {row}", s.tag());
    let sync = BftMessage::SyncInfo(SyncInfo {
        highest_quorum_cert: qc(item, n, s),
        highest_timeout_cert: tc(item, n, s),
    });
    let h = header(item, n, s, false);
    let he = header(item, n, s, true);
    let resp = |h: &Header| {
        let msg = Message::BlockHeaders {
            id: Some(s.int(7)),
            headers: vec![h.clone()],
        };
        encode(Framing::RequestId, &msg).unwrap().1.len()
    };
    vec![
        (k("vote"), rlp_len(&vote(item, s))),
        (k("timeout"), rlp_len(&timeout(item, s))),
        (k("qc"), rlp_len(&qc(item, n, s))),
        (k("tc"), rlp_len(&tc(item, n, s))),
        (k("syncinfo"), sync.encode_body().len()),
        (k("extra"), extra(item, n, s).len()),
        (k("header"), rlp_len(&h)),
        (k("header_epoch_switch"), rlp_len(&he)),
        (k("blockheaders_1"), resp(&h)),
        (k("served_per_response"), served(rlp_len(&h))),
    ]
}

/// The caps in force on a 108-signer profile chain, and the estimates the limits model keeps.
fn cap_rows(name: &str, item: usize) -> Vec<(String, usize)> {
    let l = caps(item);
    let k = |row: &str| format!("{name} cap {row}");
    vec![
        (k("vote"), codes::max_size_with(codes::VOTE, Some(&l))),
        (k("timeout"), codes::max_size_with(codes::TIMEOUT, Some(&l))),
        (
            k("syncinfo"),
            codes::max_size_with(codes::SYNC_INFO, Some(&l)),
        ),
        (k("cert_items"), l.cert_items),
        (k("cert_bytes"), l.cert_bytes),
        (k("extra"), l.v2_extra),
        (
            k("blockheaders"),
            codes::max_size_with(codes::BLOCK_HEADERS, Some(&l)),
        ),
        (k("model_header_bytes"), l.header_bytes),
        (k("model_headers_per_response"), l.headers_per_response),
    ]
}

fn table() -> Vec<(String, usize)> {
    let mut out = vec![];
    for (name, item) in PROFILES {
        out.extend(cap_rows(name, item));
        for n in [QUORUM, COMMITTEE] {
            out.extend(measure(name, item, n, Shape::Wide));
        }
        for n in [3, 15, QUORUM, COMMITTEE] {
            out.extend(measure(name, item, n, Shape::Lab));
        }
    }
    out
}

/// Row -> bytes, from the encoders above. Edit it only with a new encoder or a new pin.
const PINNED: &[(&str, usize)] = &[
    ("leanxmss cap vote", 2048),
    ("leanxmss cap timeout", 2048),
    ("leanxmss cap syncinfo", 424960),
    ("leanxmss cap cert_items", 108),
    ("leanxmss cap cert_bytes", 211996),
    ("leanxmss cap extra", 212992),
    ("leanxmss cap blockheaders", 10485760),
    ("leanxmss cap model_header_bytes", 215086),
    ("leanxmss cap model_headers_per_response", 48),
    ("leanxmss wide n=73 vote", 2026),
    ("leanxmss wide n=73 timeout", 1983),
    ("leanxmss wide n=73 qc", 143295),
    ("leanxmss wide n=73 tc", 143252),
    ("leanxmss wide n=73 syncinfo", 286551),
    ("leanxmss wide n=73 extra", 143309),
    ("leanxmss wide n=73 header", 145792),
    ("leanxmss wide n=73 header_epoch_switch", 147954),
    ("leanxmss wide n=73 blockheaders_1", 145809),
    ("leanxmss wide n=73 served_per_response", 14),
    ("leanxmss wide n=108 vote", 2026),
    ("leanxmss wide n=108 timeout", 1983),
    ("leanxmss wide n=108 qc", 211965),
    ("leanxmss wide n=108 tc", 211922),
    ("leanxmss wide n=108 syncinfo", 423891),
    ("leanxmss wide n=108 extra", 211979),
    ("leanxmss wide n=108 header", 214462),
    ("leanxmss wide n=108 header_epoch_switch", 216624),
    ("leanxmss wide n=108 blockheaders_1", 214479),
    ("leanxmss wide n=108 served_per_response", 9),
    ("leanxmss lab n=3 vote", 2002),
    ("leanxmss lab n=3 timeout", 1967),
    ("leanxmss lab n=3 qc", 5929),
    ("leanxmss lab n=3 tc", 5894),
    ("leanxmss lab n=3 syncinfo", 11826),
    ("leanxmss lab n=3 extra", 5934),
    ("leanxmss lab n=3 header", 8407),
    ("leanxmss lab n=3 header_epoch_switch", 10569),
    ("leanxmss lab n=3 blockheaders_1", 8414),
    ("leanxmss lab n=3 served_per_response", 192),
    ("leanxmss lab n=15 vote", 2002),
    ("leanxmss lab n=15 timeout", 1967),
    ("leanxmss lab n=15 qc", 29473),
    ("leanxmss lab n=15 tc", 29438),
    ("leanxmss lab n=15 syncinfo", 58914),
    ("leanxmss lab n=15 extra", 29478),
    ("leanxmss lab n=15 header", 31951),
    ("leanxmss lab n=15 header_epoch_switch", 34113),
    ("leanxmss lab n=15 blockheaders_1", 31958),
    ("leanxmss lab n=15 served_per_response", 65),
    ("leanxmss lab n=73 vote", 2002),
    ("leanxmss lab n=73 timeout", 1967),
    ("leanxmss lab n=73 qc", 143271),
    ("leanxmss lab n=73 tc", 143236),
    ("leanxmss lab n=73 syncinfo", 286511),
    ("leanxmss lab n=73 extra", 143277),
    ("leanxmss lab n=73 header", 145752),
    ("leanxmss lab n=73 header_epoch_switch", 147914),
    ("leanxmss lab n=73 blockheaders_1", 145761),
    ("leanxmss lab n=73 served_per_response", 14),
    ("leanxmss lab n=108 vote", 2002),
    ("leanxmss lab n=108 timeout", 1967),
    ("leanxmss lab n=108 qc", 211941),
    ("leanxmss lab n=108 tc", 211906),
    ("leanxmss lab n=108 syncinfo", 423851),
    ("leanxmss lab n=108 extra", 211947),
    ("leanxmss lab n=108 header", 214422),
    ("leanxmss lab n=108 header_epoch_switch", 216584),
    ("leanxmss lab n=108 blockheaders_1", 214431),
    ("leanxmss lab n=108 served_per_response", 9),
    ("mldsa65 cap vote", 4096),
    ("mldsa65 cap timeout", 4096),
    ("mldsa65 cap syncinfo", 730112),
    ("mldsa65 cap cert_items", 108),
    ("mldsa65 cap cert_bytes", 364816),
    ("mldsa65 cap extra", 365568),
    ("mldsa65 cap blockheaders", 10485760),
    ("mldsa65 cap model_header_bytes", 367906),
    ("mldsa65 cap model_headers_per_response", 28),
    ("mldsa65 wide n=73 vote", 3441),
    ("mldsa65 wide n=73 timeout", 3398),
    ("mldsa65 wide n=73 qc", 246590),
    ("mldsa65 wide n=73 tc", 246547),
    ("mldsa65 wide n=73 syncinfo", 493141),
    ("mldsa65 wide n=73 extra", 246604),
    ("mldsa65 wide n=73 header", 250502),
    ("mldsa65 wide n=73 header_epoch_switch", 252664),
    ("mldsa65 wide n=73 blockheaders_1", 250519),
    ("mldsa65 wide n=73 served_per_response", 8),
    ("mldsa65 wide n=108 vote", 3441),
    ("mldsa65 wide n=108 timeout", 3398),
    ("mldsa65 wide n=108 qc", 364785),
    ("mldsa65 wide n=108 tc", 364742),
    ("mldsa65 wide n=108 syncinfo", 729531),
    ("mldsa65 wide n=108 extra", 364799),
    ("mldsa65 wide n=108 header", 368697),
    ("mldsa65 wide n=108 header_epoch_switch", 370859),
    ("mldsa65 wide n=108 blockheaders_1", 368714),
    ("mldsa65 wide n=108 served_per_response", 5),
    ("mldsa65 lab n=3 vote", 3417),
    ("mldsa65 lab n=3 timeout", 3382),
    ("mldsa65 lab n=3 qc", 10174),
    ("mldsa65 lab n=3 tc", 10139),
    ("mldsa65 lab n=3 syncinfo", 20316),
    ("mldsa65 lab n=3 extra", 10179),
    ("mldsa65 lab n=3 header", 14067),
    ("mldsa65 lab n=3 header_epoch_switch", 16229),
    ("mldsa65 lab n=3 blockheaders_1", 14074),
    ("mldsa65 lab n=3 served_per_response", 149),
    ("mldsa65 lab n=15 vote", 3417),
    ("mldsa65 lab n=15 timeout", 3382),
    ("mldsa65 lab n=15 qc", 50698),
    ("mldsa65 lab n=15 tc", 50663),
    ("mldsa65 lab n=15 syncinfo", 101365),
    ("mldsa65 lab n=15 extra", 50703),
    ("mldsa65 lab n=15 header", 54591),
    ("mldsa65 lab n=15 header_epoch_switch", 56753),
    ("mldsa65 lab n=15 blockheaders_1", 54598),
    ("mldsa65 lab n=15 served_per_response", 38),
    ("mldsa65 lab n=73 vote", 3417),
    ("mldsa65 lab n=73 timeout", 3382),
    ("mldsa65 lab n=73 qc", 246566),
    ("mldsa65 lab n=73 tc", 246531),
    ("mldsa65 lab n=73 syncinfo", 493101),
    ("mldsa65 lab n=73 extra", 246572),
    ("mldsa65 lab n=73 header", 250462),
    ("mldsa65 lab n=73 header_epoch_switch", 252624),
    ("mldsa65 lab n=73 blockheaders_1", 250471),
    ("mldsa65 lab n=73 served_per_response", 8),
    ("mldsa65 lab n=108 vote", 3417),
    ("mldsa65 lab n=108 timeout", 3382),
    ("mldsa65 lab n=108 qc", 364761),
    ("mldsa65 lab n=108 tc", 364726),
    ("mldsa65 lab n=108 syncinfo", 729491),
    ("mldsa65 lab n=108 extra", 364767),
    ("mldsa65 lab n=108 header", 368657),
    ("mldsa65 lab n=108 header_epoch_switch", 370819),
    ("mldsa65 lab n=108 blockheaders_1", 368666),
    ("mldsa65 lab n=108 served_per_response", 5),
];

#[test]
fn encoded_bytes_are_pinned() {
    let got = table();
    let text: String = got
        .iter()
        .map(|(k, v)| format!("    (\"{k}\", {v}),\n"))
        .collect();
    println!("{text}");
    let want: Vec<(String, usize)> = PINNED.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect();
    assert_eq!(
        got, want,
        "the encoded bytes changed: update the receipt and PINNED in one change\n{text}"
    );
}

/// The lab chains 6763 to 6766 measured these (labs/pq/profile-smoke/COMPARISON.md): the QC item
/// (and the seal) 1,959 and 3,374 B, and the V2 extra of a 3-item and a 15-item QC. The fixtures
/// give the same bytes, so the encoders and the fixture shape are the ones that ran.
#[test]
fn lab_shape_matches_the_lab_chain_measurements() {
    let t = table();
    for (name, item, extra3, extra15) in [
        ("leanxmss", 1_959, 5_934, 29_478),
        ("mldsa65", 3_374, 10_179, 50_703),
    ] {
        assert_eq!(PROFILES.iter().find(|p| p.0 == name).unwrap().1, item);
        assert_eq!(get(&t, &format!("{name} lab n=3 extra")), extra3);
        assert_eq!(get(&t, &format!("{name} lab n=15 extra")), extra15);
    }
}

fn get(table: &[(String, usize)], key: &str) -> usize {
    table
        .iter()
        .find(|(k, _)| k == key)
        .unwrap_or_else(|| panic!("no row {key}"))
        .1
}

/// The widest object of each kind, at the quorum and at 108 signers, fits the cap in force for it,
/// and the production decoder accepts it under that cap. The headroom at 108 is pinned, so a change
/// to a cap or to the estimates behind it shows here.
#[test]
fn widest_objects_fit_the_caps_in_force() {
    let t = table();
    let w = Shape::Wide;
    // headroom under each cap at 108 signers: vote, timeout, SyncInfo, QC signature bytes, extra
    let want = [[22usize, 65, 1_069, 424, 1_013], [655, 698, 581, 424, 769]];
    for ((name, item), want) in PROFILES.into_iter().zip(want) {
        let l = caps(item);
        for n in [QUORUM, COMMITTEE] {
            let sync = SyncInfo {
                highest_quorum_cert: qc(item, n, w),
                highest_timeout_cert: tc(item, n, w),
            };
            for m in [
                BftMessage::Vote(vote(item, w)),
                BftMessage::Timeout(timeout(item, w)),
                BftMessage::SyncInfo(sync),
            ] {
                let (code, body) = (m.code(), m.encode_body());
                assert!(
                    body.len() <= codes::max_size_with(code, Some(&l)),
                    "{name} {code:#x}"
                );
                assert_eq!(BftMessage::decode_body_with(code, &body, Some(&l)), Ok(m));
            }
            let ex = extra(item, n, w);
            assert!(ex.len() <= l.v2_extra, "{name} n={n} extra");
            assert!(
                ExtraFieldsV2::decode_extra_with(&ex, Some(&l)).is_ok(),
                "{name} n={n}"
            );
            assert!(l.cert_fits(&sigs(item, n)), "{name} n={n} cert");
        }
        let at = |row: &str| get(&t, &format!("{name} wide n={COMMITTEE} {row}"));
        let cap = |row: &str| get(&t, &format!("{name} cap {row}"));
        let room = [
            cap("vote") - at("vote"),
            cap("timeout") - at("timeout"),
            cap("syncinfo") - at("syncinfo"),
            cap("cert_bytes") - COMMITTEE * item,
            cap("extra") - at("extra"),
        ];
        assert_eq!(room, want, "{name}");
    }
}

/// Reads a lab record that the public tree leaves out (`ci/public-snapshot-exclude.txt`). Absent and listed there:
/// `None` after a message that says the check was skipped. Absent and not listed there: a failure, so a record that
/// is lost from the full tree is never skipped quietly.
fn lab_record(rel: &str) -> Option<String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    match std::fs::read_to_string(root.join(rel)) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let list = std::fs::read_to_string(root.join("ci/public-snapshot-exclude.txt"))
                .unwrap_or_else(|e| {
                    panic!("{rel} is missing and ci/public-snapshot-exclude.txt is unreadable: {e}")
                });
            let dir = rel.rsplit_once('/').map_or(rel, |(d, _)| d);
            assert!(
                list.lines().any(|l| l.trim().trim_end_matches('/') == dir),
                "{rel} is missing and ci/public-snapshot-exclude.txt does not list {dir}"
            );
            eprintln!(
                "SKIPPED: {rel} is not in this tree (the public tree leaves {dir} out); the check runs in the full tree"
            );
            None
        }
        Err(e) => panic!("{rel}: {e}"),
    }
}

/// The receipt file lists the same rows, in the same order, as the table the encoders produce.
#[test]
fn receipt_file_lists_the_pinned_rows() {
    let Some(doc) = lab_record("labs/pq/profile-smoke/BYTE-BUDGET.md") else {
        return;
    };
    let block = doc
        .split("```text\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("the appendix block");
    let want: String = table().iter().map(|(k, v)| format!("{k}: {v}\n")).collect();
    assert_eq!(block, want);
}

/// The `ecdsa+mldsa87` pair (65 + 4,627 = 4,692-byte items) under the limits a node activates for
/// it (`pq_limits::activate_with(HYBRID_MLDSA87, n)`), for 4 to 108 signers: the widest vote, timeout,
/// SyncInfo and V2 extra of `n` items fit and decode, a certificate of `n + 1` items does not fit, the
/// header leaves room in the block, and every cap is at or above the ML-DSA-65 one of the same `n`.
#[test]
fn mldsa87_pair_fits_its_limits_for_4_to_108_signers() {
    use xone_primitives::pq_limits::{HYBRID_MLDSA65, HYBRID_MLDSA87};
    let item = HYBRID_MLDSA87.sig_len;
    assert_eq!(item, ECDSA + 4_627);
    let w = Shape::Wide;
    for n in [4, 7, 21, QUORUM, COMMITTEE] {
        let l = limits(HYBRID_MLDSA87, n, OVERHEADS);
        let l65 = limits(HYBRID_MLDSA65, n, OVERHEADS);
        let sync = SyncInfo {
            highest_quorum_cert: qc(item, n, w),
            highest_timeout_cert: tc(item, n, w),
        };
        for m in [
            BftMessage::Vote(vote(item, w)),
            BftMessage::Timeout(timeout(item, w)),
            BftMessage::SyncInfo(sync),
        ] {
            let (code, body) = (m.code(), m.encode_body());
            assert!(
                body.len() <= codes::max_size_with(code, Some(&l)),
                "n={n} {code:#x}"
            );
            assert_eq!(BftMessage::decode_body_with(code, &body, Some(&l)), Ok(m));
        }
        let ex = extra(item, n, w);
        assert!(ex.len() <= l.v2_extra, "n={n} extra");
        assert!(
            ExtraFieldsV2::decode_extra_with(&ex, Some(&l)).is_ok(),
            "n={n}"
        );
        assert!(l.cert_fits(&sigs(item, n)), "n={n}");
        assert!(!l.cert_fits(&sigs(item, n + 1)), "n={n} + 1");
        assert!(
            rlp_len(&header(item, n, w, true)) < l.block_cap,
            "n={n} header"
        );
        assert!(
            l.v2_extra >= l65.v2_extra && l.cert_bytes > l65.cert_bytes,
            "n={n}"
        );
    }
}
