//! Client-neutral vectors of the lab consensus intent bytes (spec/pq/signing-profile.md section 8.1):
//! spec/pq/vectors/intent-preimage.json. Each case gives every input field, then the preimage, the
//! 36-byte typed message, the 32 bytes the ECDSA half signs and the 40-byte message of the 160-bit
//! leanXMSS pair (the 36 bytes, then four zero bytes). A second client rebuilds the bytes from the
//! fields alone; this test does the same from the file, so the file and the node cannot drift. The six
//! cases that share inputs with labs/pq/b0/testdata/typed_message.tsv must give that file's bytes.
//!
//! Regenerate: XONE_WRITE_INTENT_VECTORS=1 cargo test -p xone-pq-profile --test intent_vectors -- --ignored
//! (the variable is read at build time).
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)] // test code: a panic is the failure signal

use serde_json::{json, Value};
use std::path::PathBuf;
use xone_pq_profile::msg::{trailer_ok, Intent, Kind};
use xone_pq_profile::pair::msg40;

const FILE: &str = "spec/pq/vectors/intent-preimage.json";
const TYPED_MESSAGE: &str = "labs/pq/b0/testdata/typed_message.tsv";

fn path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex<const L: usize>(s: &str) -> [u8; L] {
    assert_eq!(s.len(), 2 * L, "{s}: {L} bytes");
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Vote => "vote",
        Kind::Timeout => "timeout",
        Kind::Seal => "seal",
    }
}

/// The lab's base intent (tests/vectors.rs lab_intent): chain 0x007a69b0, genesis 0x11.., fork
/// 0xb0b00001, profile 1, round 1791, epoch 1, gap 0, key-set version 1, key-set hash 0x22..,
/// payload 0x33.. (zero for a timeout). Synthetic values: no network's genesis.
fn lab(kind: Kind) -> Intent {
    Intent {
        kind,
        chain_id: 0x007a_69b0,
        genesis: [0x11; 32],
        fork_id: 0xb0b0_0001,
        profile_id: 1,
        round: 1791,
        epoch: 1,
        gap: 0,
        keyset_version: 1,
        keyset_hash: [0x22; 32],
        payload: if kind == Kind::Timeout {
            [0; 32]
        } else {
            [0x33; 32]
        },
    }
}

/// Name, intent, and the typed_message.tsv row with the same inputs, if any.
fn cases() -> Vec<(&'static str, Intent, Option<&'static str>)> {
    let vote = lab(Kind::Vote);
    let max = Intent {
        kind: Kind::Seal,
        chain_id: u64::MAX,
        genesis: [0xff; 32],
        fork_id: u32::MAX,
        profile_id: u32::MAX,
        round: u64::MAX,
        epoch: u64::MAX,
        gap: u64::MAX,
        keyset_version: u32::MAX,
        keyset_hash: [0xff; 32],
        payload: [0xff; 32],
    };
    let zero = Intent {
        kind: Kind::Vote,
        chain_id: 0,
        genesis: [0; 32],
        fork_id: 0,
        profile_id: 0,
        round: 0,
        epoch: 0,
        gap: 0,
        keyset_version: 0,
        keyset_hash: [0; 32],
        payload: [0; 32],
    };
    // Distinct bytes in every field, so a swapped or mis-sized field changes the preimage.
    let distinct = Intent {
        kind: Kind::Vote,
        chain_id: 0x0102_0304_0506_0708,
        genesis: core::array::from_fn(|i| 0x20 + u8::try_from(i).expect("below 32")),
        fork_id: 0x090a_0b0c,
        profile_id: 0x0d0e_0f10,
        round: 0x1112_1314_1516_1718,
        epoch: 0x191a_1b1c_1d1e_1f20,
        gap: 0x2122_2324_2526_2728,
        keyset_version: 0x292a_2b2c,
        keyset_hash: core::array::from_fn(|i| 0x40 + u8::try_from(i).expect("below 32")),
        payload: core::array::from_fn(|i| 0x60 + u8::try_from(i).expect("below 32")),
    };
    vec![
        ("vote-lab", vote, Some("Vote-r1001")),
        ("timeout-lab", lab(Kind::Timeout), Some("Timeout-r1001")),
        ("seal-lab", lab(Kind::Seal), Some("Seal-r1001")),
        (
            "vote-lab-chain-plus-1",
            Intent {
                chain_id: vote.chain_id + 1,
                ..vote
            },
            Some("Vote-chain+1"),
        ),
        (
            "vote-lab-genesis-0x10",
            Intent {
                genesis: [0x10; 32],
                ..vote
            },
            Some("Vote-genesis^1"),
        ),
        (
            "vote-lab-fork-plus-1",
            Intent {
                fork_id: vote.fork_id + 1,
                ..vote
            },
            Some("Vote-fork+1"),
        ),
        (
            "timeout-round-only-r1800-profile-2",
            Intent {
                round: 1800,
                ..vote
            }
            .round_only_timeout(2),
            None,
        ),
        ("vote-distinct-bytes", distinct, None),
        (
            "timeout-distinct-bytes",
            Intent {
                kind: Kind::Timeout,
                payload: [0; 32],
                ..distinct
            },
            None,
        ),
        (
            "seal-distinct-bytes",
            Intent {
                kind: Kind::Seal,
                ..distinct
            },
            None,
        ),
        ("seal-all-max", max, None),
        ("vote-all-zero", zero, None),
    ]
}

fn case_json(name: &str, i: &Intent) -> Value {
    let m = i.msg36();
    json!({
        "name": name,
        "kind": kind_name(i.kind),
        "kind_code": i.kind.code(),
        "tag": String::from_utf8(i.kind.tag().to_vec()).unwrap(),
        "chain_id": i.chain_id.to_string(),
        "genesis": hex(&i.genesis),
        "fork_id": i.fork_id.to_string(),
        "profile_id": i.profile_id.to_string(),
        "epoch": i.epoch.to_string(),
        "round": i.round.to_string(),
        "gap": i.gap.to_string(),
        "keyset_version": i.keyset_version.to_string(),
        "keyset_hash": hex(&i.keyset_hash),
        "payload": hex(&i.payload),
        "preimage": hex(&i.preimage()),
        "msg36": hex(&m),
        "ecdsa_digest": hex(&m[..32]),
        "msg40": hex(&msg40(&m)),
    })
}

fn intent_of(c: &Value) -> Intent {
    let s = |k: &str| c[k].as_str().unwrap_or_else(|| panic!("{k}: a string"));
    let kind = match s("kind") {
        "vote" => Kind::Vote,
        "timeout" => Kind::Timeout,
        "seal" => Kind::Seal,
        other => panic!("kind {other}"),
    };
    Intent {
        kind,
        chain_id: s("chain_id").parse().unwrap(),
        genesis: unhex(s("genesis")),
        fork_id: s("fork_id").parse().unwrap(),
        profile_id: s("profile_id").parse().unwrap(),
        epoch: s("epoch").parse().unwrap(),
        round: s("round").parse().unwrap(),
        gap: s("gap").parse().unwrap(),
        keyset_version: s("keyset_version").parse().unwrap(),
        keyset_hash: unhex(s("keyset_hash")),
        payload: unhex(s("payload")),
    }
}

fn read_file() -> Value {
    serde_json::from_str(&std::fs::read_to_string(path(FILE)).expect(FILE)).expect("json")
}

#[test]
fn the_file_rebuilds_from_its_fields() {
    let v = read_file();
    assert_eq!(v["format"], "xone-pq-intent-vectors/1");
    let cases = v["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), self::cases().len());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let i = intent_of(c);
        // the file's every field, recomputed from the parsed intent
        assert_eq!(&case_json(name, &i), c, "case {name}");
        let pre = i.preimage();
        // layout: tag length, tag, kind code, then 8+32+4+4+8+8+8+4+32+32 = 140 bytes of fields
        let tag = i.kind.tag();
        assert_eq!(pre.len(), 1 + tag.len() + 1 + 140, "case {name}");
        assert_eq!(usize::from(pre[0]), tag.len());
        assert_eq!(&pre[1..1 + tag.len()], tag);
        assert_eq!(pre[1 + tag.len()], i.kind.code());
        assert!(trailer_ok(&i.msg36(), i.kind), "case {name}");
    }
}

#[test]
fn the_file_matches_the_code_cases_and_the_lab_typed_messages() {
    let v = read_file();
    let lab: Vec<(String, String)> = std::fs::read_to_string(path(TYPED_MESSAGE))
        .expect(TYPED_MESSAGE)
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (n, h) = l.split_once('\t').expect("name and hex");
            (n.to_owned(), h.to_owned())
        })
        .collect();
    let mut matched = 0;
    for ((name, i, row), c) in cases().into_iter().zip(v["cases"].as_array().unwrap()) {
        assert_eq!(c, &case_json(name, &i), "case {name}");
        if let Some(row) = row {
            let want = &lab.iter().find(|(n, _)| n == row).expect("lab row").1;
            assert_eq!(
                c["msg36"].as_str().unwrap(),
                want,
                "case {name} vs lab row {row}"
            );
            matched += 1;
        }
    }
    assert_eq!(matched, 6);
    // the round-only timeout of the lab file uses another base round; its form is checked here
    let ro = &v["cases"][6];
    assert_eq!(
        (
            ro["epoch"].as_str(),
            ro["gap"].as_str(),
            ro["keyset_version"].as_str()
        ),
        (Some("0"), Some("0"), Some("0"))
    );
    assert_eq!(ro["payload"].as_str().unwrap(), "00".repeat(32));
}

/// One field changed changes the bytes: every pair of cases has distinct preimages and messages.
#[test]
fn no_two_cases_share_bytes() {
    let v = read_file();
    let cases = v["cases"].as_array().unwrap();
    for (a, x) in cases.iter().enumerate() {
        for y in &cases[a + 1..] {
            assert_ne!(x["preimage"], y["preimage"], "{} {}", x["name"], y["name"]);
            assert_ne!(x["msg36"], y["msg36"], "{} {}", x["name"], y["name"]);
        }
    }
}

#[test]
#[ignore = "writes spec/pq/vectors/intent-preimage.json; set XONE_WRITE_INTENT_VECTORS=1 at build time"]
fn write_intent_vectors() {
    if option_env!("XONE_WRITE_INTENT_VECTORS") != Some("1") {
        return;
    }
    let v = json!({
        "format": "xone-pq-intent-vectors/1",
        "status": "DRAFT",
        "source": "xOneSH/xone-rs crates/xone-pq-profile/src/msg.rs Intent::preimage and Intent::msg36; tests/intent_vectors.rs",
        "spec": "spec/pq/signing-profile.md section 8.1 (lab layout; the production layout is OPEN-4)",
        "encoding": "integers are decimal strings of unsigned values; byte fields are lower-case hex without 0x",
        "cases": cases().iter().map(|(n, i, _)| case_json(n, i)).collect::<Vec<_>>(),
    });
    let mut text = serde_json::to_string_pretty(&v).unwrap();
    text.push('\n');
    std::fs::write(path(FILE), text).expect("write");
}
