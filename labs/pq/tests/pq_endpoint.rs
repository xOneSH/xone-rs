#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! PQ endpoint record lab (`src/pq_endpoint.rs`): round trip, each validation rule refused in
//! turn, the sender-own-id check, and the size arithmetic against the message cap and the ENR,
//! discv4 and Hello caps. ML-DSA-65 and ML-DSA-44 both run as lab inputs; neither is chosen.
//! Every size below is arithmetic over the FIPS 204 sizes plus the measured encoded length of
//! this model (lab, not a performance claim).

#[allow(dead_code)]
#[path = "../src/pq_endpoint.rs"]
mod pq_endpoint;
#[allow(dead_code)]
#[path = "../src/release_sig.rs"]
mod release_sig;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use alloy_rlp::{Encodable, Header};
use pq_endpoint::*;

const PARAMS: [Param; 2] = [Param::MlDsa65, Param::MlDsa44];
const NOW: u64 = 1_800_000_000;
const PORT: u16 = 30303;
const V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)); // TEST-NET-1 (RFC 5737)
const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)); // RFC 3849

fn domain_a() -> [u8; 32] {
    keccak(b"lab network A")
}
fn domain_b() -> [u8; 32] {
    keccak(b"lab network B")
}

fn keys(param: Param, n: u8) -> (Vec<u8>, Vec<u8>) {
    param.keygen(&[n; 32])
}

/// A record signed by key `n` under network A.
fn signed(param: Param, n: u8, ip: IpAddr, port: u16, expires: u64) -> Record {
    let (pk, sk) = keys(param, n);
    sign(param, &pk, &sk, &domain_a(), ip, port, expires).unwrap()
}

fn good(param: Param) -> Record {
    signed(param, 1, V4, PORT, NOW + LIFE)
}

fn refused(param: Param, r: &Record) -> Refusal {
    r.validate(param, &domain_a(), NOW).unwrap_err()
}

/// RLP of the five record fields as raw bytes, so a field can be given a length a `Record`
/// cannot hold.
fn raw(pk: &[u8], ip: &[u8], port: u16, expires: u64, sig: &[u8]) -> Vec<u8> {
    let payload_length =
        pk.length() + ip.length() + port.length() + expires.length() + sig.length();
    let mut out = Vec::new();
    Header {
        list: true,
        payload_length,
    }
    .encode(&mut out);
    pk.encode(&mut out);
    ip.encode(&mut out);
    port.encode(&mut out);
    expires.encode(&mut out);
    sig.encode(&mut out);
    out
}

#[test]
fn round_trip() {
    for param in PARAMS {
        for ip in [V4, V6] {
            let r = signed(param, 1, ip, PORT, NOW + LIFE);
            let bytes = r.to_rlp();
            assert_eq!(bytes.len(), r.encoded_len());
            let mut buf = &bytes[..];
            let back = Record::decode(param, &mut buf).unwrap();
            assert!(buf.is_empty());
            assert_eq!(back, r);
            let id = back.validate(param, &domain_a(), NOW).unwrap();
            assert_eq!(id, node_id(&r.public_key));
            assert_eq!(id, keccak(&keys(param, 1).0));
        }
        // Boundaries that pass: expiry one second ahead and exactly twice the life ahead.
        for expires in [NOW + 1, NOW + 2 * LIFE] {
            signed(param, 1, V4, PORT, expires)
                .validate(param, &domain_a(), NOW)
                .unwrap();
        }
    }
}

#[test]
fn refuses_bad_address_length() {
    for param in PARAMS {
        let r = good(param);
        for ip in [
            &[][..],
            &[1, 2, 3][..],
            &[1, 2, 3, 4, 5][..],
            &[9; 15][..],
            &[9; 17][..],
        ] {
            let bytes = raw(&r.public_key, ip, PORT, r.expires, &r.signature);
            assert_eq!(
                Record::decode(param, &mut &bytes[..]),
                Err(Refusal::AddressLength),
                "{param:?} ip of {} bytes",
                ip.len()
            );
        }
    }
}

#[test]
fn refuses_bad_key_and_signature_length() {
    for param in PARAMS {
        let r = good(param);
        let ip = [192, 0, 2, 10];
        let short_pk = &r.public_key[..r.public_key.len() - 1];
        let bytes = raw(short_pk, &ip, PORT, r.expires, &r.signature);
        assert_eq!(
            Record::decode(param, &mut &bytes[..]),
            Err(Refusal::KeyLength)
        );
        let mut long_sig = r.signature.clone();
        long_sig.push(0);
        let bytes = raw(&r.public_key, &ip, PORT, r.expires, &long_sig);
        assert_eq!(
            Record::decode(param, &mut &bytes[..]),
            Err(Refusal::SignatureLength)
        );
        // A key of the other parameter set is refused by length too.
        let other = if param == Param::MlDsa65 {
            Param::MlDsa44
        } else {
            Param::MlDsa65
        };
        assert_eq!(
            Record::decode(other, &mut &r.to_rlp()[..]),
            Err(Refusal::KeyLength)
        );
    }
}

#[test]
fn refuses_zero_port() {
    for param in PARAMS {
        assert_eq!(
            refused(param, &signed(param, 1, V4, 0, NOW + LIFE)),
            Refusal::ZeroPort
        );
    }
}

#[test]
fn refuses_past_expiry() {
    for param in PARAMS {
        for expires in [NOW, NOW - 1, 0] {
            assert_eq!(
                refused(param, &signed(param, 1, V4, PORT, expires)),
                Refusal::Expired
            );
        }
    }
}

#[test]
fn refuses_expiry_more_than_twice_the_life_ahead() {
    for param in PARAMS {
        for expires in [NOW + 2 * LIFE + 1, u64::MAX] {
            assert_eq!(
                refused(param, &signed(param, 1, V4, PORT, expires)),
                Refusal::TooFarAhead
            );
        }
    }
}

#[test]
fn refuses_unspecified_address() {
    for param in PARAMS {
        for ip in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ] {
            assert_eq!(
                refused(param, &signed(param, 1, ip, PORT, NOW + LIFE)),
                Refusal::Unspecified
            );
        }
    }
}

#[test]
fn refuses_multicast_address() {
    for param in PARAMS {
        for ip in [
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)),
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
        ] {
            assert_eq!(
                refused(param, &signed(param, 1, ip, PORT, NOW + LIFE)),
                Refusal::Multicast
            );
        }
    }
}

#[test]
fn refuses_ipv4_mapped_ipv6_address() {
    for param in PARAMS {
        let ip = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());
        assert_eq!(
            refused(param, &signed(param, 1, ip, PORT, NOW + LIFE)),
            Refusal::Ipv4Mapped
        );
    }
}

#[test]
fn refuses_bad_signature() {
    for param in PARAMS {
        let mut r = good(param);
        r.signature[7] ^= 1;
        assert_eq!(refused(param, &r), Refusal::BadSignature);
        // A field changed after signing.
        let mut r = good(param);
        r.port += 1;
        assert_eq!(refused(param, &r), Refusal::BadSignature);
        // Another key's signature over the same fields.
        let mut r = good(param);
        r.signature = signed(param, 2, V4, PORT, NOW + LIFE).signature;
        assert_eq!(refused(param, &r), Refusal::BadSignature);
    }
}

#[test]
fn refuses_other_domain() {
    for param in PARAMS {
        let (pk, sk) = keys(param, 1);
        let r = sign(param, &pk, &sk, &domain_b(), V4, PORT, NOW + LIFE).unwrap();
        assert!(r.validate(param, &domain_b(), NOW).is_ok());
        assert_eq!(refused(param, &r), Refusal::BadSignature);
    }
}

#[test]
fn refuses_wrong_context() {
    let release_ctx = release_sig::CONTEXT;
    for param in PARAMS {
        let (pk, sk) = keys(param, 1);
        let d = digest(&domain_a(), &V4, PORT, NOW + LIFE);
        for ctx in [&b""[..], release_ctx, b"xone-pq-lab/peer-endpoint-v2"] {
            let r = Record {
                public_key: pk.clone(),
                ip: V4,
                port: PORT,
                expires: NOW + LIFE,
                signature: param.sign(&sk, &d, ctx).unwrap(),
            };
            assert_eq!(refused(param, &r), Refusal::BadSignature, "ctx {ctx:?}");
        }
    }
}

/// Separate from the general relay policy (relay-IP check, netrestrict), which is not modelled.
#[test]
fn sender_own_id_needs_the_connection_ip() {
    let conn_ip = V4;
    let other_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    for param in PARAMS {
        let sender = node_id(&keys(param, 1).0);
        let third = node_id(&keys(param, 2).0);
        // The sender's own record at the connection IP: accepted.
        assert_eq!(check_sender_own(&sender, conn_ip, &sender, conn_ip), Ok(()));
        // The sender's own record at another IP: refused.
        assert_eq!(
            check_sender_own(&sender, other_ip, &sender, conn_ip),
            Err(Refusal::SenderIpMismatch)
        );
        // A third node's record is not subject to this check.
        assert_eq!(check_sender_own(&third, other_ip, &sender, conn_ip), Ok(()));
    }
}

/// `CONTEXT` must be used by no other message: not a crypto `Domain` tag, not the hybrid or
/// release context, and the literal appears in no other source file of the workspace.
#[test]
fn context_is_used_only_here() {
    let ctx = std::str::from_utf8(CONTEXT).unwrap();
    let others = xone_primitives::Domain::ALL
        .iter()
        .map(|d| d.tag().as_bytes())
        .chain([xone_primitives::HYBRID_LABEL, release_sig::CONTEXT]);
    for o in others {
        assert!(!o.starts_with(CONTEXT) && !CONTEXT.starts_with(o), "{o:?}");
    }

    // Every Rust source under the repository root, so no workspace member is skipped. Walks
    // the tree (no Git metadata needed); skips build output and hidden directories.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut hits = Vec::new();
    let mut seen = 0usize;
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            let name = e.file_name();
            let name = name.to_string_lossy();
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    stack.push(p);
                }
            } else if kind.is_file() && name.ends_with(".rs") {
                seen += 1;
                if std::fs::read_to_string(&p).is_ok_and(|s| s.contains(ctx)) {
                    let rel = p.strip_prefix(&root).unwrap();
                    hits.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    assert!(seen > 100, "too few sources scanned: {seen}");
    hits.sort();
    assert_eq!(
        hits,
        ["labs/pq/src/pq_endpoint.rs"],
        "context literal found in {hits:?}"
    );
}

/// RLP length of a byte string of `n > 55` bytes, or of a list with an `n`-byte payload.
fn long(n: usize) -> usize {
    assert!(n > 55);
    alloy_rlp::length_of_length(n) + n
}

#[test]
fn sizes_against_caps() {
    // Caps at the pins of docs/pq/proposals/transport-identity.md section 4.3.
    const ENR: usize = 300;
    const DISCV4: usize = 1280;
    const HELLO: usize = 2 * 1024;

    // FIPS 204 sizes (arithmetic): public key and signature.
    assert_eq!(
        (Param::MlDsa65.pk_len(), Param::MlDsa65.sig_len()),
        (1952, 3309)
    );
    assert_eq!(
        (Param::MlDsa44.pk_len(), Param::MlDsa44.sig_len()),
        (1312, 2420)
    );

    for (param, key_sig_16, record, message, fits) in [
        (Param::MlDsa65, 84_176, 5_283, 84_532, false),
        (Param::MlDsa44, 59_712, 3_754, 60_067, true),
    ] {
        let r = good(param);
        let (pk, sig) = (param.pk_len(), param.sig_len());
        // Key plus signature for 16 records, before endpoint fields and RLP overhead
        // (arithmetic).
        assert_eq!(MAX_RECORDS * (pk + sig), key_sig_16, "{param:?}");
        assert_eq!(key_sig_16 <= MAX_MESSAGE, fits, "{param:?}");
        // Arithmetic: key and signature (long strings), 4-byte IPv4 (1 + 4), port 30303
        // (1 + 2), expiry 1,800,000,600 (1 + 4), then the list header.
        let payload = long(pk) + long(sig) + 5 + 3 + 5;
        assert_eq!(r.encoded_len(), long(payload));
        assert_eq!(r.to_rlp().len(), record, "{param:?} record");

        let msg = encode_message(&vec![r.clone(); MAX_RECORDS]);
        assert_eq!(msg.len(), long(MAX_RECORDS * record));
        assert_eq!(msg.len(), message, "{param:?} message");
        assert_eq!(msg.len() <= MAX_MESSAGE, fits);

        // "Own plus 16" reading of the issue: 17 records.
        let msg17 = encode_message(&vec![r.clone(); MAX_RECORDS + 1]).len();
        assert_eq!(msg17, long((MAX_RECORDS + 1) * record));

        // An IPv6 record is 12 bytes longer (16-byte address instead of 4).
        assert_eq!(
            signed(param, 1, V6, PORT, NOW + LIFE).encoded_len(),
            record + 12
        );

        // One record exceeds each classical carrier.
        for (name, cap) in [("ENR", ENR), ("discv4", DISCV4), ("Hello", HELLO)] {
            assert!(r.encoded_len() > cap, "{param:?} record vs {name} {cap}");
        }

        println!(
            "{param:?} (lab, not a performance claim): pk {pk} B + sig {sig} B, x{MAX_RECORDS} = \
             {key_sig_16} B before fields and RLP; record {record} B (IPv4; IPv6 {} B); {MAX_RECORDS}-record message {message} B \
             vs cap {MAX_MESSAGE} B -> {}; 17-record message {msg17} B; \
             one record vs ENR {ENR} B, discv4 {DISCV4} B, Hello {HELLO} B -> over all three",
            record + 12,
            if fits { "fits" } else { "over" },
        );
    }
}
