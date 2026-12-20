//! The PQ size limits as a function of (scheme, signers), `src/limits.rs`. Every number is arithmetic.
//! Classical inputs must reproduce today's pinned constants; the constants are also read back from
//! the shipping sources, so a changed constant fails here instead of drifting from the model.

#[allow(dead_code)]
#[path = "../src/limits.rs"]
mod limits;

use limits::*;

fn pinned(src: &str, name: &str) -> usize {
    let line = src
        .lines()
        .find(|l| l.contains(&format!("const {name}")))
        .unwrap_or_else(|| panic!("{name} not found"));
    let rhs = line.split('=').nth(1).unwrap().trim().trim_end_matches(';');
    rhs.split('*')
        .map(|t| t.trim().replace('_', "").parse::<usize>().unwrap())
        .product()
}

#[test]
fn constants_match_the_shipping_sources() {
    let codes = include_str!("../../../crates/xone-net/src/eth/codes.rs");
    let v2 = include_str!("../../../crates/xone-primitives/src/v2.rs");
    let chain = include_str!("../../../crates/xone-node/src/services/chain.rs");
    let body = include_str!("../../../crates/xone-consensus/src/verify/body.rs");
    let gossip = include_str!("../../../crates/xone-net/src/bft_gossip.rs");
    assert_eq!(pinned(codes, "MAX_VOTE"), FLOOR_VOTE);
    assert_eq!(pinned(codes, "MAX_TIMEOUT"), FLOOR_TIMEOUT);
    assert_eq!(pinned(codes, "MAX_SYNC_INFO"), FLOOR_SYNC_INFO);
    assert_eq!(pinned(codes, "MAX_MESSAGE"), MAX_MESSAGE);
    assert_eq!(pinned(v2, "MAX_V2_EXTRA_SIZE"), FLOOR_V2_EXTRA);
    assert_eq!(pinned(chain, "MAX_HEADERS_SERVE"), MAX_HEADERS_FETCH);
    assert_eq!(pinned(body, "MAX_BLOCK_SIZE"), MAX_BLOCK_SIZE);
    assert_eq!(pinned(gossip, "PER_PEER_KNOWN"), PER_PEER_KNOWN);
}

#[test]
fn classical_inputs_give_the_pinned_limits() {
    for signers in [73, 108] {
        let l = limits(CLASSICAL, signers, OVERHEADS);
        assert_eq!(l.vote, 1024);
        assert_eq!(l.timeout, 1024);
        assert_eq!(l.sync_info, 32 * 1024);
        assert_eq!(l.headers_per_response, 192);
        assert_eq!(l.block_cap, 8_388_608);
        assert_eq!(l.v2_extra, 20 * 1024);
        // headroom: the floors are not tight, so the classical need fits without being raised
        assert!(l.cert_bytes * 2 <= l.sync_info);
        assert_eq!(l.sig_item, 67); // 65 B string: 2 B RLP head
        assert_eq!(l.cert_bytes, signers * 67 + 100);
    }
    let l = limits(CLASSICAL, 108, OVERHEADS);
    assert_eq!(l.known_hash_bytes, 102_400);
    assert_eq!(l.peer_message_cache_bytes, 1024 * 1024);
}

#[test]
fn quorum_of_108_is_73() {
    assert_eq!(quorum(108), 73);
}

#[test]
fn hybrid_mldsa65_rows() {
    let q = limits(HYBRID_MLDSA65, 73, OVERHEADS);
    assert_eq!(HYBRID_MLDSA65.sig_len, 3374);
    assert_eq!(q.sig_item, 3377);
    assert_eq!(q.cert_bytes, 73 * 3377 + 100); // 246,621
    assert_eq!(q.vote, 4096); // 3,377 + 75 = 3,452 B
    assert_eq!(q.timeout, 4096);
    assert_eq!(q.sync_info, 482 * 1024); // 2 x 246,621 = 493,242 B rounded up to KiB
                                         // 247.9 kB headers give 42 in the issue; this model adds a 3 KiB allowance for fixed fields and
                                         // epoch-block lists and a 1 KiB response envelope, so it gives one fewer
    assert_eq!(q.headers_per_response, 41);
    assert_eq!(
        limits(
            HYBRID_MLDSA65,
            73,
            Overheads {
                header_fixed: 1600,
                response: 0,
                ..OVERHEADS
            }
        )
        .headers_per_response,
        42
    );
    assert_eq!(q.v2_extra, 241 * 1024);
    assert_eq!(q.block_cap, 8_388_608);
    assert_eq!(q.block_space_left, 8_388_608 - q.header_bytes);

    let m = limits(HYBRID_MLDSA65, 108, OVERHEADS);
    assert_eq!(m.cert_items, 108);
    assert_eq!(m.cert_bytes, 108 * 3377 + 100); // 364,816
    assert_eq!(m.vote, 4096);
    assert_eq!(m.sync_info, 713 * 1024);
    assert_eq!(m.headers_per_response, 28);
    assert_eq!(m.v2_extra, 357 * 1024);
    assert_eq!(m.peer_message_cache_bytes, 4 * 1024 * 1024);
    assert_eq!(m.pool_bytes, 3 * 108 * 2 * 3452);
}

#[test]
fn hybrid_slh_row_fits_18_per_response_at_73() {
    assert_eq!(
        limits(HYBRID_SLH128S, 73, OVERHEADS).headers_per_response,
        18
    );
}

#[test]
fn every_response_stays_under_max_message() {
    for s in SCHEMES {
        for signers in [1, 4, 25, 73, 108] {
            let l = limits(s, signers, OVERHEADS);
            assert!(
                l.headers_per_response >= 1,
                "{} {signers}: no header fits",
                s.name
            );
            assert!(l.headers_per_response <= 192);
            let total = OVERHEADS.response + l.headers_per_response * l.header_bytes;
            assert!(total <= MAX_MESSAGE, "{} {signers}: {total}", s.name);
            // one more header would not fit, unless the 192 cap bound first
            if l.headers_per_response < 192 {
                assert!(total + l.header_bytes > MAX_MESSAGE);
            }
            // a limit is never below today's floor and always holds one certificate before verify
            assert!(l.sync_info >= 2 * l.cert_bytes);
            assert!(l.vote >= l.sig_item);
            assert!(l.v2_extra >= l.cert_bytes);
            // the QC leaves room in the block
            assert!(l.block_space_left > 0 && l.block_space_left < l.block_cap);
        }
    }
}

#[test]
fn qc_share_of_block_cap_is_a_few_percent() {
    // Q1 rule A, arithmetic: 3,374 B x 73 and x 108 against 8,388,608 B (qc-size-decision.md)
    assert_eq!(3374 * 73, 246_302);
    assert_eq!(3374 * 108, 364_392);
    assert_eq!(246_302 * 1000 / 8_388_608, 29); // 2.9%
    assert_eq!(364_392 * 1000 / 8_388_608, 43); // 4.3%
}

#[test]
fn rlp_string_boundaries() {
    assert_eq!((rlp_string(55), rlp_string(56)), (56, 58));
    assert_eq!((rlp_string(255), rlp_string(256)), (257, 259));
    assert_eq!((rlp_string(65_535), rlp_string(65_536)), (65_538, 65_540));
}

#[test]
fn serving_count_comes_from_the_largest_header() {
    // a count taken from the 73-signer row overruns the cap for 108-signature headers
    let (q, m) = (
        limits(HYBRID_MLDSA65, 73, OVERHEADS),
        limits(HYBRID_MLDSA65, 108, OVERHEADS),
    );
    assert!(q.headers_per_response * m.header_bytes > MAX_MESSAGE);
    assert!(OVERHEADS.response + m.headers_per_response * m.header_bytes <= MAX_MESSAGE);
}

#[test]
fn oversized_layouts_do_not_wrap() {
    let big = SigSizes {
        name: "oversized",
        sig_len: 100_000,
    };
    let l = limits(big, 108, OVERHEADS);
    assert!(l.header_bytes > MAX_BLOCK_SIZE);
    assert_eq!(l.block_space_left, 0);
    assert_eq!(l.headers_per_response, 0);
    let o = Overheads {
        response: 2 * MAX_MESSAGE,
        ..OVERHEADS
    };
    assert_eq!(limits(CLASSICAL, 108, o).headers_per_response, 0);
}

#[test]
fn sync_info_cap_counts_the_outer_list() {
    // two certificates of 16,383 B each encode to 32,766 B plus a 3 B list head: over 32 KiB
    let l = limits(
        CLASSICAL,
        1,
        Overheads {
            cert: 16_383 - 67,
            ..OVERHEADS
        },
    );
    assert_eq!(l.cert_bytes, 16_383);
    assert_eq!(l.sync_info, 33 * 1024);
}

fn commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[test]
fn sidecar_arithmetic_is_pinned() {
    let c = sidecar(CLASSICAL, 108, OVERHEADS);
    assert_eq!(c.header_qc_bytes, 133);
    assert_eq!(c.sidecar_bytes, 7_239); // 108 x 67 B = 7,236 B + 3 B list head
    let m = sidecar(HYBRID_MLDSA65, 108, OVERHEADS);
    assert_eq!(m.sidecar_bytes, 108 * 3377 + 4);
    assert_eq!(m.sidecar_bytes_per_day, m.sidecar_bytes as u64 * 43_200);
    // the header no longer depends on the scheme or the signer count
    for s in SCHEMES {
        for n in [73, 108] {
            let x = sidecar(s, n, OVERHEADS);
            assert_eq!(x.header_qc_bytes, 133);
            assert_eq!(x.header_bytes, c.header_bytes);
            assert_eq!(x.headers_per_response, 192);
            assert_eq!(x.list_qc_bytes, limits(s, n, OVERHEADS).cert_bytes);
        }
    }
}

/// Rows of the sidecar table in `docs/pq/qc-size-decision.md`: every figure there must equal the
/// function output, and every (scheme, signers) pair must have a row.
#[test]
fn doc_table_matches_the_sidecar_function() {
    let doc = include_str!("../../../docs/pq/qc-size-decision.md");
    let section = doc
        .split("## Sidecar QC costing")
        .nth(1)
        .expect("section missing")
        .split("\n## ")
        .next()
        .unwrap();
    let mut seen = 0;
    for s in SCHEMES {
        for n in [73usize, 108] {
            let x = sidecar(s, n, OVERHEADS);
            let want = format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                s.name,
                n,
                commas(x.header_qc_bytes as u64),
                commas(x.list_qc_bytes as u64),
                commas(x.sidecar_bytes as u64),
                commas(x.sidecar_bytes_per_day),
                x.headers_per_response,
                x.list_headers_per_response
            );
            assert!(section.contains(&want), "doc row missing or stale: {want}");
            seen += 1;
        }
    }
    assert_eq!(seen, 6);
    let rows = section
        .lines()
        .filter(|l| l.starts_with("| ") && (l.contains(" | 73 | ") || l.contains(" | 108 | ")))
        .count();
    assert_eq!(rows, 6, "doc table has extra rows");
}
