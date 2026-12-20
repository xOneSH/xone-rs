//! Height-gated V2 extra cap (proposed, lab), `src/limits.rs`. Every number is arithmetic; the
//! signature bytes are dummy. Nothing here is wired into a shipping crate or a fork row.

#[allow(dead_code)]
#[path = "../src/limits.rs"]
mod limits;

use limits::*;
use std::cell::Cell;

const PQ_HEIGHT: u64 = 1_000;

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

fn pq_cap() -> usize {
    pq_extra_cap(108, OVERHEADS)
}

fn rlp_head(base: u8, len: usize) -> Vec<u8> {
    if len <= 55 {
        vec![base + len as u8]
    } else {
        let be: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        let mut v = vec![base + 55 + be.len() as u8];
        v.extend(be);
        v
    }
}

/// Lab encoding of an extra with `signers` dummy hybrid ML-DSA-65 signature items: version byte,
/// then a list of 9 bytes of round and block info and the items. Not the final layout.
fn lab_extra(signers: usize) -> Vec<u8> {
    let mut body = vec![0u8; 9];
    for _ in 0..signers {
        body.extend(rlp_head(0x80, HYBRID_MLDSA65.sig_len));
        body.extend(vec![0xAB; HYBRID_MLDSA65.sig_len]);
    }
    let mut out = vec![2];
    out.extend(rlp_head(0xc0, body.len()));
    out.extend(body);
    out
}

fn run(
    extra: &[u8],
    height: u64,
    row: Option<u64>,
    calls: &Cell<usize>,
) -> Result<usize, ExtraCheckError<()>> {
    check_extra_then_decode(extra, height, row, pq_cap(), |e| {
        calls.set(calls.get() + 1);
        Ok::<_, ()>(e.len())
    })
}

#[test]
fn classical_and_no_row_equal_the_pinned_constant() {
    let v2 = include_str!("../../../crates/xone-primitives/src/v2.rs");
    let pin = pinned(v2, "MAX_V2_EXTRA_SIZE");
    assert_eq!(pin, 20 * 1024);
    for h in [0, PQ_HEIGHT - 1] {
        assert_eq!(extra_cap(h, Some(PQ_HEIGHT), pq_cap()), pin);
    }
    for h in [0, PQ_HEIGHT, u64::MAX] {
        assert_eq!(extra_cap(h, None, pq_cap()), pin);
    }
    assert_eq!(extra_cap(PQ_HEIGHT, Some(PQ_HEIGHT), pq_cap()), pq_cap());
    assert_eq!(pq_cap(), 365_568);
}

#[test]
fn over_20_kib_refused_below_the_height() {
    let calls = Cell::new(0);
    let extra = vec![2u8; FLOOR_V2_EXTRA + 1];
    let r = run(&extra, PQ_HEIGHT - 1, Some(PQ_HEIGHT), &calls);
    assert_eq!(
        r,
        Err(ExtraCheckError::TooLong {
            len: FLOOR_V2_EXTRA + 1,
            cap: FLOOR_V2_EXTRA
        })
    );
    assert_eq!(calls.get(), 0);
    // exactly 20 KiB is still accepted
    assert!(run(
        &vec![2u8; FLOOR_V2_EXTRA],
        PQ_HEIGHT - 1,
        Some(PQ_HEIGHT),
        &calls
    )
    .is_ok());
}

#[test]
fn fifteen_signer_hybrid_extra_accepted_from_the_height_only() {
    let extra = lab_extra(15);
    assert!(extra.len() > FLOOR_V2_EXTRA && extra.len() <= pq_cap());
    let calls = Cell::new(0);
    assert_eq!(
        run(&extra, PQ_HEIGHT, Some(PQ_HEIGHT), &calls),
        Ok(extra.len())
    );
    assert_eq!(calls.get(), 1);
    assert!(run(&extra, PQ_HEIGHT - 1, Some(PQ_HEIGHT), &calls).is_err());
    assert!(run(&extra, PQ_HEIGHT, None, &calls).is_err());
    assert_eq!(calls.get(), 1);
}

#[test]
fn over_the_pq_cap_refused_with_zero_decoder_calls() {
    let calls = Cell::new(0);
    let extra = vec![2u8; pq_cap() + 1];
    let r = run(&extra, PQ_HEIGHT + 5, Some(PQ_HEIGHT), &calls);
    assert_eq!(
        r,
        Err(ExtraCheckError::TooLong {
            len: pq_cap() + 1,
            cap: pq_cap()
        })
    );
    assert_eq!(calls.get(), 0);
    // a decoder error is passed through, after the length check
    let r = check_extra_then_decode(&[2u8; 4], PQ_HEIGHT, Some(PQ_HEIGHT), pq_cap(), |_| {
        Err::<(), _>("bad")
    });
    assert_eq!(r, Err(ExtraCheckError::Decode("bad")));
}

#[test]
fn no_pq_row_keeps_20_kib_at_every_height() {
    let calls = Cell::new(0);
    let extra = lab_extra(15);
    for h in [0, 1, PQ_HEIGHT, PQ_HEIGHT + 1, u64::MAX] {
        assert!(run(&extra, h, None, &calls).is_err());
    }
    assert_eq!(calls.get(), 0);
}

#[test]
fn arithmetic_of_the_issue_table() {
    // 20 KiB holds at most 6 hybrid ML-DSA-65 items (3,374 B + 3 B RLP prefix each)
    let item = rlp_string(HYBRID_MLDSA65.sig_len);
    assert_eq!(item, 3377);
    assert_eq!(FLOOR_V2_EXTRA / item, 6);
    assert!(lab_extra(6).len() <= FLOOR_V2_EXTRA && lab_extra(7).len() > FLOOR_V2_EXTRA);
    // masternodes -> quorum, 2/3 rule as `quorum()`
    for (n, q) in [(5, 4), (8, 6), (21, 15), (108, 73)] {
        assert_eq!(quorum(n), q);
    }
    // the issue's size estimates (kB, to one decimal) against the model's QC bytes
    for (q, kb) in [(4, 13.6), (6, 20.3), (15, 50.7), (73, 246.6)] {
        let est = limits(HYBRID_MLDSA65, q, OVERHEADS).cert_bytes as f64 / 1000.0;
        assert!((est - kb).abs() < 0.15, "{q}: {est}");
    }
    // fit in 20 KiB, by the lab extra: 4 yes, 6 borderline (within 300 B), 15 no
    let (e4, e6, e15) = (lab_extra(4).len(), lab_extra(6).len(), lab_extra(15).len());
    assert!(e4 <= FLOOR_V2_EXTRA);
    assert!(e6.abs_diff(FLOOR_V2_EXTRA) < 300, "{e6}");
    assert!(e15 > FLOOR_V2_EXTRA);
    // 15 signers fit the PQ cap
    assert!(limits(HYBRID_MLDSA65, 15, OVERHEADS).v2_extra <= pq_cap());
}
