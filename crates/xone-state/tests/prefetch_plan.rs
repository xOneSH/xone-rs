//! The prefetch plan of a root update (#862, #2359).

use alloy_primitives::{keccak256, B256};
use xone_state::mpt::{path_keys, plan_prefetch, prefetch_keys};

fn h(i: u32) -> B256 {
    keccak256(i.to_be_bytes())
}

#[test]
fn unbounded_plan_is_every_row_on_every_path() {
    let accounts: Vec<B256> = (0..20).map(h).collect();
    let slots: Vec<(B256, B256)> = (0..50).map(|i| (h(i % 3), h(1000 + i))).collect();
    let mut want = Vec::new();
    for a in &accounts {
        want.extend(path_keys(&[0], *a));
    }
    for (a, s) in &slots {
        let mut p = vec![1u8];
        p.extend_from_slice(a.as_slice());
        want.extend(path_keys(&p, *s));
        want.extend(path_keys(&[0], *a));
    }
    let want = plan_prefetch(want, usize::MAX);
    assert_eq!(prefetch_keys(accounts, slots, usize::MAX), want);
}

#[test]
fn bounded_plan_keeps_the_shallow_rows_in_key_order() {
    let slots: Vec<(B256, B256)> = (0..2000).map(|i| (h(7), h(i))).collect();
    let got = prefetch_keys(Vec::new(), slots.clone(), 300);
    assert_eq!(got.len(), 300);
    assert!(got.windows(2).all(|w| w[0] < w[1]));
    // the storage root, level 1 and level 2 rows (273) all come before any level 3 row
    let mut p = vec![1u8];
    p.extend_from_slice(h(7).as_slice());
    for (_, s) in &slots {
        for k in &path_keys(&p, *s)[..3] {
            assert!(got.binary_search(k).is_ok());
        }
    }
}
