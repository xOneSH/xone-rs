#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)]
//! `eth_getProof` on `--state.disk`: the proof read from the trie rows by position equals the
//! proof the memory state computes from the whole table, for touched and untouched accounts and
//! for present and absent slots; another state root is not answered.

mod support;
use alloy_primitives::{Address, B256};
use support::*;
use xone_db::fault::MemDir;
use xone_fault::{anchored, cfg, Scratch};
use xone_sync::store::Store;

const LABELS: [&str; 6] = ["m1", "m2", "m3", "m4", "m5", "m6"];

#[test]
fn disk_proofs_equal_the_memory_state_proofs() {
    let p = Parts::new(true, 0, LABELS, 4);
    let g = p.t.blocks["s0"].block.header.clone();
    let mem_sc = Scratch::new("proof-mem");
    let mut mcfg = cfg(p.retention, p.bpf);
    mcfg.disk_state = false;
    let mem = p.chain(anchored(
        &mem_sc,
        MemDir::new(),
        g.clone(),
        Default::default(),
        mcfg,
    ));
    let disk_sc = Scratch::new("proof-disk");
    let mut dcfg = cfg(p.retention, p.bpf);
    dcfg.disk_state = true;
    let disk = p.chain(anchored(
        &disk_sc,
        MemDir::new(),
        g,
        Default::default(),
        dcfg,
    ));
    for l in LABELS {
        mem.insert(p.t.block(l), 0).unwrap();
        disk.insert(p.t.block(l), 0).unwrap();
    }
    let head = p.t.hash("m6");
    let root = p.t.blocks["m6"].block.header.state_root;
    let rows = mem.with_store(|s| s.state_rows(head)).unwrap();
    let mut addrs: Vec<Address> = p.t.touched.iter().copied().collect();
    addrs.push(Address::repeat_byte(0xee)); // not in the state: an exclusion proof
    let slots: Vec<B256> = (0u64..6)
        .map(|i| B256::from(alloy_primitives::U256::from(i)))
        .collect();
    let mut with_storage = 0;
    for a in &addrs {
        let want = xone_state::trie::account_and_storage_proofs(
            rows.accounts.clone(),
            rows.storage.clone(),
            root,
            *a,
            &slots,
        )
        .unwrap();
        let got = disk
            .with_store(|s| s.disk_proof(root, *a, &slots))
            .unwrap()
            .expect("the head state");
        assert_eq!(got.account, want.account, "{a}");
        assert_eq!(got.account_proof, want.account_proof, "{a}");
        assert_eq!(got.storage_root, want.storage_root, "{a}");
        assert_eq!(got.storage, want.storage, "{a}");
        if want.storage.iter().any(|(_, v, _)| !v.is_zero()) {
            with_storage += 1;
        }
    }
    assert!(with_storage > 0, "a slot proof with a value was compared");
    let older = p.t.blocks["m3"].block.header.state_root;
    assert_ne!(older, root);
    assert!(disk
        .with_store(|s| s.disk_proof(older, addrs[0], &[]))
        .unwrap()
        .is_none());
}
