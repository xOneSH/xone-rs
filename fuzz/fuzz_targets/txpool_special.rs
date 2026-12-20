//! Structured transactions to BlockSigners, Randomize and other contracts, with fuzzed calldata, from
//! seated signers and from strangers, at zero and at normal price. Checks the admission
//! rules and the pool bounds after every batch and after a reset:
//! - a stranger's zero-price transaction is never admitted (the tip check holds for every calldata),
//! - the executable and queued counts stay within the configured caps,
//! - the counts of `stats` are those of `content`.
//!
//! Nothing may panic.
#![no_main]
use std::sync::Arc;

use alloy_primitives::{Address, Bytes, B256, U256};
use libfuzzer_sys::fuzz_target;
use xone_builder::txpool::{special::Authority, Config, Pool, PoolTx};
use xone_chainspec::Network;
use xone_evm::route::{BLOCK_SIGNERS, RANDOMIZE};
use xone_executor::tx::Tx;
use xone_state::{Account, StateRead};

const HEAD: u64 = 85_000_000;
const TIER: u128 = 625_000_000_000;
const NOW: u64 = 1_700_000_000;

struct Rich;
impl StateRead for Rich {
    fn account(&self, _: Address) -> Option<Account> {
        Some(Account {
            balance: U256::from(10u64).pow(U256::from(30)).into(),
            ..Account::default()
        })
    }
    fn storage(&self, _: Address, _: B256) -> U256 {
        U256::ZERO
    }
}

fuzz_target!(|data: &[u8]| {
    let signers = [Address::repeat_byte(0xa1), Address::repeat_byte(0xa2)];
    let strangers = [Address::repeat_byte(0xb1), Address::repeat_byte(0xb2)];
    let cfg = Config {
        global_slots: 8,
        global_queue: 8,
        account_slots: 2,
        account_queue: 4,
        ..Config::default()
    };
    let Ok(mut pool) = Pool::new(
        Network::Apothem.spec(),
        &cfg,
        Authority::candidates(signers),
        HEAD,
        50_000_000,
    ) else {
        return;
    };
    let mut rest = data;
    let mut id = 0u64;
    let mut batch: Vec<(Arc<PoolTx>, bool)> = Vec::new();
    while let Some(([flags, nonce, len], tail)) = rest.split_first_chunk::<3>() {
        let n = usize::from(*len % 80).min(tail.len());
        let (body, after) = tail.split_at(n);
        rest = after;
        let from = match flags & 3 {
            0 => signers[0],
            1 => signers[1],
            2 => strangers[0],
            _ => strangers[1],
        };
        let to = match (flags >> 2) & 3 {
            0 => Some(BLOCK_SIGNERS),
            1 => Some(RANDOMIZE),
            2 => Some(Address::repeat_byte(0x99)),
            _ => None,
        };
        let zero_price = flags & 0x10 != 0;
        let mut calldata = Vec::new();
        match (flags >> 5) & 3 {
            0 => calldata.extend_from_slice(&xone_builder::txpool::special::SIGN_SELECTOR),
            1 => calldata.extend_from_slice(&xone_builder::txpool::special::SET_SECRET_SELECTOR),
            2 => calldata.extend_from_slice(&xone_builder::txpool::special::SET_OPENING_SELECTOR),
            _ => {}
        }
        calldata.extend_from_slice(body);
        id += 1;
        let mut h = [0u8; 32];
        h[24..].copy_from_slice(&id.to_be_bytes());
        let tx = Arc::new(PoolTx {
            hash: B256::from(h),
            size: 110 + u64::try_from(calldata.len()).unwrap_or(0),
            tx: Tx {
                ty: 0,
                chain_id: Some(51),
                nonce: u64::from(*nonce % 8),
                gas_price: U256::from(if zero_price { 0 } else { TIER }),
                priority_fee: None,
                gas: 100_000,
                to,
                value: U256::ZERO,
                data: Bytes::from(calldata),
                access_list: vec![],
                from,
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            },
            pq: None,
        });
        batch.push((tx, zero_price && !signers.contains(&from)));
        if batch.len() == 8 {
            run(&mut pool, &mut batch);
        }
    }
    run(&mut pool, &mut batch);
    let _ = pool.reset(&Rich, NOW + 12, HEAD + 1, 50_000_000);
    check(&pool);
});

fn run(pool: &mut Pool, batch: &mut Vec<(Arc<PoolTx>, bool)>) {
    let txs: Vec<Arc<PoolTx>> = batch.iter().map(|(t, _)| t.clone()).collect();
    let results = pool.add_batch(&Rich, NOW, &txs);
    for ((_, stranger_zero), r) in batch.iter().zip(&results) {
        assert!(
            !(*stranger_zero && r.is_ok()),
            "a stranger's zero-price transaction was admitted"
        );
    }
    batch.clear();
    check(pool);
}

fn check(pool: &Pool) {
    let (pending, queued) = pool.stats();
    assert!(
        pending <= 8 && queued <= 8,
        "caps exceeded: {pending} executable, {queued} queued"
    );
    let (p, q) = pool.content();
    assert_eq!(pending, p.values().map(Vec::len).sum::<usize>());
    assert_eq!(queued, q.values().map(Vec::len).sum::<usize>());
}
