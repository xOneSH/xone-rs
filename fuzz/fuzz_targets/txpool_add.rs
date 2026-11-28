//! Raw transaction bytes through the pool: decode, sender recovery and admission against a state in which
//! every account is rich, then a reset to the next head. Nothing may panic, and the counts of `stats` are
//! those of `content`.
#![no_main]
use alloy_primitives::{Address, B256, U256};
use libfuzzer_sys::fuzz_target;
use xone_builder::txpool::{special::Authority, Config, Pool};
use xone_chainspec::Network;
use xone_state::{Account, StateRead};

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
        Authority::Syncing,
        85_000_000,
        50_000_000,
    ) else {
        return;
    };
    // the input is a list of raw transactions: a 2-byte length before each
    let mut raws: Vec<&[u8]> = Vec::new();
    let mut rest = data;
    while let Some((len, tail)) = rest.split_first_chunk::<2>() {
        let n = usize::from(u16::from_be_bytes(*len)).min(tail.len());
        raws.push(&tail[..n]);
        rest = &tail[n..];
        if raws.len() >= 64 {
            break;
        }
    }
    let _ = pool.add_raw(&Rich, 1_700_000_000, &raws);
    let _ = pool.reset(&Rich, 1_700_000_012, 85_000_001, 50_000_000);
    let (pending, queued) = pool.stats();
    let (p, q) = pool.content();
    assert_eq!(pending, p.values().map(Vec::len).sum::<usize>());
    assert_eq!(queued, q.values().map(Vec::len).sum::<usize>());
});
