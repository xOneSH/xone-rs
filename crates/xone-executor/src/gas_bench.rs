//! a gas-heavy execution benchmark, run by hand (`#[ignore]`, so no gate runs it):
//!
//! ```text
//! cargo test --release -p xone-executor --lib gas_bench -- --ignored --nocapture
//! ```
//!
//! It runs a block of 30 Mgas of one workload through `execute_simulated` (the block path of
//! import, with the senders given) on an in-memory parent state, and prints Mgas/s as the median
//! of [`RUNS`] runs. It measures the EVM, the overlay and the receipts; it has no state-root
//! computation, no disk and no system calls, so it is an upper bound on a node, not a sync rate
//! (`xone bench sync` measures that). The workloads are a keccak loop (compute), an SSTORE loop on
//! new slots (storage writes through the overlay) and plain transfers to new accounts (per
//! transaction cost). The SSTORE figure is high because 22,100 gas buys a write that costs the overlay
//! about 200 ns: it shows the overlay is not the limit, and says nothing about a disk-backed state.
//! Every transaction runs until it is out of gas for the loops, so the gas used is the gas limit.
//! Nothing here changes node behaviour.

use crate::{execute_simulated, tx, Body, Env, SimFlags};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use std::collections::BTreeMap;
use std::time::Instant;
use xone_chainspec::{ChainSpec, EthereumNetwork};
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, StateRead};

/// Runs per workload after one warm-up.
const RUNS: usize = 7;
/// Gas of the block.
const BLOCK_GAS: u64 = 30_000_000;
/// `JUMPDEST; PUSH1 0x20; PUSH1 0; KECCAK256; POP; PUSH1 0; JUMP`: hashes 32 bytes until the gas ends.
const KECCAK_LOOP: &[u8] = &[0x5b, 0x60, 0x20, 0x60, 0x00, 0x20, 0x50, 0x60, 0x00, 0x56];
/// `CALLER; PUSH1 0; MSTORE; (JUMPDEST; PUSH1 0x20; PUSH1 0; KECCAK256; PUSH1 0; MSTORE; PUSH1 4;
/// JUMP)`: a hash chain seeded by the sender, so no two hashes of the block have the same input.
/// [`KECCAK_LOOP`] hashes the same 32 zero bytes every time, which the global keccak cache of
/// `alloy-primitives` (`keccak-cache-global`) answers; under several threads every lookup then
/// lands on one cache entry (the parallel-execution work measured it).
const KECCAK_CHAIN: &[u8] = &[
    0x33, 0x60, 0x00, 0x52, 0x5b, 0x60, 0x20, 0x60, 0x00, 0x20, 0x60, 0x00, 0x52, 0x60, 0x04, 0x56,
];
/// `PUSH1 0; (JUMPDEST; DUP1; DUP1; SSTORE; PUSH1 1; ADD; PUSH1 2; JUMP)`: writes slot `i` = `i`.
const SSTORE_LOOP: &[u8] = &[
    0x60, 0x00, 0x5b, 0x80, 0x80, 0x55, 0x60, 0x01, 0x01, 0x60, 0x02, 0x56,
];

#[derive(Default)]
struct Mem {
    accounts: BTreeMap<Address, Account>,
    codes: BTreeMap<B256, Bytes>,
}

impl StateRead for Mem {
    // the node's views are `Sync`, so the parallel path reads them directly
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        Some(self)
    }
    fn account(&self, a: Address) -> Option<Account> {
        self.accounts.get(&a).cloned()
    }
    fn storage(&self, _: Address, _: B256) -> U256 {
        U256::ZERO
    }
    fn root_with(&self, _: &xone_state::StateDiff) -> Result<B256, xone_state::Missing> {
        Ok(B256::ZERO)
    }
}

impl BlockReader for Mem {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}

impl Env for Mem {
    fn as_sync(&self) -> Option<&(dyn Env + Sync)> {
        Some(self)
    }
    fn hash_of(&self, n: u64) -> Option<B256> {
        Some(keccak256(n.to_be_bytes()))
    }
    // no system calls: the figure is the transactions' execution
    fn block_ops(&self) -> bool {
        false
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, h: B256) -> Option<Bytes> {
        self.codes.get(&h).cloned()
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}

/// Mgas of `gas`, to the kilogas.
fn mgas(gas: u64) -> f64 {
    f64::from(u32::try_from(gas / 1_000).unwrap_or(u32::MAX)) / 1e3
}

fn sender(i: usize) -> Address {
    Address::from_word(B256::from(U256::from(0x1_0000 + i)))
}

fn contract(i: usize) -> Address {
    Address::from_word(B256::from(U256::from(0x2_0000 + i)))
}

/// The engine-replay transfers fixture (`bench/engine-replay/gen`): `senders` accounts send in
/// turn, each to the next one, so senders repeat and every transaction feeds the next.
fn round_robin(name: &'static str, n: usize, senders: usize, chain_id: u64) -> Workload {
    let mut w = workload(name, None, senders, 21_000, chain_id);
    let base = w.txs[0].clone();
    w.txs = (0..n)
        .map(|i| tx::Tx {
            nonce: u64::try_from(i / senders).unwrap_or(u64::MAX),
            from: sender(i % senders),
            to: Some(sender((i + 1) % senders)),
            ..base.clone()
        })
        .collect();
    w
}

struct Workload {
    name: &'static str,
    state: Mem,
    txs: Vec<tx::Tx>,
}

fn workload(
    name: &'static str,
    code: Option<(&'static [u8], bool)>,
    n: usize,
    gas: u64,
    chain_id: u64,
) -> Workload {
    let mut state = Mem::default();
    let mut txs = Vec::with_capacity(n);
    for i in 0..n {
        state.accounts.insert(
            sender(i),
            Account {
                balance: WideBalance::from(U256::from(10u64).pow(U256::from(24u64))),
                ..Account::default()
            },
        );
        let to = match code {
            // one contract for all, or one per transaction (fresh storage each)
            Some((c, per_tx)) => {
                let at = contract(if per_tx { i } else { 0 });
                let h = keccak256(c);
                state.codes.insert(h, Bytes::from_static(c));
                state.accounts.insert(
                    at,
                    Account {
                        nonce: 1,
                        code_hash: h,
                        ..Account::default()
                    },
                );
                at
            }
            None => contract(i),
        };
        txs.push(tx::Tx {
            ty: 2,
            chain_id: Some(chain_id),
            nonce: 0,
            gas_price: U256::from(2_000_000_000u64),
            priority_fee: Some(U256::from(1)),
            gas,
            to: Some(to),
            value: if code.is_none() {
                U256::from(1u64)
            } else {
                U256::ZERO
            },
            data: Bytes::new(),
            access_list: vec![],
            from: sender(i),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            authorities: vec![],
            frame: None,
        });
    }
    Workload { name, state, txs }
}

fn headers(spec: &ChainSpec) -> (Header, Header) {
    // a Shanghai-era timestamp of the network: no blob fields, withdrawals are empty
    let ts = spec_time(spec);
    let parent = Header {
        number: 6_000_000,
        timestamp: ts - 12,
        gas_limit: BLOCK_GAS,
        gas_used: BLOCK_GAS / 2,
        base_fee: Some(U256::from(1_000_000_000u64)),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    let header = Header {
        number: parent.number + 1,
        parent_hash: parent.hash(),
        timestamp: ts,
        gas_limit: BLOCK_GAS,
        base_fee: parent.base_fee,
        coinbase: Address::repeat_byte(0xc0),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    (parent, header)
}

/// Sepolia's Shanghai activation time plus a day.
fn spec_time(_: &ChainSpec) -> u64 {
    1_677_557_088 + 86_400
}

fn run(spec: &ChainSpec, w: &Workload) -> (u64, f64) {
    let (parent, header) = headers(spec);
    let body = Body {
        transactions: w.txs.iter().map(tx::Tx::unsigned_raw).collect(),
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    let senders: Vec<Address> = w.txs.iter().map(|t| t.from).collect();
    let t0 = Instant::now();
    let out = execute_simulated(
        spec,
        &w.state,
        &header,
        header.coinbase,
        &body,
        &senders,
        &parent,
        &w.state,
        SimFlags {
            disable_base_fee: false,
            ..SimFlags::default()
        },
    )
    .unwrap_or_else(|e| panic!("{}: {e}", w.name));
    let secs = t0.elapsed().as_secs_f64();
    (out.gas_used, secs)
}

#[test]
#[ignore = "a benchmark: run by hand with --release --ignored --nocapture"]
fn gas_bench() {
    let spec = EthereumNetwork::Sepolia.spec().expect("sepolia spec");
    let id = spec.chain_id;
    let heavy = 24usize;
    let each = BLOCK_GAS / u64::try_from(heavy).unwrap_or(1) - 1_000;
    let transfers = 1_400usize;
    let set = [
        workload("keccak loop", Some((KECCAK_LOOP, false)), heavy, each, id),
        workload(
            "sstore new slots",
            Some((SSTORE_LOOP, true)),
            heavy,
            each,
            id,
        ),
        workload("transfers to new accounts", None, transfers, 21_000, id),
        round_robin("transfers, 1024 senders", transfers, 1_024, id),
    ];
    println!(
        "gas_bench: block of {} Mgas, median of {RUNS} runs after one warm-up",
        BLOCK_GAS / 1_000_000
    );
    for (w, parallel) in set.iter().flat_map(|w| [(w, false), (w, true)]) {
        crate::parallel::set_enabled(parallel);
        run(&spec, w);
        let mut rates: Vec<f64> = (0..RUNS)
            .map(|_| {
                let (gas, s) = run(&spec, w);
                mgas(gas) / s
            })
            .collect();
        rates.sort_by(f64::total_cmp);
        let (gas, s) = run(&spec, w);
        println!(
            "{:<28} {:<8} {:>4} txs {:>6.1} Mgas used {:>8.1} ms  median {:>7.0} Mgas/s  (min {:.0}, max {:.0})",
            w.name,
            if parallel { "parallel" } else { "serial" },
            w.txs.len(),
            mgas(gas),
            s * 1e3,
            rates[RUNS / 2],
            rates[0],
            rates[RUNS - 1]
        );
    }
    crate::parallel::set_enabled(false);
}

/// Amsterdam blocks that carry their access list. Each workload runs once serially to get
/// the list the header commits to; then serial and `--exec.parallel` runs each get the verified list
/// offered (as newPayload offers it, outside the timed part) and must give the serial diff, receipts
/// and list hash. The parallel runs must take the BAL-scheduled path.
///
/// ```text
/// cargo test --release -p xone-executor --lib bal_bench -- --ignored --nocapture
/// ```
#[test]
#[ignore = "a benchmark: run by hand with --release --ignored --nocapture"]
fn bal_bench() {
    let mut spec = EthereumNetwork::Sepolia.spec().expect("sepolia spec");
    spec.amsterdam = xone_chainspec::ForkBlock::At(0);
    let id = spec.chain_id;
    let heavy = 24usize;
    let each = BLOCK_GAS / u64::try_from(heavy).unwrap_or(1) - 1_000;
    let transfers = 1_400usize;
    let mut known = workload("transfers, 1400 senders", None, transfers, 21_000, id);
    for i in 0..transfers {
        known.state.accounts.insert(
            contract(i),
            Account {
                balance: WideBalance::from(U256::from(1u64)),
                ..Account::default()
            },
        );
    }
    let set = [
        workload("keccak loop", Some((KECCAK_LOOP, false)), heavy, each, id),
        workload("keccak chain", Some((KECCAK_CHAIN, false)), heavy, each, id),
        workload(
            "sstore new slots",
            Some((SSTORE_LOOP, true)),
            heavy,
            each,
            id,
        ),
        known,
        round_robin("transfers, 1024 senders", transfers, 1_024, id),
    ];
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    println!(
        "bal_bench: Amsterdam block of {} Mgas with its access list, median of {RUNS} runs after one warm-up, {threads} hardware threads",
        BLOCK_GAS / 1_000_000
    );
    for w in &set {
        let (parent, mut header) = headers(&spec);
        crate::parallel::set_enabled(false);
        let reference = run_block_of(&spec, w, &header, &parent, None).0;
        let raw = reference.bal.clone().expect("an Amsterdam list");
        header.block_access_list_hash = reference.bal_hash;
        for parallel in [false, true] {
            crate::parallel::set_enabled(parallel);
            let before = crate::parallel::bal_blocks();
            let mut rates: Vec<f64> = (0..=RUNS)
                .map(|_| {
                    let (out, s) = run_block_of(&spec, w, &header, &parent, Some(&raw));
                    assert_eq!(out.diff, reference.diff, "{}", w.name);
                    assert_eq!(out.receipt_encodings, reference.receipt_encodings);
                    assert_eq!(out.bal_hash, reference.bal_hash);
                    assert_eq!(out.gas_used, reference.gas_used);
                    mgas(out.gas_used) / s
                })
                .skip(1)
                .collect();
            let ran = crate::parallel::bal_blocks() - before;
            assert_eq!(
                ran > 0,
                parallel,
                "{}: the list path ran {ran} times",
                w.name
            );
            rates.sort_by(f64::total_cmp);
            println!(
                "{:<28} {:<12} {:>4} txs {:>6.1} Mgas  median {:>7.0} Mgas/s  (min {:.0}, max {:.0})",
                w.name,
                if parallel { "bal-parallel" } else { "serial" },
                w.txs.len(),
                mgas(reference.gas_used),
                rates[RUNS / 2],
                rates[0],
                rates[RUNS - 1]
            );
        }
    }
    crate::parallel::set_enabled(false);
}

/// One timed run of `w` in the block of `header`, with `list` offered first (untimed).
fn run_block_of(
    spec: &ChainSpec,
    w: &Workload,
    header: &Header,
    parent: &Header,
    list: Option<&[u8]>,
) -> (crate::BlockOutcome, f64) {
    if let Some(raw) = list {
        assert!(crate::offer_hint(header, raw), "a verified list");
    }
    let body = Body {
        transactions: w.txs.iter().map(tx::Tx::unsigned_raw).collect(),
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    let senders: Vec<Address> = w.txs.iter().map(|t| t.from).collect();
    let t0 = Instant::now();
    let out = execute_simulated(
        spec,
        &w.state,
        header,
        header.coinbase,
        &body,
        &senders,
        parent,
        &w.state,
        SimFlags {
            disable_base_fee: false,
            ..SimFlags::default()
        },
    )
    .unwrap_or_else(|e| panic!("{}: {e}", w.name));
    (out, t0.elapsed().as_secs_f64())
}
