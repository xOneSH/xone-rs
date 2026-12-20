//! `xone bench build`: repeatable block-building time on a datadir, with nothing committed.
//!
//! Tempo `bin/tempo/src/payload_bench.rs`: open the datadir, fill a pool with signed transactions
//! from generated accounts, and build a payload on the tip many times (warm-up plus iterations).
//! The generated senders are funded in a read overlay ([`Funded`]), never on disk, and no build is
//! committed, so every iteration starts from the same parent and the same pool.
//!
//! One iteration is what the producer and the pending view do: pool selection
//! ([`xone_builder::producer::build::select`]), execution, and the state root.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Encodable;
use secp256k1::{Message, SecretKey};
use xone_builder::{
    producer::build::{select, Cand, Commit, Params},
    txpool::{special::Authority, Config as PoolCfg, Pool},
};
use xone_consensus::verify::Body;
use xone_primitives::{BlockNonce, WideBalance};
use xone_state::{Account, Missing, StateDiff, StateRead};
use xone_sync::chain::ChainRead;

use crate::services::core::{Core, Dyn};

/// What each generated transaction does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// A value transfer to a new account (an account write each).
    Transfers,
    /// A contract creation whose init code writes [`CREATE_SLOTS`] new storage slots.
    Creates,
    /// Transfers and creations, alternating.
    Mixed,
}

impl std::str::FromStr for Preset {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "transfers" => Ok(Self::Transfers),
            "creates" => Ok(Self::Creates),
            "mixed" => Ok(Self::Mixed),
            _ => Err(format!(
                "--preset {s}: expected transfers, creates or mixed"
            )),
        }
    }
}

/// Storage slots one creation of [`Preset::Creates`] writes.
pub const CREATE_SLOTS: u8 = 8;

#[derive(Debug, Clone, Copy)]
pub struct Opts {
    pub preset: Preset,
    /// Transactions in the pool.
    pub txs: usize,
    /// Generated senders; their transactions are spread over them in nonce order.
    pub senders: usize,
    pub iterations: usize,
    pub warmup: usize,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            preset: Preset::Transfers,
            txs: 5_000,
            senders: 500,
            iterations: 10,
            warmup: 2,
        }
    }
}

/// One timed build.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sample {
    pub select: Duration,
    /// Execution without the state root.
    pub exec: Duration,
    pub root: Duration,
    pub total: Duration,
    pub gas: u64,
    pub txs: usize,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub parent: u64,
    pub pooled: usize,
    pub samples: Vec<Sample>,
    pub state_root: B256,
}

fn pct(mut v: Vec<Duration>, p: usize) -> Duration {
    v.sort();
    v.get((v.len().saturating_sub(1) * p) / 100)
        .copied()
        .unwrap_or_default()
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = &self.samples;
        let col = |g: fn(&Sample) -> Duration| s.iter().map(g).collect::<Vec<_>>();
        let ms = |d: Duration| d.as_secs_f64() * 1e3;
        let (p50, p99) = (pct(col(|x| x.total), 50), pct(col(|x| x.total), 99));
        let last = s.last().copied().unwrap_or_default();
        writeln!(
            f,
            "bench build: on block {} with {} pooled transactions, {} iterations",
            self.parent,
            self.pooled,
            s.len()
        )?;
        writeln!(
            f,
            "build p50 {:.2} ms, p99 {:.2} ms; {} txs, {} gas per block ({:.1} Mgas/s at p50)",
            ms(p50),
            ms(p99),
            last.txs,
            last.gas,
            last.gas as f64 / p50.as_secs_f64().max(1e-9) / 1e6
        )?;
        write!(
            f,
            "p50 split: select {:.2} ms, execute {:.2} ms, state root {:.2} ms; root {}",
            ms(pct(col(|x| x.select), 50)),
            ms(pct(col(|x| x.exec), 50)),
            ms(pct(col(|x| x.root), 50)),
            self.state_root
        )
    }
}

/// The parent state with the generated senders funded, and the time spent in the state root.
struct Funded<'a, S: StateRead + ?Sized> {
    inner: &'a S,
    funded: &'a HashMap<Address, U256>,
    root_time: std::cell::Cell<Duration>,
}

impl<S: StateRead + ?Sized> StateRead for Funded<'_, S> {
    // no `as_sync`: parallel workers would read the inner state and miss the funding
    fn account(&self, a: Address) -> Option<Account> {
        let got = self.inner.account(a);
        match self.funded.get(&a) {
            Some(b) => {
                let mut acc = got.unwrap_or_default();
                acc.balance = WideBalance::from(*b);
                Some(acc)
            }
            None => got,
        }
    }
    fn storage(&self, a: Address, slot: B256) -> U256 {
        self.inner.storage(a, slot)
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        let t = Instant::now();
        let r = self.inner.root_with(diff);
        self.root_time.set(self.root_time.get() + t.elapsed());
        r
    }
}

fn key(i: usize) -> (SecretKey, Address) {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
    seed[8..16].copy_from_slice(b"xonebnch");
    let k = SecretKey::from_secret_bytes(keccak256(seed).0).unwrap_or_else(|_| {
        SecretKey::from_secret_bytes([7; 32]).unwrap_or_else(|_| unreachable!("constant key"))
    });
    let pk = k.public_key().serialize_uncompressed();
    (k, Address::from_slice(&keccak256(&pk[1..])[12..]))
}

fn rlp_list(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(payload);
    out
}

/// Init code that writes slots 1..=[`CREATE_SLOTS`] with their own number, and returns no code.
fn init_code() -> Bytes {
    let mut c = Vec::new();
    for i in 1..=CREATE_SLOTS {
        c.extend([0x60, i, 0x60, i, 0x55]); // PUSH1 i PUSH1 i SSTORE
    }
    c.push(0x00);
    c.into()
}

/// One signed transaction: type 2 with fee cap `fee` (tip `price`) when given, else legacy with
/// EIP-155 at gas price `price`. Value 1 wei; `to: None` is a creation with `data` as init code.
#[allow(clippy::too_many_arguments)]
pub fn sign(
    k: &SecretKey,
    chain: u64,
    nonce: u64,
    fee: Option<u128>,
    price: u128,
    gas: u64,
    to: Option<Address>,
    data: &Bytes,
) -> Vec<u8> {
    let enc_to = |p: &mut Vec<u8>| match to {
        Some(a) => a.encode(p),
        None => Bytes::new().encode(p),
    };
    let value = U256::from(1u64);
    let rs = |digest: B256| {
        let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
            Message::from_digest(digest.0),
            k,
        );
        let (id, rs) = sig.serialize_compact();
        (
            u64::from(u8::from(id)),
            U256::from_be_slice(&rs[..32]),
            U256::from_be_slice(&rs[32..]),
        )
    };
    if let Some(cap) = fee {
        let body = |sig: Option<(u64, U256, U256)>| {
            let mut p = vec![];
            chain.encode(&mut p);
            nonce.encode(&mut p);
            price.encode(&mut p);
            cap.encode(&mut p);
            gas.encode(&mut p);
            enc_to(&mut p);
            value.encode(&mut p);
            data.encode(&mut p);
            p.push(0xc0);
            if let Some((y, r, s)) = sig {
                y.encode(&mut p);
                r.encode(&mut p);
                s.encode(&mut p);
            }
            rlp_list(&p)
        };
        let mut pre = vec![2u8];
        pre.extend(body(None));
        let mut out = vec![2u8];
        out.extend(body(Some(rs(keccak256(&pre)))));
        return out;
    }
    let body = |v: u64, r: U256, s: U256| {
        let mut p = vec![];
        nonce.encode(&mut p);
        price.encode(&mut p);
        gas.encode(&mut p);
        enc_to(&mut p);
        value.encode(&mut p);
        data.encode(&mut p);
        v.encode(&mut p);
        r.encode(&mut p);
        s.encode(&mut p);
        rlp_list(&p)
    };
    let (y, r, s) = rs(keccak256(body(chain, U256::ZERO, U256::ZERO)));
    body(chain * 2 + 35 + y, r, s)
}

/// Runs the benchmark on the head of `core`. Nothing is written to the store.
pub fn run(core: &Core, o: &Opts) -> Result<Report, String> {
    if o.iterations == 0 || o.txs == 0 || o.senders == 0 {
        return Err("bench build: --txs, --senders and --iterations must be above 0".into());
    }
    let spec = &core.spec;
    let (number, parent_hash) = core.head();
    let parent = core
        .hist
        .read()
        .header_by_hash(parent_hash)
        .map(|h| h.into_owned())
        .ok_or("bench build: the head header is missing")?;
    let base_fee: Option<u128> = if spec.ethereum_rules {
        parent.base_fee.map(|b| {
            u128::from(xone_evm::basefee::eip1559_next_base_fee(
                u64::try_from(b).unwrap_or(u64::MAX),
                parent.gas_used,
                parent.gas_limit,
            ))
        })
    } else {
        parent.base_fee.and_then(|b| u128::try_from(b).ok())
    };
    let mut header = parent.clone();
    header.parent_hash = parent_hash;
    header.number = number + 1;
    header.timestamp = parent.timestamp + spec.xdpos.period.max(1);
    header.gas_used = 0;
    header.nonce = BlockNonce::default();
    header.mix_digest = B256::ZERO;
    header.validator = Bytes::new();
    header.extra_data = Bytes::new();
    header.bloom = Default::default();
    if spec.ethereum_rules {
        header.base_fee = base_fee.map(U256::from);
    }

    // the transactions: `senders` funded keys, nonces from their state
    let keys: Vec<(SecretKey, Address)> = (0..o.senders).map(key).collect();
    let funded: HashMap<Address, U256> = keys
        .iter()
        .map(|(_, a)| (*a, U256::from(10u64).pow(U256::from(30u64))))
        .collect();
    let price = base_fee.unwrap_or(0).max(1) * 2 + 1_000_000_000;
    let tip = base_fee.is_some().then_some(1_000_000_000u128);
    let code = init_code();
    let mut raws: Vec<Vec<u8>> = Vec::with_capacity(o.txs);
    let mut pool_cfg = PoolCfg::default();
    let n = u64::try_from(o.txs).unwrap_or(u64::MAX);
    pool_cfg.global_slots = pool_cfg.global_slots.max(n);
    pool_cfg.account_slots = pool_cfg.account_slots.max(n);
    pool_cfg.global_queue = pool_cfg.global_queue.max(n);
    pool_cfg.account_queue = pool_cfg.account_queue.max(n);
    let mut pool = Pool::new(
        spec.clone(),
        &pool_cfg,
        Authority::Syncing,
        number,
        parent.gas_limit,
    )
    .map_err(|e| e.to_string())?;
    pool.start_at(parent.timestamp, base_fee)
        .map_err(|e| e.to_string())?;
    let mut out: Result<Report, String> = Err("bench build: no head state".into());
    core.chain
        .reader()
        .with_state(parent_hash, &mut |s| {
            // store first, then history: the fixed lock order
            let hist = core.hist.read();
            let fs = Funded {
                inner: &Dyn(s),
                funded: &funded,
                root_time: Default::default(),
            };
            let nonces: Vec<u64> = keys
                .iter()
                .map(|(_, a)| fs.account(*a).map_or(0, |x| x.nonce))
                .collect();
            for i in 0..o.txs {
                let who = i % o.senders;
                let nonce = nonces[who] + (i / o.senders) as u64;
                let create = match o.preset {
                    Preset::Transfers => false,
                    Preset::Creates => true,
                    Preset::Mixed => i % 2 == 1,
                };
                let (to, gas, data) = if create {
                    (None, 250_000, code.clone())
                } else {
                    let mut t = [0u8; 20];
                    t[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    t[8..12].copy_from_slice(b"bnch");
                    (Some(Address::from(t)), 21_000, Bytes::new())
                };
                let (fee, price) = match tip {
                    Some(t) => (Some(price), t),
                    None => (None, price),
                };
                raws.push(sign(
                    &keys[who].0,
                    spec.chain_id,
                    nonce,
                    fee,
                    price,
                    gas,
                    to,
                    &data,
                ));
            }
            let refs: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
            let added = pool
                .add_raw(&fs, crate::services::core::now(), &refs)
                .into_iter()
                .filter(Result::is_ok)
                .count();
            let pending = pool.pending(None, base_fee.unwrap_or(0), None);
            let by_hash: HashMap<B256, Bytes> = raws
                .iter()
                .map(|r| (keccak256(r), Bytes::from(r.clone())))
                .collect();
            let params = Params {
                number: header.number,
                gas_limit: header.gas_limit,
                soft_gas_cap: 0,
                base_fee,
                max_sign_txs: 256,
                fifo: false,
                priority: Default::default(),
            };
            let mut samples = Vec::with_capacity(o.iterations);
            let mut root = B256::ZERO;
            for it in 0..o.warmup + o.iterations {
                let t0 = Instant::now();
                let cands: std::collections::BTreeMap<Address, Vec<Cand>> = pending
                    .iter()
                    .map(|(a, v)| {
                        (
                            *a,
                            v.iter()
                                .map(|tx| Cand {
                                    tx: Arc::clone(tx),
                                    seen: 0,
                                })
                                .collect(),
                        )
                    })
                    .collect();
                let txs = select(cands, &params, |t| Commit::Used(t.tx.gas));
                let body = Body {
                    transactions: txs
                        .iter()
                        .filter_map(|t| by_hash.get(&t.hash).cloned())
                        .collect(),
                    uncles: vec![],
                    withdrawals: spec.amsterdam.is_active(header.number).then(Vec::new),
                };
                // a new fee recipient each time: the head trie keeps the root of a diff it was
                // asked for, so the same diff again would cost no state-root work
                let mut h = header.clone();
                let mut cb = [0xbeu8; 20];
                cb[12..].copy_from_slice(&(it as u64).to_be_bytes());
                h.coinbase = Address::from(cb);
                let t1 = Instant::now();
                fs.root_time.set(Duration::ZERO);
                let r = xone_executor::execute_unsealed(
                    spec, &fs, &h, h.coinbase, &body, &parent, &*hist,
                );
                let t2 = Instant::now();
                let outcome = match r {
                    Ok(x) => x,
                    Err(e) => {
                        out = Err(format!(
                            "bench build: the built block does not execute: {e:?}"
                        ));
                        return;
                    }
                };
                root = outcome.state_root;
                let root_t = fs.root_time.get();
                if it >= o.warmup {
                    samples.push(Sample {
                        select: t1 - t0,
                        exec: (t2 - t1).saturating_sub(root_t),
                        root: root_t,
                        total: t2 - t0,
                        gas: outcome.gas_used,
                        txs: body.transactions.len(),
                    });
                }
            }
            out = Ok(Report {
                parent: number,
                pooled: added,
                samples,
                state_root: root,
            });
        })
        .map_err(|e| e.to_string())?;
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn core(tag: &str) -> Core {
        let json = r#"{"config": {"chainId": 1337, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
        "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
        "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
        "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true, "shanghaiTime": 0,
        "cancunTime": 0},
        "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0", "nonce": "0x0",
        "baseFeePerGas": "0x3b9aca00",
        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "coinbase": "0x0000000000000000000000000000000000000000",
        "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "extraData": "0x", "alloc": {}}"#;
        let spec = xone_chainspec::ChainSpec::from_genesis_json(json).unwrap();
        let g = xone_chainspec::Genesis::from_json(json).unwrap();
        let dir = std::env::temp_dir().join(format!("xone-bbench-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Core::open(spec, &g, &dir.join("xone"), 0).unwrap()
    }

    #[test]
    fn builds_the_same_block_every_iteration_and_writes_nothing() {
        let c = core("t");
        let head = c.head();
        let r = run(
            &c,
            &Opts {
                preset: Preset::Mixed,
                txs: 200,
                senders: 20,
                iterations: 3,
                warmup: 1,
            },
        )
        .unwrap();
        assert_eq!((r.pooled, r.samples.len(), r.parent), (200, 3, 0));
        let s = r.samples[0];
        // 100 transfers and 100 creations of 8 slots each fit the 30M gas block
        assert_eq!(s.txs, 200);
        assert!(r.samples.iter().all(|x| x.gas == s.gas && x.txs == s.txs));
        assert!(s.gas > 100 * 21_000 + 100 * 8 * 20_000, "{}", s.gas);
        assert_ne!(r.state_root, B256::ZERO);
        // the head and the senders' state are as before
        assert_eq!(c.head(), head);
        assert!(r.to_string().contains("200 txs"), "{r}");
    }

    #[test]
    fn transfers_fill_the_block_to_its_gas_limit() {
        let c = core("full");
        let r = run(
            &c,
            &Opts {
                preset: Preset::Transfers,
                txs: 2_000,
                senders: 100,
                iterations: 1,
                warmup: 0,
            },
        )
        .unwrap();
        // 30M gas / 21k = 1428 transfers
        assert_eq!(r.samples[0].txs, 30_000_000 / 21_000);
    }
}
