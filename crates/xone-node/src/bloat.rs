//! `xone db bloat` and `xone bench cold-sload`: a large synthetic state on `--state.disk`,
//! and blocks whose gas goes to cold `SLOAD`s of it (Tempo `crates/state-bloat` and its
//! state-read gate).
//!
//! The state is a dev chain whose genesis holds `accounts` reader contracts with
//! `slots_per_account` slots each, all derived from `seed` (keccak), so the same flags give the
//! same state and genesis hash. `bloat` writes it into an empty datadir through the disk-state
//! store; `cold_sload` opens that datadir and executes `blocks` blocks on the head state, each
//! made of calls that read slots no earlier block of the run read, up to the block gas limit.
//! Nothing is committed: every block runs on the same parent, and the time of each is the
//! execution with its reads, without the state root.
//!
//! The genesis is built in memory (about 100 bytes per slot) and again at each open, since the
//! store checks the genesis: this is sized for tens of millions of slots, not for a streamed
//! 100 GB state.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use xone_chainspec::{ChainSpec, Genesis, GenesisAccount};
use xone_consensus::verify::Body;
use xone_primitives::{BlockNonce, WideBalance};
use xone_sync::chain::ChainRead;

use crate::services::core::{Core, Dyn};

/// Reader contract: `for (i = 0; i < calldatasize; i += 32) sload(calldataload(i))`.
pub const READER: [u8; 22] = [
    0x60, 0x00, 0x5b, 0x80, 0x36, 0x11, 0x15, 0x60, 0x14, 0x57, 0x80, 0x35, 0x54, 0x50, 0x60, 0x20,
    0x01, 0x60, 0x02, 0x56, 0x5b, 0x00,
];
/// The marker `bloat` writes into the datadir.
pub const MARKER: &str = "bloat.json";
/// Gas a call spends per cold slot read: 2,100 for the SLOAD, the loop, and 32 calldata bytes.
const GAS_PER_SLOT: u64 = 2_100 + 40 + 32 * 16;
/// Slots per call (one call per reader account and chunk).
const SLOTS_PER_CALL: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Plan {
    pub accounts: u64,
    pub slots_per_account: u64,
    pub seed: u64,
    pub gas_limit: u64,
}

fn h(parts: &[&[u8]]) -> B256 {
    keccak256(parts.concat())
}

/// The reader contract `i`.
pub fn account(p: &Plan, i: u64) -> Address {
    Address::from_slice(&h(&[b"xone-bloat", &p.seed.to_be_bytes(), &i.to_be_bytes()])[12..])
}

/// Slot `j` of reader `i`.
pub fn slot(p: &Plan, i: u64, j: u64) -> B256 {
    h(&[
        b"slot",
        &p.seed.to_be_bytes(),
        &i.to_be_bytes(),
        &j.to_be_bytes(),
    ])
}

/// The funded sender of the reads.
fn sender(p: &Plan) -> secp256k1::SecretKey {
    let mut k = h(&[b"sender", &p.seed.to_be_bytes()]);
    loop {
        if let Ok(s) = secp256k1::SecretKey::from_secret_bytes(k.0) {
            return s;
        }
        k = keccak256(k);
    }
}

/// The chain spec and genesis of `p`.
pub fn genesis(p: &Plan) -> Result<(ChainSpec, Genesis), String> {
    if p.accounts == 0 || p.slots_per_account == 0 {
        return Err("bloat: --accounts and --slots-per-account must be above 0".into());
    }
    let key = sender(p);
    let from = crate::netgen::address_of(&key);
    let (gjson, table) = crate::dev::chain_with(
        &[from],
        2,
        crate::dev::CHAIN_ID,
        crate::dev::Upgrades::Devnet,
    )?;
    let mut g = Genesis::from_json(&gjson).map_err(|e| e.to_string())?;
    g.gas_limit = p.gas_limit;
    g.alloc.insert(
        from,
        GenesisAccount {
            balance: WideBalance::from_be_bytes(
                &U256::from(10u64).pow(U256::from(30u64)).to_be_bytes::<32>(),
            ),
            ..Default::default()
        },
    );
    for i in 0..p.accounts {
        let storage: BTreeMap<B256, B256> = (0..p.slots_per_account)
            .map(|j| {
                let s = slot(p, i, j);
                (s, keccak256(s))
            })
            .collect();
        g.alloc.insert(
            account(p, i),
            GenesisAccount {
                nonce: 1,
                code: Bytes::from_static(&READER),
                storage,
                ..Default::default()
            },
        );
    }
    let mut spec = xone_chainspec::load_custom(&table).map_err(|e| e.to_string())?;
    spec.genesis_hash = g.hash(&spec).map_err(|e| e.to_string())?;
    Ok((spec, g))
}

fn open(p: &Plan, datadir: &Path) -> Result<Core, String> {
    let (spec, g) = genesis(p)?;
    Core::open_full(spec, &g, &datadir.join("xone"), 0, false, false, true)
        .map_err(|e| format!("{}: {e}", datadir.display()))
}

/// Writes the state of `p` into the empty `datadir` (disk state) and its marker.
pub fn write(p: &Plan, datadir: &Path) -> Result<(B256, Duration), String> {
    if std::fs::read_dir(datadir).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} is not empty", datadir.display()));
    }
    std::fs::create_dir_all(datadir).map_err(|e| format!("{}: {e}", datadir.display()))?;
    let t = Instant::now();
    let core = open(p, datadir)?;
    let hash = core.head().1;
    drop(core);
    let m = serde_json::to_string_pretty(p).map_err(|e| e.to_string())?;
    std::fs::write(datadir.join(MARKER), m + "\n").map_err(|e| e.to_string())?;
    Ok((hash, t.elapsed()))
}

/// The plan a `bloat` datadir was written with.
pub fn read_plan(datadir: &Path) -> Result<Plan, String> {
    let f = datadir.join(MARKER);
    let s = std::fs::read_to_string(&f)
        .map_err(|e| format!("{}: {e} (write it with xone db bloat)", f.display()))?;
    serde_json::from_str(&s).map_err(|e| format!("{}: {e}", f.display()))
}

#[derive(Debug, Clone, Default)]
pub struct ColdReport {
    pub blocks: Vec<(Duration, u64, u64)>,
    pub open: Duration,
    /// Bytes this process read from the block layer during the blocks (`/proc/self/io`).
    pub disk_read: Option<u64>,
}

impl ColdReport {
    fn pct(&self, q: f64) -> Duration {
        let mut t: Vec<Duration> = self.blocks.iter().map(|b| b.0).collect();
        t.sort();
        t.get(((t.len() as f64 - 1.0) * q).round() as usize)
            .copied()
            .unwrap_or_default()
    }

    pub fn json(&self, p: &Plan) -> serde_json::Value {
        let ms = |d: Duration| (d.as_secs_f64() * 1e6).round() / 1e3;
        serde_json::json!({
            "accounts": p.accounts, "slotsPerAccount": p.slots_per_account,
            "gasLimit": p.gas_limit, "blocks": self.blocks.len(),
            "slotsRead": self.blocks.iter().map(|b| b.2).sum::<u64>(),
            "gasUsed": self.blocks.iter().map(|b| b.1).sum::<u64>(),
            "p50Ms": ms(self.pct(0.5)), "p99Ms": ms(self.pct(0.99)),
            "maxMs": ms(self.blocks.iter().map(|b| b.0).max().unwrap_or_default()),
            "openMs": ms(self.open), "diskReadBytes": self.disk_read,
        })
    }
}

fn read_bytes() -> Option<u64> {
    std::fs::read_to_string("/proc/self/io")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("read_bytes:"))?
        .trim()
        .parse()
        .ok()
}

/// Executes `blocks` blocks of cold reads on the head of the `bloat` datadir.
pub fn cold_sload(datadir: &Path, blocks: u64) -> Result<ColdReport, String> {
    let p = read_plan(datadir)?;
    let t = Instant::now();
    let core = open(&p, datadir)?;
    let open_t = t.elapsed();
    let spec = core.spec.clone();
    let (number, parent_hash) = core.head();
    let parent = core
        .hist
        .read()
        .header_by_hash(parent_hash)
        .map(|h| h.into_owned())
        .ok_or("cold-sload: the head header is missing")?;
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
    let key = sender(&p);
    let from = crate::netgen::address_of(&key);
    let price = parent
        .base_fee
        .and_then(|b| u128::try_from(b).ok())
        .unwrap_or(0)
        .max(1)
        * 2
        + 1_000_000_000;
    let total = p.accounts * p.slots_per_account;
    // A read costs GAS_PER_SLOT; each call adds its intrinsic gas and a margin.
    const CALL_OVERHEAD: u64 = 21_000 + 10_000;
    if p.gas_limit < CALL_OVERHEAD + GAS_PER_SLOT {
        return Err(format!(
            "cold-sload: a gas limit of {} fits no read",
            p.gas_limit
        ));
    }
    let mut out: Result<ColdReport, String> = Err("cold-sload: no head state".into());
    let mut cursor = 0u64; // the next unread slot, accounts after each other
    core.chain
        .reader()
        .with_state(parent_hash, &mut |s| {
            // store first, then history: the fixed lock order
            let hist = core.hist.read();
            let view = Dyn(s);
            let nonce0 = xone_state::StateRead::account(&view, from).map_or(0, |a| a.nonce);
            let mut rep = ColdReport {
                open: open_t,
                ..Default::default()
            };
            let r0 = read_bytes();
            for b in 0..blocks {
                let mut txs = Vec::new();
                let mut budget = p.gas_limit;
                let start = cursor;
                let mut nonce = nonce0;
                while budget >= CALL_OVERHEAD + GAS_PER_SLOT {
                    if cursor >= total {
                        out = Err(format!(
                            "cold-sload: {blocks} blocks need more than the {total} slots in the state"
                        ));
                        return;
                    }
                    let (i, j) = (cursor / p.slots_per_account, cursor % p.slots_per_account);
                    let n = SLOTS_PER_CALL
                        .min(p.slots_per_account - j)
                        .min((budget - CALL_OVERHEAD) / GAS_PER_SLOT);
                    let mut data = Vec::with_capacity(n as usize * 32);
                    for k in 0..n {
                        data.extend_from_slice(slot(&p, i, j + k).as_slice());
                    }
                    let gas = CALL_OVERHEAD + n * GAS_PER_SLOT;
                    txs.push(Bytes::from(crate::build_bench::sign(
                        &key,
                        spec.chain_id,
                        nonce,
                        None,
                        price,
                        gas,
                        Some(account(&p, i)),
                        &Bytes::from(data),
                    )));
                    nonce += 1;
                    cursor += n;
                    budget -= gas;
                }
                let body = Body {
                    transactions: txs,
                    uncles: vec![],
                    withdrawals: spec.amsterdam.is_active(header.number).then(Vec::new),
                };
                let mut hd = header.clone();
                let mut cb = [0xbeu8; 20];
                cb[12..].copy_from_slice(&b.to_be_bytes());
                hd.coinbase = Address::from(cb);
                let t = Instant::now();
                let r = xone_executor::execute_unsealed(
                    &spec,
                    &view,
                    &hd,
                    hd.coinbase,
                    &body,
                    &parent,
                    &*hist,
                );
                let dt = t.elapsed();
                match r {
                    Ok(o) => rep.blocks.push((dt, o.gas_used, cursor - start)),
                    Err(e) => {
                        out = Err(format!("cold-sload: block {b} does not execute: {e:?}"));
                        return;
                    }
                }
            }
            rep.disk_read = read_bytes().zip(r0).map(|(a, b)| a.saturating_sub(b));
            out = Ok(rep);
        })
        .map_err(|e| format!("cold-sload: {e:?}"))?;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_small_bloat_writes_reads_and_times_cold_blocks() {
        let dir = std::env::temp_dir().join(format!("xone-bloat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = Plan {
            accounts: 4,
            slots_per_account: 2_000,
            seed: 7,
            gas_limit: 10_000_000,
        };
        let (hash, _) = write(&p, &dir).unwrap();
        assert!(write(&p, &dir).is_err(), "a non-empty datadir is refused");
        assert_eq!(read_plan(&dir).unwrap(), p);
        // the same plan gives the same genesis
        assert_eq!(genesis(&p).unwrap().0.genesis_hash, hash);
        let r = cold_sload(&dir, 2).unwrap();
        assert_eq!(r.blocks.len(), 2);
        for (_, gas, slots) in &r.blocks {
            assert!(*slots > 3_000, "{slots}");
            // every read is a cold SLOAD
            assert!(*gas > slots * 2_100, "{gas} {slots}");
        }
        let j = r.json(&p);
        assert_eq!(j["blocks"], 2);
        // more blocks than slots is refused
        assert!(cold_sload(&dir, 100).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
