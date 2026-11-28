//! Development mining control for `--dev` (#672): pause automatic block production and mint
//! blocks on request from test code. Only a `--dev` node (chain 1337, the in-memory key) has one;
//! no other chain registers these methods, so a public node can never be paused or driven.
//!
//! RPC (registered on every enabled transport of a `--dev` node):
//! * `evm_setAutomine(bool)`: `false` stops the producer from proposing blocks on its own; `true`
//!   resumes. Returns `true`.
//! * `evm_mine([count])`: asks for `count` blocks (default 1, at most 1000) and returns `"0x0"`
//!   once the head has advanced by that many blocks of this node. The XDPoS timing rules still
//!   hold: consecutive blocks are at least the dev period (`--dev.period`, 1 s by default)
//!   apart, so `count` blocks take about `count` periods. Works with automine on or off.
//! * `evm_increaseTime(seconds)`: moves the producer's clock forward by `seconds` (at most one
//!   year per call) for every later block; returns the total offset in seconds.
//! * `evm_setNextBlockTimestamp(unix seconds)`: the next block gets exactly this time; later
//!   blocks continue from it. It must be at least the minimum gap (the mine period) after the
//!   head; the clock never goes back.
//! * `anvil_dropTransaction(hash)` (#744): removes a transaction from the pool and returns its
//!   hash; `null` when the pool does not hold it; an error for a mined transaction, which stays.
//!   Later pending transactions of the same sender go back to the queue (as for a replacement).
//! * `anvil_dropAllTransactions()` (#744): empties the pool; returns how many went.
//! * `evm_snapshot()` (#669): records the head and returns its id (`"0x1"`, `"0x2"`, ...).
//! * `evm_revert(id)` (#669): takes the chain back to that head and returns `true`; the snapshot
//!   and every later one are used up. `false` for an unknown id. Blocks above it, with their
//!   transactions, are gone (they do not return to the pool). Only while the chain is V1 (below
//!   the V2 switch, block 2700 of a dev chain) and within the retained state window.
//! * `anvil_impersonateAccount` / `anvil_stopImpersonatingAccount` (#737, also `hardhat_*`): a local test transaction can use the selected account without its key; stopping restores normal admission. Public profiles never register these methods.
//! * `eth_sendTransaction` (#737): admit a local unsigned transaction as `from` after `impersonate::admit`; only registered on `--dev`.
//! * `anvil_setBalance`, `anvil_setNonce`, `anvil_setCode`, `anvil_setStorageAt` (#739, also `hardhat_*`), `anvil_addBalance` and `evm_setAccountNonce`: set a local fixture on a `--dev` node only, applied to the state of the next block (#2257, `arm_fixtures`). Wide balances stay exact. Public profiles never register these methods.
//! * `anvil_reset()` (#745): back to the genesis fixture: the chain to block 0, the pool emptied,
//!   snapshots, time offset and next timestamp cleared, automine on. Same limits as `evm_revert`.
//! * `xone_devMiningStatus()`: `{automine, pending, sealed, timeOffset, nextTimestamp}`.
//!
//! Block times stay valid XDPoS times: never before parent time plus the period. Only the
//! producer of the `--dev` node reads this clock; the wall clock of everything else is unchanged.
//!
//! The producer reads the gate before it builds a block ([`DevControl::may_build`]) and counts
//! each head it sealed ([`DevControl::produced`]). Consensus rules, the safety record and the
//! block format are unchanged: a paused producer simply does not propose.
//!
//! A revert is done by the producer thread itself between blocks ([`DevControl::take_rewind`]):
//! it unwinds the chain and moves its safety unit onto a new, empty record (the dev key exists
//! only in this process, so the abandoned blocks cannot meet the new ones anywhere), because the
//! record would rightly refuse to seal a second block at a height it already sealed.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use std::{collections::BTreeMap, sync::Mutex};

use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
use alloy_rlp::RlpEncodable;
use serde_json::{json, Value};
use xone_rpc::{
    api::PoolApi,
    server::{Cost, Registry},
    types::RpcError,
};

/// The most blocks one `evm_mine` asks for.
pub const MAX_MINE: u64 = 1000;

pub struct DevControl {
    /// The pool, for the drop controls (#744); `None` in unit tests.
    pool: Option<Arc<crate::services::pool::PoolShared>>,
    automine: AtomicBool,
    pending: AtomicU64,
    /// Blocks this node sealed since the start.
    sealed: AtomicU64,
    /// Seconds added to the wall clock for block times (#738).
    offset: AtomicU64,
    /// The exact time of the next block; 0 when none is set.
    next: AtomicU64,
    /// The smallest gap the producer keeps between blocks (it publishes its mine period).
    min_gap: AtomicU64,
    /// `anvil_setBlockTimestampInterval`: seconds between block times; 0 when none is set.
    interval: AtomicU64,
    /// `evm_snapshot` ids to the head they recorded (#669).
    snapshots: Mutex<BTreeMap<u64, (u64, B256)>>,
    next_id: AtomicU64,
    /// Local fixture mutations (#739); empty until a dev RPC writes one.
    pub fixtures: crate::fixtures::FixtureSet,
    /// Impersonated test accounts (#737). Shared with the pool.
    pub impersonate: std::sync::Arc<crate::impersonate::Impersonation>,
    /// A head the producer is asked to go back to, and its answer.
    rewind: Mutex<Option<(u64, B256)>>,
    rewound: Mutex<Option<Result<(), String>>>,
}

impl Default for DevControl {
    fn default() -> Self {
        Self {
            pool: None,
            automine: AtomicBool::new(true),
            pending: AtomicU64::new(0),
            sealed: AtomicU64::new(0),
            offset: AtomicU64::new(0),
            next: AtomicU64::new(0),
            min_gap: AtomicU64::new(1),
            interval: AtomicU64::new(0),
            snapshots: Mutex::default(),
            next_id: AtomicU64::new(1),
            fixtures: crate::fixtures::FixtureSet::new(),
            impersonate: std::sync::Arc::new(crate::impersonate::Impersonation::new()),
            rewind: Mutex::default(),
            rewound: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for DevControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevControl")
            .field("automine", &self.automine())
            .field("pending", &self.pending())
            .finish_non_exhaustive()
    }
}

impl DevControl {
    pub fn with_pool(pool: Arc<crate::services::pool::PoolShared>) -> Self {
        Self {
            pool: Some(pool),
            ..Self::default()
        }
    }

    pub fn automine(&self) -> bool {
        self.automine.load(Ordering::SeqCst)
    }
    pub fn set_automine(&self, on: bool) {
        self.automine.store(on, Ordering::SeqCst);
    }
    pub fn pending(&self) -> u64 {
        self.pending.load(Ordering::SeqCst)
    }
    pub fn sealed(&self) -> u64 {
        self.sealed.load(Ordering::SeqCst)
    }
    /// Asks for `n` more blocks; returns the sealed count at which they are all made.
    pub fn request(&self, n: u64) -> u64 {
        // the target counts from blocks already sealed plus those already asked for
        let before = self.pending.fetch_add(n, Ordering::SeqCst);
        self.sealed() + before + n
    }
    /// The producer may propose a block now.
    pub fn may_build(&self) -> bool {
        self.automine() || self.pending() > 0
    }
    pub fn offset(&self) -> u64 {
        self.offset.load(Ordering::SeqCst)
    }
    pub fn next_timestamp(&self) -> Option<u64> {
        Some(self.next.load(Ordering::SeqCst)).filter(|t| *t != 0)
    }
    pub fn set_min_gap(&self, secs: u64) {
        self.min_gap.store(secs.max(1), Ordering::SeqCst);
    }
    pub fn min_gap(&self) -> u64 {
        self.min_gap.load(Ordering::SeqCst)
    }
    /// The producer's clock: the next block's exact time when one is set, else the wall clock
    /// `wall` plus the offset.
    pub fn clock(&self, wall: u64) -> u64 {
        self.next_timestamp()
            .unwrap_or_else(|| wall.saturating_add(self.offset()))
    }
    /// Sets the offset so that the producer's clock reads `ts` at wall time `wall`; the clock never
    /// goes back. Returns the new offset.
    pub fn set_time(&self, ts: u64, wall: u64) -> Result<u64, String> {
        let off = ts
            .checked_sub(wall)
            .ok_or_else(|| format!("{ts} is before the wall clock {wall}; time cannot go back"))?;
        if off < self.offset() {
            return Err(format!("{ts} is before the dev clock; time cannot go back"));
        }
        self.offset.store(off, Ordering::SeqCst);
        Ok(off)
    }
    /// The live `evm_snapshot` ids and the heads they recorded.
    pub fn snapshots(&self) -> Vec<(u64, (u64, B256))> {
        lock(&self.snapshots)
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect()
    }
    /// The pool, when this control has one.
    pub fn pool(&self) -> Option<&Arc<crate::services::pool::PoolShared>> {
        self.pool.as_ref()
    }
    /// Adds `secs` to the offset; returns the new offset.
    pub fn increase_time(&self, secs: u64) -> u64 {
        self.offset
            .fetch_add(secs, Ordering::SeqCst)
            .saturating_add(secs)
    }
    /// Sets the exact time of the next block. `head_time` is the head block's time.
    pub fn set_next_timestamp(&self, ts: u64, head_time: u64) -> Result<(), String> {
        let min = head_time.saturating_add(self.min_gap());
        if ts < min {
            return Err(format!(
                "timestamp {ts} is before {min} (head time {head_time} plus the mine period {})",
                self.min_gap()
            ));
        }
        self.next.store(ts, Ordering::SeqCst);
        Ok(())
    }
    /// The producer sealed and imported a block with time `ts`, at wall time `wall`.
    pub fn produced_at(&self, ts: u64, wall: u64) {
        if self.next_timestamp().is_some_and(|n| ts >= n) {
            // later blocks continue from the time just used
            let _ = self
                .offset
                .fetch_max(ts.saturating_sub(wall), Ordering::SeqCst);
            self.next.store(0, Ordering::SeqCst);
        }
        if let Some(i) = self.interval() {
            self.next.store(ts.saturating_add(i), Ordering::SeqCst);
        }
        self.produced();
    }
    /// `anvil_setBlockTimestampInterval`: each later block is `secs` after its parent. At least
    /// the mine period, which XDPoS keeps between blocks.
    pub fn set_interval(&self, secs: u64, head_time: u64) -> Result<(), String> {
        if secs < self.min_gap() {
            return Err(format!(
                "interval {secs} is below the mine period {}",
                self.min_gap()
            ));
        }
        self.interval.store(secs, Ordering::SeqCst);
        self.next
            .store(head_time.saturating_add(secs), Ordering::SeqCst);
        Ok(())
    }
    /// `anvil_removeBlockTimestampInterval`: true when an interval was set.
    pub fn remove_interval(&self) -> bool {
        let had = self.interval.swap(0, Ordering::SeqCst) != 0;
        if had {
            self.next.store(0, Ordering::SeqCst);
        }
        had
    }
    pub fn interval(&self) -> Option<u64> {
        Some(self.interval.load(Ordering::SeqCst)).filter(|i| *i != 0)
    }

    /// Records `head`; returns its snapshot id.
    pub fn snapshot(&self, head: (u64, B256)) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        lock(&self.snapshots).insert(id, head);
        id
    }
    /// The head of snapshot `id`, which is used up with every later one.
    pub fn take_snapshot(&self, id: u64) -> Option<(u64, B256)> {
        let mut m = lock(&self.snapshots);
        let head = m.get(&id).copied()?;
        m.retain(|k, _| *k < id);
        Some(head)
    }
    /// The head the producer is asked to go back to (taken once).
    pub fn take_rewind(&self) -> Option<(u64, B256)> {
        lock(&self.rewind).take()
    }
    /// The producer's answer to a rewind.
    pub fn rewound(&self, r: Result<(), String>) {
        *lock(&self.rewound) = Some(r);
    }
    /// Asks the producer to go back to `head` and waits up to `within` for it.
    pub fn rewind_to(
        &self,
        head: (u64, B256),
        within: Duration,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<(), String> {
        *lock(&self.rewound) = None;
        *lock(&self.rewind) = Some(head);
        let end = Instant::now() + within;
        loop {
            if let Some(r) = lock(&self.rewound).take() {
                return r;
            }
            if cancel.load(Ordering::Relaxed) || Instant::now() >= end {
                // not done: the request is withdrawn unless the producer already took it
                if lock(&self.rewind).take().is_some() {
                    return Err("the producer did not take the revert in time".into());
                }
                // it is running: wait for its answer, it is a short step
                while Instant::now() < end + within {
                    if let Some(r) = lock(&self.rewound).take() {
                        return r;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                return Err("the revert did not finish in time".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    /// `anvil_reset`: the controls back to their start.
    pub fn reset_controls(&self) {
        lock(&self.snapshots).clear();
        self.offset.store(0, Ordering::SeqCst);
        self.next.store(0, Ordering::SeqCst);
        self.interval.store(0, Ordering::SeqCst);
        self.pending.store(0, Ordering::SeqCst);
        self.set_automine(true);
    }

    /// The producer saw a head it sealed.
    pub fn produced(&self) {
        self.sealed.fetch_add(1, Ordering::SeqCst);
        let _ = self
            .pending
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |p| p.checked_sub(1));
    }
}

pub(crate) fn send_transaction(
    d: &DevControl,
    c: &xone_rpc::server::Ctx,
    p: &xone_rpc::types::Params,
) -> Result<serde_json::Value, RpcError> {
    let req = xone_rpc::call_args::parse(
        p.obj(0)?,
        c.limits.call_gas_cap,
        c.be.chain.spec().chain_id,
        c.be.chain.spec().ethereum_rules,
    )?;
    let from = req
        .from
        .ok_or_else(|| RpcError::invalid_params("from is required"))?;
    let pool = d
        .pool
        .as_ref()
        .ok_or_else(|| RpcError::internal("no pool"))?;
    let nonce = match req.nonce {
        Some(n) => n,
        None => pool
            .pending_nonce(from)
            .ok_or_else(|| RpcError::internal("no pending nonce"))?,
    };
    // omitted: the suggested price (`eth_gasPrice`), which meets the XDC tier, as Anvil
    let gas_price = req
        .gas_price
        .or(req.max_fee)
        .unwrap_or_else(|| c.be.pool.gas_price());
    let gas_price = u128::try_from(gas_price)
        .map_err(|_| RpcError::invalid_params("gasPrice does not fit u128"))?;
    // omitted: an estimate on the head, as Anvil (`parse` would give the call gas cap, which
    // can be above the block gas limit)
    let gas = if p.obj(0)?.get("gas").is_some_and(|v| !v.is_null()) {
        req.gas.unwrap_or(21_000)
    } else {
        let (_, head) = c.be.chain.head();
        c.be.state.estimate_gas(head, &req, c.cancel)?
    };
    let value = req.value.unwrap_or(U256::ZERO);
    let raw = encode_impersonated(
        nonce,
        gas_price,
        gas,
        req.to,
        value,
        &req.data,
        c.be.chain.spec().chain_id,
    );
    pool.add_impersonated(from, &raw)
        .map(|h| serde_json::Value::String(format!("{h:#x}")))
        .map_err(RpcError::server)
}

/// Legacy EIP-155 encoding with a dummy (r=1, s=1, y=0) signature so `decode_from` can
/// skip recovery for an impersonated sender. Normal `decode` still rejects this.
fn encode_impersonated(
    nonce: u64,
    gas_price: u128,
    gas: u64,
    to: Option<Address>,
    value: U256,
    data: &Bytes,
    chain_id: u64,
) -> Vec<u8> {
    #[derive(RlpEncodable)]
    struct LegacySigned<'a> {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: TxKind,
        value: U256,
        data: &'a Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let v = U256::from(35u64 + 2 * chain_id);
    alloy_rlp::encode(&LegacySigned {
        nonce,
        gas_price,
        gas,
        to: to.map_or(TxKind::Create, TxKind::Call),
        value,
        data,
        v,
        r: U256::from(1u64),
        s: U256::from(1u64),
    })
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A number or a hex quantity string.
pub(crate) fn quantity(v: Option<&Value>) -> Result<u64, RpcError> {
    match v {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("expected a non-negative integer")),
        Some(Value::String(s)) => s
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .ok_or_else(|| RpcError::invalid_params("expected a 0x quantity")),
        _ => Err(RpcError::invalid_params("expected a number")),
    }
}

pub(crate) fn count(v: Option<&Value>) -> Result<u64, RpcError> {
    let n = if v.is_none() { 1 } else { quantity(v)? };
    if n == 0 || n > MAX_MINE {
        return Err(RpcError::invalid_params(format!(
            "count must be 1..={MAX_MINE}"
        )));
    }
    Ok(n)
}

/// Adds the dev mining methods to `reg`.
pub fn register(reg: &mut Registry, dev: &Arc<DevControl>) {
    let d = dev.clone();
    reg.add("evm_setAutomine", Cost::C0, move |_, p| {
        let on = p
            .opt(0)
            .and_then(Value::as_bool)
            .ok_or_else(|| RpcError::invalid_params("expected a bool"))?;
        d.set_automine(on);
        Ok(json!(true))
    });
    let d = dev.clone();
    reg.add("xone_devMiningStatus", Cost::C0, move |_, _| {
        Ok(
            json!({"automine": d.automine(), "pending": d.pending(), "sealed": d.sealed(),
                  "timeOffset": d.offset(), "nextTimestamp": d.next_timestamp()}),
        )
    });
    let d = dev.clone();
    reg.add("anvil_dropTransaction", Cost::C1, move |c, p| {
        let hash = p.hash(0)?;
        let pool = d
            .pool
            .as_ref()
            .ok_or_else(|| RpcError::internal("no pool"))?;
        if pool.dev_drop(hash).map_err(RpcError::internal)? {
            return Ok(json!(hash));
        }
        if c.be.chain.tx_location(hash).is_some() {
            return Err(RpcError::invalid_params(format!(
                "{hash} is mined; only pool transactions can be dropped"
            )));
        }
        Ok(Value::Null)
    });
    let d = dev.clone();
    reg.add("anvil_dropAllTransactions", Cost::C1, move |_, _| {
        let pool = d
            .pool
            .as_ref()
            .ok_or_else(|| RpcError::internal("no pool"))?;
        Ok(json!(pool.dev_drop_all().map_err(RpcError::internal)?))
    });
    let d = dev.clone();
    reg.add("evm_increaseTime", Cost::C0, move |_, p| {
        let secs = quantity(p.opt(0))?;
        if secs > 366 * 86_400 {
            return Err(RpcError::invalid_params("at most one year per call"));
        }
        Ok(json!(d.increase_time(secs)))
    });
    let d = dev.clone();
    reg.add("evm_setNextBlockTimestamp", Cost::C0, move |c, p| {
        let ts = quantity(p.opt(0))?;
        let (_, hash) = c.be.chain.head();
        let head_time =
            c.be.chain
                .header(hash)
                .map(|h| h.timestamp)
                .ok_or_else(|| RpcError::internal("no head header"))?;
        d.set_next_timestamp(ts, head_time)
            .map_err(RpcError::invalid_params)?;
        Ok(json!(true))
    });
    let d = dev.clone();
    reg.add("evm_snapshot", Cost::C0, move |c, _| {
        Ok(json!(format!("{:#x}", d.snapshot(c.be.chain.head()))))
    });
    let d = dev.clone();
    reg.add("evm_revert", Cost::C3, move |c, p| {
        let id = quantity(p.opt(0))?;
        let Some(head) = d.take_snapshot(id) else {
            return Ok(json!(false));
        };
        d.rewind_to(head, Duration::from_secs(30), c.cancel)
            .map_err(RpcError::invalid_params)?;
        Ok(json!(true))
    });
    let d = dev.clone();
    reg.add("anvil_reset", Cost::C3, move |c, p| {
        if p.opt(0).is_some_and(|v| !v.is_null()) {
            return Err(RpcError::invalid_params(
                "a dev node resets to its own genesis fixture; forking options are not supported",
            ));
        }
        let genesis =
            c.be.chain
                .hash_by_number(0)
                .ok_or_else(|| RpcError::internal("no genesis"))?;
        d.rewind_to((0, genesis), Duration::from_secs(30), c.cancel)
            .map_err(RpcError::invalid_params)?;
        if let Some(pool) = &d.pool {
            pool.dev_drop_all().map_err(RpcError::internal)?;
        }
        d.reset_controls();
        d.impersonate.stop_all();
        Ok(json!(true))
    });
    let mut add_bal = |name: &'static str| {
        let d = dev.clone();
        reg.add(name, Cost::C1, move |_, p| {
            let addr = p.address(0)?;
            let raw = p
                .opt(1)
                .and_then(Value::as_str)
                .ok_or_else(|| RpcError::invalid_params("expected a hex balance"))?;
            let bal = crate::fixtures::parse_wide(raw).map_err(RpcError::invalid_params)?;
            let root = d
                .fixtures
                .set_balance(addr, bal)
                .map_err(RpcError::invalid_params)?;
            Ok(json!(format!("{root:#x}")))
        });
    };
    add_bal("anvil_setBalance");
    add_bal("hardhat_setBalance");
    // #2257: added to the balance the account has when the next block applies the fixtures
    let mut add_more = |name: &'static str| {
        let d = dev.clone();
        reg.add(name, Cost::C1, move |_, p| {
            let addr = p.address(0)?;
            let raw = p
                .opt(1)
                .and_then(Value::as_str)
                .ok_or_else(|| RpcError::invalid_params("expected a hex amount"))?;
            let amount = crate::fixtures::parse_wide(raw)
                .map_err(RpcError::invalid_params)?
                .to_u256()
                .ok_or_else(|| RpcError::invalid_params("amount is above 2^256"))?;
            let root = d
                .fixtures
                .add_balance(addr, amount)
                .map_err(RpcError::invalid_params)?;
            Ok(json!(format!("{root:#x}")))
        });
    };
    add_more("anvil_addBalance");
    add_more("hardhat_addBalance");
    let mut add_nonce = |name: &'static str| {
        let d = dev.clone();
        reg.add(name, Cost::C1, move |_, p| {
            let addr = p.address(0)?;
            let n = quantity(p.opt(1))?;
            let root = d
                .fixtures
                .set_nonce(addr, n)
                .map_err(RpcError::invalid_params)?;
            Ok(json!(format!("{root:#x}")))
        });
    };
    add_nonce("anvil_setNonce");
    add_nonce("hardhat_setNonce");
    add_nonce("evm_setAccountNonce");
    let mut add_code = |name: &'static str| {
        let d = dev.clone();
        reg.add(name, Cost::C1, move |_, p| {
            let addr = p.address(0)?;
            let raw = p
                .opt(1)
                .and_then(Value::as_str)
                .ok_or_else(|| RpcError::invalid_params("expected hex bytecode"))?;
            let hex = raw
                .strip_prefix("0x")
                .or_else(|| raw.strip_prefix("0X"))
                .unwrap_or(raw);
            let bytes = alloy_primitives::hex::decode(hex)
                .map_err(|_| RpcError::invalid_params("bytecode is not hexadecimal"))?;
            let root = d
                .fixtures
                .set_code(addr, bytes.into())
                .map_err(RpcError::invalid_params)?;
            Ok(json!(format!("{root:#x}")))
        });
    };
    add_code("anvil_setCode");
    add_code("hardhat_setCode");
    let mut add_storage = |name: &'static str| {
        let d = dev.clone();
        reg.add(name, Cost::C1, move |_, p| {
            let addr = p.address(0)?;
            let slot = p.hash(1)?;
            let val = p.hash(2)?;
            let root = d
                .fixtures
                .set_storage(addr, slot, alloy_primitives::U256::from_be_bytes(val.0))
                .map_err(RpcError::invalid_params)?;
            Ok(json!(format!("{root:#x}")))
        });
    };
    add_storage("anvil_setStorageAt");
    add_storage("hardhat_setStorageAt");
    let mut add_imp = |name: &'static str| {
        let d = dev.clone();
        reg.add(name, Cost::C1, move |_, p| {
            let addr = p.address(0)?;
            d.impersonate
                .start(addr)
                .map_err(RpcError::invalid_params)?;
            Ok(json!(true))
        });
    };
    add_imp("anvil_impersonateAccount");
    add_imp("hardhat_impersonateAccount");
    let mut add_stop = |name: &'static str| {
        let d = dev.clone();
        reg.add(name, Cost::C1, move |_, p| {
            let addr = p.address(0)?;
            Ok(json!(d.impersonate.stop(addr)))
        });
    };
    add_stop("anvil_stopImpersonatingAccount");
    add_stop("hardhat_stopImpersonatingAccount");
    let d = dev.clone();
    reg.add("eth_sendTransaction", Cost::C1, move |c, p| {
        send_transaction(&d, c, p)
    });
    let d = dev.clone();
    reg.add("evm_mine", Cost::C3, move |c, p| {
        mine(&d, c, count(p.opt(0))?)?;
        Ok(json!("0x0"))
    });
    crate::devctl_compat::register(reg, dev);
    crate::devctl_state::register(reg, dev);
    crate::devctl_anvil::register(reg, dev);
}

/// Seals `n` blocks and waits for them (`evm_mine`, `anvil_mine`, `hardhat_mine`).
pub(crate) fn mine(d: &DevControl, c: &xone_rpc::server::Ctx, n: u64) -> Result<(), RpcError> {
    let target = d.request(n);
    // a block per dev period, with room for a slow seal
    let end = Instant::now() + Duration::from_secs(30 + 3 * n);
    while d.sealed() < target {
        if c.cancel.load(Ordering::Relaxed) || Instant::now() >= end {
            return Err(RpcError::internal(format!(
                "{} of {n} block(s) made before the deadline; the rest stay queued",
                n.saturating_sub(target.saturating_sub(d.sealed()))
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// The pending fixtures (#2257) become the patch of the block `number` on `parent` that the
/// producer is building; `xone_executor::dev_patch` applies it before the block's first
/// transaction when it is built, imported and executed again.
pub(crate) fn arm_fixtures(d: &DevControl, number: u64, parent: alloy_primitives::B256) {
    use xone_executor::dev_patch::{install, PatchAccount};
    let fx = d.fixtures.drain();
    if fx.is_empty() {
        return;
    }
    let patch = fx
        .into_iter()
        .map(|(a, f)| {
            (
                a,
                PatchAccount {
                    balance: f.balance,
                    nonce: f.nonce,
                    code: f.code,
                    storage: f.storage,
                    add: f.add,
                },
            )
        })
        .collect();
    install(number, parent, patch);
}

const PATCH_FILE: &str = "dev_patches.json";

fn patch_json(p: &xone_executor::dev_patch::DevPatch) -> Value {
    let accounts: serde_json::Map<String, Value> = p
        .iter()
        .map(|(a, x)| {
            let storage: serde_json::Map<String, Value> = x
                .storage
                .iter()
                .map(|(k, v)| (format!("{k:#x}"), json!(format!("{v:#x}"))))
                .collect();
            (
                format!("{a:#x}"),
                json!({
                    "balance": x.balance.as_ref().map(|b| format!("0x{}", alloy_primitives::hex::encode(b.to_be_bytes()))),
                    "add": x.add.map(|v| format!("{v:#x}")),
                    "nonce": x.nonce,
                    "code": x.code.as_ref().map(|c| format!("0x{}", alloy_primitives::hex::encode(c))),
                    "storage": storage,
                }),
            )
        })
        .collect();
    Value::Object(accounts)
}

fn patch_of(v: &Value) -> Option<xone_executor::dev_patch::DevPatch> {
    use xone_executor::dev_patch::PatchAccount;
    let hexb = |s: &str| alloy_primitives::hex::decode(s.trim_start_matches("0x")).ok();
    v.as_object()?
        .iter()
        .map(|(a, x)| {
            let addr: alloy_primitives::Address = a.parse().ok()?;
            let u = |k: &str| {
                x.get(k)
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<alloy_primitives::U256>().ok())
            };
            let storage = x
                .get("storage")
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| Some((k.parse().ok()?, v.as_str()?.parse().ok()?)))
                        .collect()
                })
                .unwrap_or_else(std::collections::BTreeMap::new);
            Some((
                addr,
                PatchAccount {
                    balance: x
                        .get("balance")
                        .and_then(Value::as_str)
                        .and_then(hexb)
                        .map(|b| xone_primitives::WideBalance::from_be_bytes(&b)),
                    add: u("add"),
                    nonce: x.get("nonce").and_then(Value::as_u64),
                    code: x
                        .get("code")
                        .and_then(Value::as_str)
                        .and_then(hexb)
                        .map(Into::into),
                    storage,
                },
            ))
        })
        .collect()
}

/// Write every installed patch to `dir` (the producer's directory), so a `--dev.seed` resume
/// executes the patched blocks the same way (#2257). One small file, written whole.
pub(crate) fn save_patches(dir: &std::path::Path) -> Result<(), String> {
    let list: Vec<Value> = xone_executor::dev_patch::all()
        .iter()
        .map(|((n, parent), p)| json!({"number": n, "parent": format!("{parent:#x}"), "accounts": patch_json(p)}))
        .collect();
    let tmp = dir.join(format!("{PATCH_FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec(&list).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join(PATCH_FILE)).map_err(|e| e.to_string())?;
    let senders: serde_json::Map<String, Value> = xone_executor::dev_patch::senders()
        .iter()
        .map(|(h, a)| (format!("{h:#x}"), json!(format!("{a:#x}"))))
        .collect();
    let tmp = dir.join(format!("{SENDER_FILE}.tmp"));
    std::fs::write(&tmp, Value::Object(senders).to_string()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join(SENDER_FILE)).map_err(|e| e.to_string())
}

const SENDER_FILE: &str = "dev_senders.json";

/// Record the impersonated senders (#2270) a resumed dev chain was made with.
fn load_senders(dir: &std::path::Path) -> Result<(), String> {
    let Ok(raw) = std::fs::read(dir.join(SENDER_FILE)) else {
        return Ok(());
    };
    let m: serde_json::Map<String, Value> =
        serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    for (h, a) in &m {
        let (Ok(h), Some(Ok(a))) = (
            h.parse::<alloy_primitives::B256>(),
            a.as_str().map(str::parse::<alloy_primitives::Address>),
        ) else {
            return Err(format!("{SENDER_FILE}: a malformed entry"));
        };
        xone_executor::dev_patch::impersonate(h, a);
    }
    Ok(())
}

/// Install the patches a resumed dev chain was made with.
pub(crate) fn load_patches(dir: &std::path::Path) -> Result<usize, String> {
    load_senders(dir)?;
    let Ok(raw) = std::fs::read(dir.join(PATCH_FILE)) else {
        return Ok(0);
    };
    let list: Vec<Value> = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let mut n = 0;
    for e in &list {
        let (Some(number), Some(parent), Some(p)) = (
            e.get("number").and_then(Value::as_u64),
            e.get("parent")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<alloy_primitives::B256>().ok()),
            e.get("accounts").and_then(patch_of),
        ) else {
            return Err(format!("{PATCH_FILE}: a malformed entry"));
        };
        xone_executor::dev_patch::install(number, parent, p);
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_and_counts() {
        let d = DevControl::default();
        assert!(d.may_build());
        d.set_automine(false);
        assert!(!d.may_build());
        assert_eq!(d.request(2), 2);
        assert!(d.may_build());
        d.produced();
        assert!(d.may_build());
        d.produced();
        assert!(!d.may_build());
        assert_eq!((d.sealed(), d.pending()), (2, 0));
        // a block sealed with automine on and nothing asked keeps pending at zero
        d.set_automine(true);
        d.produced();
        assert_eq!((d.sealed(), d.pending()), (3, 0));
        assert_eq!(d.request(1), 4);
    }

    #[test]
    fn clock_offset_and_next_timestamp() {
        let d = DevControl::default();
        assert_eq!(d.clock(100), 100);
        assert_eq!(d.increase_time(50), 50);
        assert_eq!(d.clock(100), 150);
        d.set_min_gap(2);
        assert!(d.set_next_timestamp(1001, 1000).is_err());
        assert!(d.set_next_timestamp(2000, 1000).is_ok());
        assert_eq!(d.clock(100), 2000);
        d.produced_at(2000, 110);
        assert_eq!(d.next_timestamp(), None);
        assert_eq!(d.offset(), 1890);
        assert_eq!(d.clock(111), 2001);
    }

    #[test]
    fn snapshots_are_used_up_with_later_ones() {
        let d = DevControl::default();
        let (a, b, c) = (
            d.snapshot((1, B256::repeat_byte(1))),
            d.snapshot((2, B256::repeat_byte(2))),
            d.snapshot((3, B256::repeat_byte(3))),
        );
        assert_eq!((a, b, c), (1, 2, 3));
        assert_eq!(d.take_snapshot(b), Some((2, B256::repeat_byte(2))));
        assert_eq!(d.take_snapshot(c), None);
        assert_eq!(d.take_snapshot(b), None);
        assert_eq!(d.take_snapshot(a), Some((1, B256::repeat_byte(1))));
        assert_eq!(d.snapshot((1, B256::ZERO)), 4);
    }

    #[test]
    fn a_rewind_nobody_takes_is_withdrawn() {
        let d = DevControl::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let r = d.rewind_to((0, B256::ZERO), Duration::from_millis(50), &stop);
        assert!(r.is_err());
        assert_eq!(d.take_rewind(), None);
        let d = Arc::new(d);
        let p = d.clone();
        let t = std::thread::spawn(move || loop {
            if let Some(h) = p.take_rewind() {
                p.rewound(if h.0 == 7 { Ok(()) } else { Err("no".into()) });
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        });
        assert_eq!(
            d.rewind_to((7, B256::ZERO), Duration::from_secs(5), &stop),
            Ok(())
        );
        t.join().unwrap();
    }

    #[test]
    fn counts_are_bounded() {
        assert_eq!(count(None).ok(), Some(1));
        assert_eq!(count(Some(&json!("0x3"))).ok(), Some(3));
        assert!(count(Some(&json!(0))).is_err());
        assert!(count(Some(&json!(MAX_MINE + 1))).is_err());
        assert!(count(Some(&json!(true))).is_err());
    }
}
