//! Read-only pending execution view: the canonical head plus executable pool
//! transactions, with no seal and no write to the store.

use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{b256, Address, Bytes, B256, U256};
use xone_builder::producer::build::{assemble, select, Commit, Params, EMPTY_UNCLE_HASH};
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome};
use xone_primitives::{BlockNonce, Header};
use xone_rpc::{
    api::{BlockView, CallOutput, CallRequest},
    exec,
    types::RpcError,
};
use xone_state::{OverlayRead, StateRead};
use xone_sync::{bootstrap::retention::Class, chain::ChainRead};

use crate::config::PendingBlock;

/// `Keccak256(RLP(""))`: the root of an empty trie.
const EMPTY_ROOT_HASH: B256 =
    b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");

use super::{
    core::{Core, Dyn},
    hist::HistEnv,
    pool::PoolShared,
    producer::max_sign_txs,
    to_wire,
};

/// How long a built pending view is reused: the header time is the clock, so it moves each second.
const TTL: Duration = Duration::from_secs(1);

type View = Arc<(BlockView, Option<BlockOutcome>)>;
type Slot = Option<((B256, u64), Instant, View)>;

/// The last pending view with what it was built for: the head hash, the pool admission
/// generation and the build time. A new head, a new admission or an age past [`TTL`] rebuilds it.
#[derive(Default)]
pub struct PendingCache(Mutex<Slot>, AtomicU8);

impl PendingCache {
    /// `--rpc.pending-block`; set once at start, `full` until then.
    pub fn set_mode(&self, m: PendingBlock) {
        self.1.store(m as u8, Ordering::Relaxed);
    }

    pub(crate) fn mode(&self) -> PendingBlock {
        match self.1.load(Ordering::Relaxed) {
            1 => PendingBlock::Empty,
            2 => PendingBlock::None,
            _ => PendingBlock::Full,
        }
    }

    /// The stored view for `key` if it is younger than [`TTL`] at `now`, else `build()`'s, which
    /// is stored. An error is returned and not stored.
    fn get_or_build(
        &self,
        key: (B256, u64),
        now: Instant,
        build: impl FnOnce() -> Result<(BlockView, Option<BlockOutcome>), RpcError>,
    ) -> Result<View, RpcError> {
        let hit = |c: &Slot| match c {
            Some((k, at, v)) if *k == key && now.saturating_duration_since(*at) < TTL => {
                Some(v.clone())
            }
            _ => None,
        };
        if let Some(v) = hit(&self.0.lock().unwrap_or_else(|p| p.into_inner())) {
            return Ok(v);
        }
        // no lock across the build: two racing requests may both build, and the later one wins
        let v = Arc::new(build()?);
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = Some((key, now, v.clone()));
        Ok(v)
    }
}

/// [`snapshot`] through the pool's [`PendingCache`]. The cancel check stays outside it.
fn cached(core: &Core, pool: &PoolShared, cancel: &AtomicBool) -> Result<View, RpcError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(RpcError::server("request cancelled"));
    }
    let key = (core.head().1, pool.generation());
    pool.pending
        .get_or_build(key, Instant::now(), || snapshot(core, pool, cancel))
}

/// The base fee of the block after `parent`, as the producer sets it (geth `CalcBaseFee`): under
/// Ethereum rules the EIP-1559 step from the parent, on XDC the fixed tier of the child's number
/// (XDPoSChain `params.XDCBaseFeeForBlock`, none before `Eip1559Block`).
fn next_base_fee(spec: &xone_chainspec::ChainSpec, parent: &Header) -> Option<U256> {
    if spec.ethereum_rules {
        let fee = u64::try_from(parent.base_fee?).unwrap_or(u64::MAX);
        return Some(U256::from(xone_evm::basefee::eip1559_next_base_fee(
            fee,
            parent.gas_used,
            parent.gas_limit,
        )));
    }
    xone_evm::basefee::base_fee_for_block(spec, parent.number.saturating_add(1)).map(U256::from)
}

/// The pending body's withdrawals: none under XDC rules (the XDC header has no withdrawals field),
/// else an empty list from Shanghai on, to match the `withdrawals_hash` the header keeps.
pub(super) fn pending_withdrawals(
    spec: &xone_chainspec::ChainSpec,
    number: u64,
    time: u64,
) -> Option<Vec<Bytes>> {
    (spec.ethereum_rules && (spec.is_shanghai_at(number, time) || spec.amsterdam.is_active(number)))
        .then(Vec::new)
}

/// Builds the unsealed pending block and, when execution succeeds, the state diff of that body.
pub fn snapshot(
    core: &Core,
    pool: &PoolShared,
    cancel: &AtomicBool,
) -> Result<(BlockView, Option<BlockOutcome>), RpcError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(RpcError::server("request cancelled"));
    }
    core.held()
        .map_or(Ok(()), |h| h.is_within(Class::State, core.head().0))?;
    let (number, parent_hash) = core.head();
    let parent = core
        .hist
        .read()
        .header_by_hash(parent_hash)
        .map(|h| h.into_owned())
        .ok_or_else(|| RpcError::server("header not found"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(parent.timestamp);
    let mode = pool.pending.mode();
    let mut header = parent.clone();
    header.parent_hash = parent_hash;
    header.number = number.saturating_add(1);
    header.timestamp = now.max(parent.timestamp.saturating_add(1));
    header.gas_used = 0;
    header.nonce = BlockNonce::default();
    header.mix_digest = B256::ZERO;
    header.validator = Bytes::new();
    header.extra_data = Bytes::new();
    header.bloom = Default::default();
    header.base_fee = next_base_fee(&core.spec, &parent);

    if mode == PendingBlock::None {
        header = parent.clone();
    } else if mode == PendingBlock::Empty {
        // no body: the roots must be the empty ones, not the head's
        header.tx_root = EMPTY_ROOT_HASH;
        header.receipt_root = EMPTY_ROOT_HASH;
        header.uncle_hash = EMPTY_UNCLE_HASH;
    }
    let base_fee = header.base_fee.and_then(|b| u128::try_from(b).ok());
    let (cands, raws) = if mode == PendingBlock::Full {
        pool.pending_raws(base_fee.unwrap_or(0), false)
    } else {
        Default::default()
    };
    let params = Params {
        number: header.number,
        gas_limit: header.gas_limit,
        soft_gas_cap: 0,
        base_fee,
        max_sign_txs: max_sign_txs(&core.spec),
        fifo: false,
        priority: pool.priority_senders(),
    };
    let mut refused: HashSet<(Address, u64)> = HashSet::new();
    let mut body = Body {
        transactions: Vec::new(),
        uncles: vec![],
        withdrawals: pending_withdrawals(&core.spec, header.number, header.timestamp),
    };
    let mut outcome = None;
    let author = header.coinbase;
    // `empty` and `none` run nothing; `none` is only the head's own header for the state reads
    for _ in 0..(if mode == PendingBlock::Full { 8 } else { 0 }) {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let mut pending = cands.clone();
        for (a, list) in pending.iter_mut() {
            if let Some(n) = refused.iter().filter(|r| r.0 == *a).map(|r| r.1).min() {
                list.retain(|c| c.tx.tx.nonce < n);
            }
        }
        let txs = select(pending, &params, |t| Commit::Used(t.tx.gas));
        body.transactions = txs
            .iter()
            .filter_map(|t| raws.get(&t.hash).cloned())
            .collect();
        match execute_on(core, &parent, &header, author, &body)? {
            Ok(o) => {
                outcome = Some(o);
                break;
            }
            Err(
                xone_executor::ExecError::Tx { index, .. }
                | xone_executor::ExecError::Execution { index, .. }
                | xone_executor::ExecError::GasLimitReached { index }
                | xone_executor::ExecError::Special { index, .. },
            ) if index < txs.len() => {
                refused.insert((txs[index].from(), txs[index].tx.nonce));
            }
            Err(_) => break,
        }
    }
    if let Some(o) = outcome.as_ref() {
        let roots = xone_builder::producer::build::Roots::from(o);
        header = assemble(header, &roots);
    }
    let hash = header.hash();
    let raw = alloy_rlp::encode(xone_net::eth::Block {
        header: header.clone(),
        transactions: body.transactions.iter().map(to_wire).collect(),
        uncles: body.uncles.clone(),
        withdrawals: body
            .withdrawals
            .as_ref()
            .map(|w| w.iter().cloned().map(xone_net::eth::Raw).collect()),
    });
    let view = BlockView {
        hash,
        header,
        txs: body.transactions,
        uncles: body.uncles,
        raw: Bytes::from(raw),
        td: None,
        withdrawals: body.withdrawals,
    };
    Ok((view, outcome))
}

pub(super) fn execute_on(
    core: &Core,
    parent: &Header,
    header: &Header,
    author: Address,
    body: &Body,
) -> Result<Result<BlockOutcome, xone_executor::ExecError>, RpcError> {
    // On memory state the block runs on an owned view: no store lock and no `History.inner` guard
    // is held across the execution, so a pending block does not delay a block import.
    let env = HistEnv::new(&core.hist);
    if let Some(view) = core.owned_state(parent.hash()) {
        return Ok(execute_unsealed(
            &core.spec,
            &Dyn(&view),
            header,
            author,
            body,
            parent,
            &env,
        ));
    }
    // Disk state and `--dev.fork`: the store read lock is held across the run (the order of
    // `RpcState::with_block`: the store, then `History.inner` per lookup).
    let mut out = None;
    core.chain
        .reader()
        .with_state(parent.hash(), &mut |s| {
            out = Some(execute_unsealed(
                &core.spec,
                &Dyn(s),
                header,
                author,
                body,
                parent,
                &env,
            ));
        })
        .map_err(|e| RpcError::server(e.to_string()))?;
    out.ok_or_else(|| RpcError::server("no head state"))
}

pub fn pending_block(core: &Core, pool: &PoolShared) -> Result<Option<BlockView>, RpcError> {
    if pool.pending.mode() == PendingBlock::None {
        return Ok(None);
    }
    cached(core, pool, &AtomicBool::new(false)).map(|v| Some(v.0.clone()))
}

/// Runs `f` on the pending state: the head state with the pending block's diff over it.
///
/// Like `RpcState::with_block`, on memory state `f` runs on an owned view of the head
/// ([`Core::owned_state`]) taken under the store read lock and released before `f`; on disk state
/// and under `--dev.fork` it runs under the store read lock. Either way no `History.inner` guard is
/// held across `f`: [`HistEnv`] takes it for each lookup only.
pub fn with_pending<R>(
    core: &Core,
    pool: &PoolShared,
    cancel: &AtomicBool,
    f: impl FnOnce(&Dyn<'_>, &Header, &HistEnv<'_>) -> R,
) -> Result<R, RpcError> {
    let cached = cached(core, pool, cancel)?;
    let (view, outcome) = (&cached.0, &cached.1);
    let parent = core.head().1;
    let env = HistEnv::new(&core.hist);
    let mut f = Some(f);
    let mut run = |base: &dyn StateRead| -> Option<R> {
        let f = f.take()?;
        Some(match outcome.as_ref() {
            Some(o) => {
                let ov = OverlayRead {
                    base: &Dyn(base),
                    diffs: vec![o.diff.clone()],
                };
                f(&Dyn(&ov), &view.header, &env)
            }
            None => f(&Dyn(base), &view.header, &env),
        })
    };
    if let Some(owned) = core.owned_state(parent) {
        return run(&owned).ok_or_else(|| RpcError::internal("pending state not read"));
    }
    let mut out = None;
    core.chain
        .reader()
        .with_state(parent, &mut |s| {
            out = run(s);
        })
        .map_err(|e| RpcError::server(e.to_string()))?;
    out.ok_or_else(|| RpcError::internal("pending state not read"))
}

pub fn call(
    core: &Core,
    pool: &PoolShared,
    req: &CallRequest,
    cancel: &AtomicBool,
) -> Result<CallOutput, RpcError> {
    let spec = &core.spec;
    with_pending(core, pool, cancel, |view, header, hist| {
        exec::call(spec, view, header, hist, req, cancel)
    })?
}

pub fn estimate_gas(
    core: &Core,
    pool: &PoolShared,
    req: &CallRequest,
    gas_cap: u64,
    cancel: &AtomicBool,
) -> Result<u64, RpcError> {
    let spec = &core.spec;
    with_pending(core, pool, cancel, |view, header, hist| {
        exec::estimate_gas(spec, view, header, hist, req, gas_cap, cancel)
    })?
}

pub fn create_access_list(
    core: &Core,
    pool: &PoolShared,
    req: &CallRequest,
    cancel: &AtomicBool,
) -> Result<xone_rpc::api::AccessListOut, RpcError> {
    let spec = &core.spec;
    with_pending(core, pool, cancel, |view, header, hist| {
        exec::create_access_list(spec, view, header, hist, req, cancel)
    })?
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use xone_chainspec::{ForkBlock, Network};

    use super::*;

    fn view() -> (BlockView, Option<BlockOutcome>) {
        let b = BlockView {
            hash: B256::ZERO,
            header: Header::default(),
            txs: vec![],
            uncles: vec![],
            raw: Bytes::new(),
            td: None,
            withdrawals: None,
        };
        (b, None)
    }

    #[test]
    fn xdc_pending_fee_is_the_tier_of_the_next_block() {
        let mut spec = Network::Apothem.spec();
        spec.eip1559 = ForkBlock::At(100);
        spec.gas2500x = ForkBlock::At(200);
        let at = |n: u64| Header {
            number: n,
            base_fee: Some(U256::from(7)),
            ..Header::default()
        };
        // the parent still has no fee below the fork; the pending block is the first with one
        assert_eq!(next_base_fee(&spec, &at(98)), None);
        assert_eq!(
            next_base_fee(&spec, &at(99)),
            Some(U256::from(xone_evm::basefee::XDC_BASE_FEE))
        );
        // the tier changes with the pending block, not with the parent
        assert_eq!(
            next_base_fee(&spec, &at(198)),
            Some(U256::from(xone_evm::basefee::XDC_BASE_FEE))
        );
        assert_eq!(
            next_base_fee(&spec, &at(199)),
            Some(U256::from(
                xone_evm::basefee::XDC_BASE_FEE * xone_evm::basefee::GAS_2500X_MULTIPLIER
            ))
        );
    }

    #[test]
    fn ethereum_pending_fee_is_the_eip1559_step() {
        let spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        let parent = Header {
            number: 10,
            base_fee: Some(U256::from(1_000_000_000u64)),
            gas_limit: 30_000_000,
            gas_used: 30_000_000,
            ..Header::default()
        };
        // a full block raises the fee by 1/8
        assert_eq!(
            next_base_fee(&spec, &parent),
            Some(U256::from(1_125_000_000u64))
        );
        let empty = Header {
            gas_used: 0,
            ..parent
        };
        assert_eq!(
            next_base_fee(&spec, &empty),
            Some(U256::from(875_000_000u64))
        );
    }

    #[test]
    fn the_cache_builds_once_per_key_and_ttl() {
        let cache = PendingCache::default();
        let builds = Cell::new(0);
        let build = || {
            builds.set(builds.get() + 1);
            Ok(view())
        };
        let (k, t0) = ((B256::repeat_byte(1), 5), Instant::now());
        cache.get_or_build(k, t0, build).unwrap();
        cache.get_or_build(k, t0 + TTL / 2, build).unwrap();
        assert_eq!(builds.get(), 1);
        // a new admission, a new head, then the TTL
        cache.get_or_build((k.0, 6), t0, build).unwrap();
        assert_eq!(builds.get(), 2);
        cache
            .get_or_build((B256::repeat_byte(2), 6), t0, build)
            .unwrap();
        assert_eq!(builds.get(), 3);
        cache
            .get_or_build((B256::repeat_byte(2), 6), t0 + TTL, build)
            .unwrap();
        assert_eq!(builds.get(), 4);
    }

    #[test]
    fn an_error_is_not_stored() {
        let cache = PendingCache::default();
        let (k, t0) = ((B256::ZERO, 0), Instant::now());
        let err = cache.get_or_build(k, t0, || Err(RpcError::server("request cancelled")));
        assert!(err.is_err());
        let builds = Cell::new(0);
        cache
            .get_or_build(k, t0, || {
                builds.set(1);
                Ok(view())
            })
            .unwrap();
        assert_eq!(builds.get(), 1);
    }
}
