//! Pool admission of the PQ transaction type `0x50`, devnet only: the decode, the fork
//! gate and the checks run in a `pq-devnet` build, from the next block's `pqTxBlock`. Without the
//! feature the decoder refuses the type, as before.
//!
//! The checks run cheapest first (F13), so a transaction that fails a cheap rule never costs a
//! PQ verify:
//! 1. size, strict RLP decode, chain id and a stateless gas floor ([`decode`]), then the
//!    secp256k1 recovery of the sender;
//! 2. the fork gate, the route and the intrinsic gas with the stateless part of `pq_gas`
//!    ([`basics_gas`], from [`super::validate::basics`]);
//! 3. nonce, balance and the other state rules ([`super::validate::with_state`]), then the
//!    registry: the mode transition and the exact `pq_gas`, and a replacement's price bump
//!    ([`with_state`]);
//! 4. last, the PQ verify, under the origin's [`VerifyBudget`] and the shared global bucket.
//!    The verify can run outside the pool lock: [`Pool::pq_prepare`] runs steps 1 to 3 and the
//!    budget under the lock and hands back a [`PqTicket`], the caller verifies it with no lock
//!    held ([`PqTicket::verify`]), and [`Pool::pq_record`] takes the verdict back under the lock.
//!    Admission then re-reads the registry words the verdict was made against and uses the verdict
//!    only if they are unchanged; otherwise it verifies in place, as a caller with no ticket does.
//!    A signature that already verified for this hash and these registry words is not verified
//!    again ([`VerifiedCache`]).
//!
//! A masternode is treated like any account: its registration is taken, and once it is
//! registered its 0x89 sign transactions are admitted while it is a `0x88` candidate, both the
//! classical ones (F4, [`xone_executor::hybrid::refuses_classical`]) and a mode 1 `0x50`
//! ([`xone_executor::hybrid::refuses_pq_route`]), as the block takes them. A `0x50` sign
//! transaction is priced like a classical one (zero tip, no fee floor, the fast path) and still
//! needs a gas limit that covers its intrinsic gas with `pq_gas`; the block charges it nothing.

use super::{Error, Pool, PoolTx};
use alloy_primitives::{Address, B256, U256};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use xone_evm::spec::XdcRules;
use xone_primitives::pq_tx::PqTx;
use xone_state::StateRead;

/// ML-DSA-65 verifies an origin may fail before the pool refuses its next `0x50` without one.
/// Heavier schemes spend more than one token ([`verify_cost`]).
pub const VERIFY_BURST: u64 = 32;
/// Failed verifies an origin earns back per second, in tokens.
pub const VERIFY_REFILL_PER_SEC: u64 = 8;
/// Origins the budget tracks; past it the fullest is forgotten (it starts full again).
///
/// Peers in one IPv4 prefix of 24 bits, or one IPv6 prefix of 48 bits, share an origin
/// ([`Origin::subnet`]). Peers behind that prefix, including peers that share a proxy, therefore
/// share the burst. A refusal waits for this refill; the peer is not removed. An IPv6 allocation
/// wider than 48 bits can move to a fresh prefix, and a peer with no address used to get a fresh
/// burst per node key. Both are capped by [`VERIFY_GLOBAL_BURST`], and a missing address is
/// [`Origin::Unknown`] rather than a new key.
pub const VERIFY_ORIGINS: usize = 1024;
/// Tokens every external origin shares. Four origin bursts, so the number of prefixes does not
/// multiply the verify rate.
pub const VERIFY_GLOBAL_BURST: u64 = VERIFY_BURST * 4;
/// Tokens the global bucket earns back per second. A full bucket refills in the same time as one
/// origin burst.
pub const VERIFY_GLOBAL_REFILL_PER_SEC: u64 = VERIFY_REFILL_PER_SEC * 4;
/// Verified `(hash, registry stamp)` entries kept so a resubmit does not verify again.
pub const VERIFY_CACHE: usize = 1024;
/// Tokens one SLH-DSA-SHA2-128s verify spends. The paired medians on one host are 104_552 ns for
/// that verify and 19_126 ns for ML-DSA-65; 104_552 / 19_126 rounds up to 6
/// (`docs/pq/precompile-lab.md` section 9).
pub const SLH_SHA2_128S_COST: u64 = 6;

/// Who handed the pool a transaction. Every origin but [`Origin::Internal`] has a verify budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Origin {
    /// A submission to this node over RPC. All of them share one budget.
    #[default]
    Local,
    /// This node's own journal, backup and reinjection: transactions it took before, with no
    /// budget. It does not draw on the global bucket either.
    Internal,
    /// A peer by a key the node derives from the peer id. Pool callers that already know the peer
    /// may still pass this. A peer whose address is missing does not: those share [`Origin::Unknown`].
    Peer(u64),
    /// The peers behind one network prefix ([`Origin::subnet`]); a reconnect under a new peer id
    /// keeps the same budget.
    Subnet(u64),
    /// Every peer whose address is not known. One bucket, not one per node key.
    Unknown,
}

impl Origin {
    /// The origin of every peer in `ip`'s IPv4 prefix of 24 bits or IPv6 prefix of 48 bits (an
    /// IPv4-mapped IPv6 address counts as the IPv4 one). Peers that share a prefix or a proxy share
    /// this budget. A refusal waits for a refill; it does not remove the peer.
    pub fn subnet(ip: IpAddr) -> Self {
        let key = match ip.to_canonical() {
            IpAddr::V4(a) => {
                let o = a.octets();
                (4u64 << 56) | (u64::from(o[0]) << 16) | (u64::from(o[1]) << 8) | u64::from(o[2])
            }
            IpAddr::V6(a) => {
                let o = a.octets();
                let prefix = o[..6].iter().fold(0u64, |w, b| (w << 8) | u64::from(*b));
                (6u64 << 56) | prefix
            }
        };
        Self::Subnet(key)
    }
}

/// A token bucket of PQ verifies per [`Origin`], plus one bucket every external origin also draws
/// on. A verify spends [`verify_cost`] tokens, taken when its ticket is handed out
/// ([`Pool::pq_prepare`], under the pool lock, so concurrent callers cannot all take the last ones)
/// and given back when the signatures are valid and the transaction is admitted
/// ([`Pool::pq_record`]). An origin that relays admitted `0x50` transactions is not slowed. An
/// origin that sends bad signatures, or signatures that verify and are then refused, runs out after
/// [`VERIFY_BURST`] tokens and then gets [`VERIFY_REFILL_PER_SEC`]. The global bucket
/// ([`VERIFY_GLOBAL_BURST`]) bounds the same spend across every origin. Classical transactions are
/// not charged. [`Origin::Internal`] draws on neither bucket.
#[derive(Debug, Clone, Default)]
pub struct VerifyBudget {
    /// Tokens left and the second they were counted at, per origin.
    left: BTreeMap<Origin, (u64, u64)>,
    /// Tokens left in the shared bucket, and the second they were counted at. `None` is a full bucket.
    global: Option<(u64, u64)>,
}

impl VerifyBudget {
    fn refilled(&self, o: Origin, now: u64) -> u64 {
        self.left.get(&o).map_or(VERIFY_BURST, |&(n, at)| {
            n.saturating_add(now.saturating_sub(at).saturating_mul(VERIFY_REFILL_PER_SEC))
                .min(VERIFY_BURST)
        })
    }

    fn global_refilled(&self, now: u64) -> u64 {
        self.global.map_or(VERIFY_GLOBAL_BURST, |(n, at)| {
            n.saturating_add(
                now.saturating_sub(at)
                    .saturating_mul(VERIFY_GLOBAL_REFILL_PER_SEC),
            )
            .min(VERIFY_GLOBAL_BURST)
        })
    }

    /// Whether `o` can spend `cost` tokens at `now`. [`Origin::Internal`] always can.
    pub fn allows(&self, o: Origin, now: u64, cost: u64) -> bool {
        o == Origin::Internal
            || cost == 0
            || (self.refilled(o, now) >= cost && self.global_refilled(now) >= cost)
    }

    /// A verify of `o` that was not reserved, or a reserved verify that was refunded and then
    /// refused, spends `cost` at `now`. [`Origin::Internal`] spends nothing.
    pub fn failed(&mut self, o: Origin, now: u64, cost: u64) {
        if o == Origin::Internal || cost == 0 {
            return;
        }
        let n = self.refilled(o, now).saturating_sub(cost);
        self.store(o, n, now);
        let g = self.global_refilled(now).saturating_sub(cost);
        self.store_global(g, now);
    }

    /// Takes `cost` tokens of `o` and of the global bucket at `now`. False when either is short,
    /// and then neither bucket changes. [`Origin::Internal`] always may and spends nothing.
    pub fn reserve(&mut self, o: Origin, now: u64, cost: u64) -> bool {
        if o == Origin::Internal || cost == 0 {
            return true;
        }
        let n = self.refilled(o, now);
        let g = self.global_refilled(now);
        if n < cost || g < cost {
            return false;
        }
        self.store(o, n - cost, now);
        self.store_global(g - cost, now);
        true
    }

    /// Gives back the `cost` tokens [`VerifyBudget::reserve`] took. Neither bucket grows past its burst.
    pub fn refund(&mut self, o: Origin, now: u64, cost: u64) {
        if o == Origin::Internal || cost == 0 {
            return;
        }
        let n = self.refilled(o, now).saturating_add(cost).min(VERIFY_BURST);
        if n >= VERIFY_BURST {
            // a full bucket is what an origin the map does not know starts with
            self.left.remove(&o);
        } else {
            self.store(o, n, now);
        }
        let g = self
            .global_refilled(now)
            .saturating_add(cost)
            .min(VERIFY_GLOBAL_BURST);
        self.store_global(g, now);
    }

    fn store(&mut self, o: Origin, n: u64, now: u64) {
        if !self.left.contains_key(&o) && self.left.len() >= VERIFY_ORIGINS {
            if let Some(k) = self
                .left
                .iter()
                .max_by_key(|(_, &(n, _))| n)
                .map(|(k, _)| *k)
            {
                self.left.remove(&k);
            }
        }
        self.left.insert(o, (n, now));
    }

    fn store_global(&mut self, n: u64, now: u64) {
        if n >= VERIFY_GLOBAL_BURST {
            self.global = None;
        } else {
            self.global = Some((n, now));
        }
    }

    /// Tokens `o` has at `now`.
    pub fn left(&self, o: Origin, now: u64) -> u64 {
        self.refilled(o, now)
    }

    /// Tokens the shared bucket has at `now`.
    pub fn global_left(&self, now: u64) -> u64 {
        self.global_refilled(now)
    }
}

/// Tokens one verify of `alg` spends. ML-DSA-65 is 1. SLH-DSA-SHA2-128s is [`SLH_SHA2_128S_COST`].
/// Any other row is its verify base gas divided by ML-DSA-65's 16_000, rounded up. An id with no
/// priced verifier spends a full origin burst, and no scheme spends more than that, so one verify
/// of the heaviest scheme still fits in a full bucket and then empties it.
pub fn verify_cost(alg: u16) -> u64 {
    const UNIT: u64 = 16_000;
    const ML_DSA_65: u16 = 0x0002;
    const SLH_SHA2_128S: u16 = 0x0004;
    let raw = if alg == ML_DSA_65 {
        1
    } else if alg == SLH_SHA2_128S {
        SLH_SHA2_128S_COST
    } else {
        match xone_primitives::pq_scheme::scheme(alg).and_then(|s| s.verify_base_gas) {
            Some(gas) => gas.div_ceil(UNIT).max(1),
            None => VERIFY_BURST,
        }
    };
    raw.clamp(1, VERIFY_BURST)
}

/// Hashes whose signatures verified for a registry stamp. A hit spends no verify and no token.
/// Failures are not stored: a bad signature must not block a later one under the same hash, and a
/// hash already binds the signature bytes.
#[derive(Debug, Clone, Default)]
pub struct VerifiedCache {
    /// `(transaction hash, registry stamp)` and the order it was last used.
    map: BTreeMap<(B256, B256), u64>,
    next: u64,
}

impl VerifiedCache {
    #[cfg_attr(not(feature = "pq-devnet"), allow(dead_code))]
    fn hit(&mut self, hash: B256, stamp: B256) -> bool {
        let Some(seq) = self.map.get_mut(&(hash, stamp)) else {
            return false;
        };
        self.next = self.next.saturating_add(1);
        *seq = self.next;
        true
    }

    fn insert(&mut self, hash: B256, stamp: B256) {
        self.next = self.next.saturating_add(1);
        self.map.insert((hash, stamp), self.next);
        while self.map.len() > VERIFY_CACHE {
            let mut old: Option<(B256, B256)> = None;
            let mut seq = u64::MAX;
            for (k, s) in &self.map {
                if *s <= seq {
                    seq = *s;
                    old = Some(*k);
                }
            }
            let Some(k) = old else { break };
            self.map.remove(&k);
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Counters of the PQ admission path, for the node's metrics and the tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PqStats {
    /// ML-DSA verifies run.
    pub verifies: u64,
    /// Of those, failed.
    pub failed: u64,
    /// `0x50` transactions refused because their origin had no verify left.
    pub budget_refused: u64,
}

/// A `0x50` that passed every admission check but the signatures, taken by [`Pool::pq_prepare`].
/// It holds all a verify needs, so [`PqTicket::verify`] runs with no pool lock.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "pq-devnet"), allow(dead_code))]
pub struct PqTicket {
    hash: B256,
    t: Arc<PqTx>,
    from: Address,
    rules: XdcRules,
    /// The registry words the admission checks read, as they were then.
    words: Vec<(B256, U256)>,
    /// Tokens [`VerifyBudget::reserve`] took for this verify. The refund gives the same number back.
    cost: u64,
}

impl PqTicket {
    /// The hash of the transaction.
    pub fn hash(&self) -> B256 {
        self.hash
    }

    /// The signatures, against the registry words the ticket holds. Touches no pool.
    pub fn verify(&self) -> Result<(), Error> {
        #[cfg(feature = "pq-devnet")]
        {
            devnet::check_signature(&self.t, self.from, &self.rules, |k| {
                self.words
                    .iter()
                    .find(|(w, _)| *w == k)
                    .map_or(U256::ZERO, |(_, v)| *v)
            })
        }
        #[cfg(not(feature = "pq-devnet"))]
        {
            Ok(())
        }
    }
}

/// What a verify outside the pool lock found, kept until admission uses it.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "pq-devnet"), allow(dead_code))]
pub(crate) struct Verdict {
    words: Vec<(B256, U256)>,
    result: Result<(), Error>,
}

impl Pool {
    /// The cheap admission checks of the type `0x50` transactions of `txs` against `state`, and
    /// `origin`'s budget and the global bucket, under the pool lock, without a verify. Returns a
    /// ticket for each one that passed, in order, as many as both buckets can pay for, and takes
    /// the tokens of each ticket now, while the lock is held, so callers that prepare before any of
    /// them records cannot hand out more tickets than there are tokens. A transaction already in
    /// [`VerifiedCache`] gets no ticket and spends nothing. Verify the tickets with no lock held
    /// ([`PqTicket::verify`]), then take the lock and hand them to [`Pool::pq_record`] with the same
    /// `origin`, which gives the tokens back for each one that verified. [`Pool::pq_record_keep`]
    /// does not: a check that admits nothing keeps the charge. A default build has no `0x50` and
    /// returns none.
    pub fn pq_prepare<S: StateRead>(
        &mut self,
        state: &S,
        now: u64,
        txs: &[Arc<PoolTx>],
        origin: Origin,
    ) -> Vec<PqTicket> {
        let mut out: Vec<PqTicket> = Vec::new();
        if !cfg!(feature = "pq-devnet") {
            return out;
        }
        self.now = now;
        // the admission checks read the budget of `self.origin`: it is this call's origin, not
        // the RPC bucket the pool starts with
        let prev = std::mem::replace(&mut self.origin, origin);
        for tx in txs.iter().filter(|t| t.pq.is_some()) {
            if out.iter().any(|t| t.hash == tx.hash) {
                continue;
            }
            self.pq_defer = true;
            self.pq_ticket = None;
            let passed = self.check_decoded(state, tx).is_ok();
            self.pq_defer = false;
            if let Some(ticket) = self.pq_ticket.take() {
                if passed {
                    if !self.pq_budget.reserve(origin, now, ticket.cost) {
                        break;
                    }
                    out.push(ticket);
                }
            }
        }
        self.origin = prev;
        out
    }

    /// Takes the verdicts of tickets from [`Pool::pq_prepare`] back under the lock: counts the
    /// verifies, gives `origin` and the global bucket the tokens of each one that verified (a
    /// failed one keeps the tokens [`Pool::pq_prepare`] took), and keeps the verdict for the
    /// admission of that transaction, which uses it only if the registry is unchanged. A verify
    /// that passes and is then not admitted is charged again by [`Pool::pq_charge_refusal`].
    pub fn pq_record(
        &mut self,
        now: u64,
        origin: Origin,
        done: Vec<(PqTicket, Result<(), Error>)>,
    ) {
        self.record(now, origin, done, true);
    }

    /// [`Pool::pq_record`] for a check that does not admit the transaction. A valid signature keeps
    /// the tokens [`Pool::pq_prepare`] took, so repeating the check spends the budget.
    pub fn pq_record_keep(
        &mut self,
        now: u64,
        origin: Origin,
        done: Vec<(PqTicket, Result<(), Error>)>,
    ) {
        self.record(now, origin, done, false);
    }

    fn record(
        &mut self,
        now: u64,
        origin: Origin,
        done: Vec<(PqTicket, Result<(), Error>)>,
        refund_ok: bool,
    ) {
        for (ticket, result) in done {
            self.pq_stats.verifies += 1;
            if result.is_err() {
                self.pq_stats.failed += 1;
            } else if refund_ok {
                self.pq_budget.refund(origin, now, ticket.cost);
            }
            self.pq_verdicts.insert(
                ticket.hash,
                Verdict {
                    words: ticket.words,
                    result,
                },
            );
        }
    }

    /// The PQ admission counters.
    pub fn pq_stats(&self) -> PqStats {
        self.pq_stats
    }

    /// The verify tokens `o` has now.
    pub fn pq_verify_left(&self, o: Origin) -> u64 {
        self.pq_budget.left(o, self.now)
    }

    /// The tokens in the shared bucket now.
    pub fn pq_global_left(&self) -> u64 {
        self.pq_budget.global_left(self.now)
    }

    /// Entries in the verified-hash cache.
    pub fn pq_verified_cached(&self) -> usize {
        self.pq_cache.len()
    }

    /// The signature of `tx` was accepted and the pool then refused it. Spend the verify again.
    /// A cache hit spends nothing: the resubmit did no verify.
    pub(crate) fn pq_charge_refusal(&mut self, tx: &super::PoolTx) {
        let from_cache = self.pq_from_cache;
        self.pq_from_cache = false;
        self.pq_verified = None;
        if from_cache {
            return;
        }
        let Some(t) = tx.pq.as_deref() else {
            return;
        };
        self.pq_budget
            .failed(self.origin, self.now, verify_cost(t.pq_alg));
    }

    /// `tx` was admitted after a signature the checks accepted. Remember it so the next copy does
    /// not verify.
    pub(crate) fn pq_note_admitted(&mut self, tx: &super::PoolTx) {
        self.pq_from_cache = false;
        let Some((hash, stamp)) = self.pq_verified.take() else {
            return;
        };
        if hash == tx.hash {
            self.pq_cache.insert(hash, stamp);
        }
    }
}

#[cfg(feature = "pq-devnet")]
pub(crate) use devnet::{basics_gas, decode, with_state};

#[cfg(feature = "pq-devnet")]
mod devnet {
    use super::PqTicket;
    use crate::txpool::TX_MAX_SIZE;
    use crate::txpool::{Error, Pool, PoolTx};
    use alloy_primitives::{keccak256, Address, B256, KECCAK256_EMPTY, U256};
    use std::cell::RefCell;
    use std::sync::Arc;
    use xone_evm::route::Route;
    use xone_evm::spec::XdcRules;
    use xone_executor::pq_devnet;
    use xone_primitives::pq_tx::{
        PqTx, PqTxError, MODE_HYBRID, MODE_REGISTER, PQ_REGISTRY_ADDRESS,
    };
    use xone_state::StateRead;

    /// The lowest non-zero calldata price any XDC or Ethereum row has (EIP-2028).
    const MIN_NON_ZERO_CALLDATA_GAS: u64 = 16;

    /// Stateless decode of a type `0x50` consensus encoding `cons`, cheapest check first: size,
    /// strict RLP, chain id, then a gas floor no rule goes under (the PQ bytes at
    /// [`MIN_NON_ZERO_CALLDATA_GAS`] and the verify price), and only then the secp256k1
    /// recovery of the sender.
    pub(crate) fn decode(cons: &[u8], chain_id: u64) -> Result<Arc<PoolTx>, Error> {
        let size = u64::try_from(cons.len()).unwrap_or(u64::MAX);
        if size > TX_MAX_SIZE {
            return Err(Error::Oversized {
                size,
                limit: TX_MAX_SIZE,
            });
        }
        let t = PqTx::decode(cons).map_err(|e| Error::Decode(e.to_string()))?;
        if t.chain_id != chain_id {
            return Err(Error::InvalidSender(format!(
                "invalid chain id for signer: have {} want {chain_id}",
                t.chain_id
            )));
        }
        let floor = gas_floor(&t);
        if t.gas < floor {
            return Err(Error::IntrinsicGas {
                gas: t.gas,
                need: floor,
            });
        }
        let (tx, t) = pq_devnet::decode(cons, chain_id).map_err(|e| match e {
            xone_executor::tx::TxError::Rlp(e) => Error::Decode(e),
            e => Error::InvalidSender(e.to_string()),
        })?;
        Ok(Arc::new(PoolTx {
            hash: keccak256(cons),
            size,
            tx,
            pq: Some(Arc::new(t)),
        }))
    }

    fn gas_floor(t: &PqTx) -> u64 {
        let bytes = u64::try_from(t.auth.len() + t.pq_public_key.len()).unwrap_or(u64::MAX);
        // the placeholder base gas, the lower of the two prices of ML-DSA-87 and ML-DSA-44: the exact
        // price of the next block comes from `basics_gas`
        let verify = xone_evm::precompiles::pq_devnet_verify_gas(
            t.pq_alg,
            t.hybrid_preimage().len() + 20,
            false,
        );
        bytes
            .saturating_mul(MIN_NON_ZERO_CALLDATA_GAS)
            .saturating_add(verify)
    }

    /// [`super::super::validate::basics`] for a `0x50`: the fork gate at the next block and the
    /// route (the EVM, or a mode 1 on the 0x89 sign route; 0x90, the XDCx receivers and any other
    /// 0x89 are refused). Returns the part of `pq_gas` that needs no state, which the caller adds
    /// to the intrinsic gas and the floor.
    pub(crate) fn basics_gas(pool: &Pool, tx: &PoolTx) -> Result<u64, Error> {
        let Some(t) = tx.pq.as_deref() else {
            return Ok(0);
        };
        if !pool.head.next_rules.pq_tx {
            return Err(Error::TypeNotSupported(
                "type 80 rejected, pool not yet at pqTxBlock".into(),
            ));
        }
        let route = xone_evm::route::route(&pool.head.rules, tx.tx.to);
        let sign = route == Route::SignTx && t.mode == MODE_HYBRID;
        if !sign && (tx.is_special() || route != Route::Evm) {
            return Err(Error::PqRoute);
        }
        Ok(pq_devnet::pq_gas(t, &pool.head.next_rules, &[], |_| {
            U256::ZERO
        }))
    }

    /// The registry checks and the PQ verify of a `0x50`, after every other admission rule of
    /// [`super::super::validate::with_state`]. The verify is the last check.
    pub(crate) fn with_state<S: StateRead>(
        pool: &mut Pool,
        state: &S,
        tx: &PoolTx,
    ) -> Result<(), Error> {
        pool.pq_verified = None;
        pool.pq_from_cache = false;
        let Some(t) = tx.pq.as_deref() else {
            return Ok(());
        };
        let from = tx.from();
        // the 0x89 sign route only from a 0x88 candidate, as the block takes it
        let route = xone_evm::route::route(&pool.head.rules, tx.tx.to);
        if xone_executor::hybrid::refuses_pq_route(route, from, state) {
            return Err(Error::PqRoute);
        }
        // The pool reads no code, only the code hash. A registration from an account with code
        // is refused: an EIP-7702 delegation is decision 3c, any other code fails EIP-3607 in
        // the block. A mode 1 transaction does not look at the code (3c is about mode 0 only).
        if t.mode == MODE_REGISTER
            && state
                .account(from)
                .is_some_and(|a| a.code_hash != KECCAK256_EMPTY && !a.code_hash.is_zero())
        {
            return Err(Error::PqTransition("sender has code".into()));
        }
        let rules = pool.head.next_rules.clone();
        let code: &[u8] = &[];
        let sload = |k| state.storage(PQ_REGISTRY_ADDRESS, k);
        // the registry words the checks read; a verdict made outside the lock holds on to them
        let words: RefCell<Vec<(B256, U256)>> = RefCell::new(Vec::new());
        let seen = |k| {
            let v = sload(k);
            words.borrow_mut().push((k, v));
            v
        };
        let writes = pq_devnet::transition_at(t, from, code, &rules, seen)
            .map_err(|e| Error::PqTransition(e.to_string()))?;
        let words = words.into_inner();
        // the exact intrinsic gas: `basics` checked it with no registry words
        let need = intrinsic_need(pool, tx, pq_devnet::pq_gas_split(t, &rules, &writes, sload));
        if tx.tx.gas < need {
            return Err(Error::IntrinsicGas {
                gas: tx.tx.gas,
                need,
            });
        }
        // a replacement that cannot win the price bump is refused before the verify
        if let Some(old) = pool
            .pending
            .get(&from)
            .and_then(|l| l.get(tx.tx.nonce))
            .or_else(|| pool.queue.get(&from).and_then(|l| l.get(tx.tx.nonce)))
        {
            // `List::add`'s own rule, on a list that holds only the old transaction
            let mut l = super::super::list::List::new(false);
            let _ = l.add(old, 0);
            if matches!(
                l.add(&Arc::new(tx.clone()), pool.cfg.price_bump),
                super::super::list::Add::Rejected
            ) {
                return Err(Error::ReplaceUnderpriced);
            }
        }
        let stamp = registry_stamp(&rules, &words);
        // A known-good signature for this hash and these words spends no verify and no token.
        if pool.pq_cache.hit(tx.hash, stamp) {
            pool.pq_from_cache = true;
            pool.pq_verified = Some((tx.hash, stamp));
            return Ok(());
        }
        // A verdict from outside the pool lock stands if the registry still reads as it did when
        // the checks above passed for it (its origin paid at prepare and was refunded at record
        // if the signatures held and the transaction is admitted). Otherwise it is dropped and
        // the signatures are checked again, here.
        if let Some(v) = pool.pq_verdicts.remove(&tx.hash) {
            if v.words.iter().all(|(k, w)| sload(*k) == *w) {
                if v.result.is_ok() {
                    pool.pq_verified = Some((tx.hash, stamp));
                }
                return v.result;
            }
        }
        let origin = pool.origin;
        let now = pool.now;
        let cost = super::verify_cost(t.pq_alg);
        if !pool.pq_budget.allows(origin, now, cost) {
            pool.pq_stats.budget_refused += 1;
            return Err(Error::PqVerifyBudget);
        }
        if pool.pq_defer {
            pool.pq_ticket = Some(PqTicket {
                hash: tx.hash,
                t: Arc::new(t.clone()),
                from,
                rules,
                words,
                cost,
            });
            return Ok(());
        }
        pool.pq_stats.verifies += 1;
        check_signature(t, from, &rules, sload)
            .inspect(|_| {
                pool.pq_verified = Some((tx.hash, stamp));
            })
            .inspect_err(|_| {
                pool.pq_stats.failed += 1;
                pool.pq_budget.failed(origin, now, cost);
            })
    }

    /// Hash of the rules and registry words a verify was judged against. A later read that differs
    /// misses the cache and verifies again.
    fn registry_stamp(rules: &XdcRules, words: &[(B256, U256)]) -> B256 {
        let mut buf = Vec::with_capacity(18 + words.len() * 64);
        buf.extend_from_slice(&rules.chain_id.to_be_bytes());
        buf.push(u8::from(rules.pq_tx));
        buf.push(u8::from(rules.pq_fixed_verify));
        let mask = rules.pq_account_mask.unwrap_or(u64::MAX);
        buf.extend_from_slice(&mask.to_be_bytes());
        for (k, v) in words {
            buf.extend_from_slice(k.as_slice());
            buf.extend_from_slice(&v.to_be_bytes::<32>());
        }
        keccak256(&buf)
    }

    /// The two signatures of `t` from `from` and the registry transition, with the registry read
    /// by `sload`. Reads no pool.
    pub(super) fn check_signature(
        t: &PqTx,
        from: Address,
        rules: &XdcRules,
        sload: impl Fn(B256) -> U256,
    ) -> Result<(), Error> {
        let code: &[u8] = &[];
        match pq_devnet::validate_at(t, from, code, rules, sload) {
            Ok(_) => Ok(()),
            Err(e) => Err(match e {
                PqTxError::Verify(_) | PqTxError::Signature => Error::PqSignature(e.to_string()),
                e => Error::PqTransition(e.to_string()),
            }),
        }
    }

    /// The gas a `0x50` needs, as the block charges it (`xone_evm::handler`): the intrinsic gas
    /// with the PQ regular and state gas, and from Prague at least the EIP-7623 floor with the
    /// PQ regular gas (the floor binds regular gas only, EIP-8037).
    fn intrinsic_need(pool: &Pool, tx: &PoolTx, pq: pq_devnet::PqGas) -> u64 {
        let (intr, floor) = super::super::validate::intrinsic(pool, tx);
        let all = intr.saturating_add(pq.regular).saturating_add(pq.state);
        if pool.spec.is_prague_at(pool.head.number, pool.head.time) {
            all.max(floor.saturating_add(pq.regular))
        } else {
            all
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_failed_verifies_spend_the_budget_and_it_refills() {
        let mut b = VerifyBudget::default();
        let (a, c) = (Origin::Peer(1), Origin::Peer(2));
        for _ in 0..VERIFY_BURST {
            assert!(b.allows(a, 10, 1));
            b.failed(a, 10, 1);
        }
        assert!(!b.allows(a, 10, 1));
        assert!(b.allows(c, 10, 1), "another origin keeps its own budget");
        assert_eq!(b.left(a, 11), VERIFY_REFILL_PER_SEC);
        assert_eq!(
            b.left(a, 10 + VERIFY_BURST),
            VERIFY_BURST,
            "capped at the burst"
        );
    }

    #[test]
    fn the_budget_tracks_a_bounded_number_of_origins() {
        let mut b = VerifyBudget::default();
        for i in 0..u64::try_from(VERIFY_ORIGINS).unwrap_or(u64::MAX) + 10 {
            b.failed(Origin::Peer(i), 0, 1);
        }
        assert!(b.left.len() <= VERIFY_ORIGINS);
    }

    #[test]
    fn a_heavier_algorithm_spends_more_than_one_token() {
        assert_eq!(verify_cost(0x0002), 1, "ML-DSA-65 is the unit");
        assert_eq!(verify_cost(0x0004), SLH_SHA2_128S_COST);
        assert!(verify_cost(0x0004) > verify_cost(0x0002));
        assert!(verify_cost(0x0004) <= VERIFY_BURST);
        let mut b = VerifyBudget::default();
        let o = Origin::Peer(1);
        let cost = verify_cost(0x0004);
        let mut ran = 0u64;
        while b.allows(o, 0, cost) {
            assert!(b.reserve(o, 0, cost));
            ran += 1;
        }
        assert_eq!(ran, VERIFY_BURST / cost);
        assert!(ran < VERIFY_BURST, "fewer heavy verifies than ML-DSA-65");
        assert!(!b.allows(o, 0, cost));
        assert_eq!(b.global_left(0), VERIFY_GLOBAL_BURST - ran * cost);
    }

    #[test]
    fn the_global_bucket_bounds_many_origins_and_a_valid_verify_refunds_both() {
        let mut b = VerifyBudget::default();
        let mut spent = 0u64;
        let mut i = 0u64;
        while b.global_left(0) > 0 {
            let o = Origin::Subnet(i);
            if !b.reserve(o, 0, 1) {
                break;
            }
            spent += 1;
            // a new origin every burst, so the per-origin cap is not what stops the loop
            if spent.is_multiple_of(VERIFY_BURST) {
                i += 1;
            }
        }
        assert_eq!(spent, VERIFY_GLOBAL_BURST);
        assert_eq!(b.global_left(0), 0);
        assert_eq!(
            b.global_left(1),
            VERIFY_GLOBAL_REFILL_PER_SEC,
            "the global cap refills"
        );
        // a valid verify gives both buckets their token back and does not pass the burst
        let o = Origin::Peer(7);
        assert!(b.reserve(o, 10, 1));
        let origin_before = b.left(o, 10);
        let global_before = b.global_left(10);
        b.refund(o, 10, 1);
        assert_eq!(b.left(o, 10), origin_before + 1);
        assert_eq!(b.global_left(10), global_before + 1);
        // already full: a refund does not grow past the burst
        let mut full = VerifyBudget::default();
        assert!(full.reserve(o, 0, 1));
        full.refund(o, 0, 1);
        assert_eq!(full.left(o, 0), VERIFY_BURST);
        assert_eq!(full.global_left(0), VERIFY_GLOBAL_BURST);
        full.refund(o, 0, 1);
        assert_eq!(full.left(o, 0), VERIFY_BURST);
        assert_eq!(full.global_left(0), VERIFY_GLOBAL_BURST);
    }

    #[test]
    fn unknown_addresses_share_one_bucket_and_the_cache_is_bounded() {
        let mut b = VerifyBudget::default();
        for _ in 0..VERIFY_BURST {
            assert!(b.reserve(Origin::Unknown, 0, 1));
        }
        assert!(!b.reserve(Origin::Unknown, 0, 1));
        assert!(
            b.reserve(
                Origin::subnet(std::net::IpAddr::from([203, 0, 113, 9])),
                0,
                1
            ),
            "an addressed peer still has its own burst while the unknown bucket is empty"
        );
        let mut cache = VerifiedCache::default();
        for i in 0..u64::try_from(VERIFY_CACHE).unwrap() + 10 {
            let hash = B256::left_padding_from(&i.to_be_bytes());
            cache.insert(hash, B256::ZERO);
        }
        assert_eq!(cache.len(), VERIFY_CACHE);
        assert!(
            !cache.hit(B256::ZERO, B256::ZERO),
            "the oldest entry was dropped"
        );
        let newest =
            B256::left_padding_from(&(u64::try_from(VERIFY_CACHE).unwrap() + 9).to_be_bytes());
        assert!(cache.hit(newest, B256::ZERO));
        // a different stamp is not the same verdict
        assert!(!cache.hit(newest, B256::repeat_byte(1)));
    }

    /// A default build decodes no type 0x50: the pool refuses it as an unknown type.
    #[cfg(not(feature = "pq-devnet"))]
    #[test]
    fn a_default_build_refuses_type_0x50() {
        use alloy_primitives::{Address, Bytes, TxKind, U256};
        let raw = xone_primitives::pq_tx::PqTx {
            chain_id: 51,
            nonce: 0,
            max_priority_fee: U256::from(1),
            max_fee: U256::from(1),
            gas: 500_000,
            to: TxKind::Call(Address::with_last_byte(9)),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            mode: xone_primitives::pq_tx::MODE_HYBRID,
            pq_alg: 0x0002,
            pq_public_key: Bytes::new(),
            auth: vec![1; 65 + 3_309].into(),
        }
        .encode();
        assert!(matches!(
            PoolTx::decode(&raw, 51),
            Err(Error::TypeNotSupported(m)) if m == "received type 80"
        ));
    }
}
