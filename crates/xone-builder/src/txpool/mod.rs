//! The transaction pool: geth-XDC `core/txpool/legacypool` (the journal and the tracker of local transactions live in the node: [`locals`])
//! with the XDC rules on top (special transactions, tier floor). Specification: `spec/txpool/`.
//!
//! * [`validate`]: admission checks against the head ([`validate::basics`], [`validate::with_state`]);
//! * [`special`]: who may send a special transaction and the fast path to pending;
//! * [`pending`], [`queued`]: the executable lists and the nonce-gapped queue;
//! * [`evict`]: the slot count, the price heaps, expiry;
//! * [`propagate`]: announce and fetch as pure functions of the pool's events and the peers' messages.
//!
//! The pool owns no state reader and no clock. Every call that reads the chain takes `state`, the state of
//! the head the pool was last [`Pool::reset`] to, and every call that stamps a time takes `now` in seconds.

pub mod censor;
pub mod diagnose;
pub mod evict;
pub mod frame;
pub mod gossip_sched;
pub mod lifecycle;
mod list;
pub mod locals;
pub mod pending;
pub mod prop_stats;
pub mod propagate;
pub mod queued;
pub mod special;
pub mod validate;

use alloy_primitives::{keccak256, Address, B256, U256};
use evict::{Lookup, Priced};
use list::{List, Tx};
use queued::{Noncer, Queue};
use special::Authority;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use xone_chainspec::ChainSpec;
use xone_evm::{
    basefee::{GAS_2500X_MULTIPLIER, XDC_BASE_FEE},
    gas::IntrinsicTables,
    route::is_special_tx,
    spec::{rules, SpecError},
};
use xone_executor::tx::{decode, decode_from, Tx as Decoded, TxError};
use xone_state::StateRead;

/// geth `txSlotSize`, `legacypool.go:51`.
pub const TX_SLOT_SIZE: u64 = 32 * 1024;
/// geth `txMaxSize`, `legacypool.go:57`.
pub const TX_MAX_SIZE: u64 = 4 * TX_SLOT_SIZE;

/// geth `legacypool.Config` and `DefaultConfig` (`legacypool.go:150-183`). Local senders are set with
/// [`Pool::set_locals`]; the journal is the node's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Minimum tip to enter the pool (`PriceLimit`; geth `Init(gasTip)` starts from it).
    pub price_limit: u64,
    /// Percent a replacement must add to both fee cap and tip.
    pub price_bump: u64,
    /// Executable slots per account that are never evicted for fairness.
    pub account_slots: u64,
    /// Executable transactions in the whole pool.
    pub global_slots: u64,
    /// Non-executable transactions per account.
    pub account_queue: u64,
    /// Non-executable transactions in the whole pool.
    pub global_queue: u64,
    /// Seconds an account may stay idle in the queue.
    pub lifetime_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            price_limit: 1,
            price_bump: 10,
            account_slots: 16,
            global_slots: 4096 + 1024,
            account_queue: 64,
            global_queue: 1024,
            lifetime_secs: 3 * 60 * 60,
        }
    }
}

impl Config {
    /// geth `Config.sanitize` (`legacypool.go:185-218`): a zero field becomes its default.
    pub fn sanitized(&self) -> Self {
        let d = Self::default();
        let or = |v: u64, dv: u64| if v < 1 { dv } else { v };
        Self {
            price_limit: or(self.price_limit, d.price_limit),
            price_bump: or(self.price_bump, d.price_bump),
            account_slots: or(self.account_slots, d.account_slots),
            global_slots: or(self.global_slots, d.global_slots),
            account_queue: or(self.account_queue, d.account_queue),
            global_queue: or(self.global_queue, d.global_queue),
            lifetime_secs: or(self.lifetime_secs, d.lifetime_secs),
        }
    }
}

/// A decoded transaction with what the pool needs about it. `hash` is the hash of the consensus
/// encoding and `size` its length (geth `Hash()` and `Size()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolTx {
    pub hash: B256,
    pub size: u64,
    pub tx: Decoded,
}

impl PoolTx {
    /// Decode a consensus-encoded transaction, check its signature for `chain_id` and recover the sender.
    /// Trailing bytes after a typed payload are an error (geth `UnmarshalBinary`): they would give one
    /// transaction two hashes.
    pub fn decode(raw: &[u8], chain_id: u64) -> Result<Arc<Self>, Error> {
        let cons = xone_executor::tx::consensus_encoding(raw).map_err(|e| match e {
            TxError::Type(t) => Error::TypeNotSupported(format!("received type {t}")),
            e => Error::Decode(e.to_string()),
        })?;
        if cons.first().is_some_and(|b| *b < 0x80) {
            let mut rest = cons.get(1..).unwrap_or(&[]);
            let h =
                alloy_rlp::Header::decode(&mut rest).map_err(|e| Error::Decode(e.to_string()))?;
            if !h.list || h.payload_length != rest.len() {
                return Err(Error::Decode("typed transaction: trailing bytes".into()));
            }
        }
        let mut tx = decode(&cons, chain_id).map_err(|e| match e {
            TxError::Type(t) => Error::TypeNotSupported(format!("received type {t}")),
            e => Error::InvalidSender(e.to_string()),
        })?;
        frame_admit(&mut tx)?;
        Ok(Arc::new(Self {
            hash: keccak256(&cons),
            size: u64::try_from(cons.len()).unwrap_or(u64::MAX),
            tx,
        }))
    }

    /// [`Self::decode`] with a known sender: signature values are still checked, recovery is skipped.
    /// Used only for impersonated admission.
    pub fn decode_from(raw: &[u8], chain_id: u64, from: Address) -> Result<Arc<Self>, Error> {
        let cons = xone_executor::tx::consensus_encoding(raw).map_err(|e| match e {
            TxError::Type(t) => Error::TypeNotSupported(format!("received type {t}")),
            e => Error::Decode(e.to_string()),
        })?;
        if cons.first().is_some_and(|b| *b < 0x80) {
            let mut rest = cons.get(1..).unwrap_or(&[]);
            let h =
                alloy_rlp::Header::decode(&mut rest).map_err(|e| Error::Decode(e.to_string()))?;
            if !h.list || h.payload_length != rest.len() {
                return Err(Error::Decode("typed transaction: trailing bytes".into()));
            }
        }
        let mut tx = decode_from(&cons, chain_id, Some(from)).map_err(|e| match e {
            TxError::Type(t) => Error::TypeNotSupported(format!("received type {t}")),
            e => Error::InvalidSender(e.to_string()),
        })?;
        frame_admit(&mut tx)?;
        Ok(Arc::new(Self {
            hash: keccak256(&cons),
            size: u64::try_from(cons.len()).unwrap_or(u64::MAX),
            tx,
        }))
    }

    pub fn from(&self) -> Address {
        self.tx.from
    }

    /// geth `SetCodeAuthorities`: the signers of the EIP-7702 authorizations that recover
    /// (an authorization with a bad signature is skipped, as the state transition skips it).
    pub fn authorities(&self) -> Vec<Address> {
        self.tx
            .authorizations
            .iter()
            .filter_map(validate::authority)
            .collect()
    }

    /// geth `GasFeeCap`; the gas price of a legacy or access-list transaction. Saturated at
    /// `u128::MAX` for the pool's price ordering ([`xone_executor::tx::saturate`]).
    pub fn fee_cap(&self) -> u128 {
        self.tx.gas_price_u128()
    }

    /// geth `GasTipCap`; equal to the gas price for a legacy or access-list transaction.
    pub fn tip_cap(&self) -> u128 {
        self.tx
            .priority_fee_u128()
            .unwrap_or(self.tx.gas_price_u128())
    }

    /// geth `types.IsSpecialTx`: a target of 0x89 or 0x90 (`xone_evm::route::is_special_tx`).
    pub fn is_special(&self) -> bool {
        is_special_tx(self.tx.to)
    }

    /// Special for the price rules only (zero tip, no fee floor, never cut for price): a target of 0x89
    /// or 0x90 with calldata of a known special call (`hasKnownSpecialCalldata`). Other calldata to
    /// those addresses pays the ordinary price (GETH-AUDIT-1983).
    pub fn is_unpriced(&self) -> bool {
        self.is_special() && special::known_calldata(self)
    }

    /// geth `Cost`: `gas * gasPrice + value`; `None` above 2^256-1 (which no balance can pay).
    pub fn cost(&self) -> Option<U256> {
        U256::from(self.tx.gas)
            .checked_mul(self.tx.gas_price)?
            .checked_add(self.tx.value)
    }

    /// geth `numSlots`, `legacypool.go:2317`.
    pub fn slots(&self) -> usize {
        usize::try_from(self.size.div_ceil(TX_SLOT_SIZE)).unwrap_or(usize::MAX)
    }
}

/// Why a transaction was not admitted. `Display` starts with geth's error text; [`Error::name`] is that
/// text alone (the oracle scenarios compare it).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("already known")]
    AlreadyKnown,
    #[error("transaction decode: {0}")]
    Decode(String),
    #[error("invalid sender: {0}")]
    InvalidSender(String),
    #[error("transaction type not supported: {0}")]
    TypeNotSupported(String),
    #[error("oversized data: transaction size {size}, limit {limit}")]
    Oversized { size: u64, limit: u64 },
    #[error("max initcode size exceeded: code size {size} limit {limit}")]
    MaxInitCodeSize { size: u64, limit: u64 },
    #[error("transaction gas limit too high: cap {cap}, tx {gas}")]
    GasLimitTooHigh { cap: u64, gas: u64 },
    #[error("exceeds block gas limit")]
    GasLimit,
    #[error("max priority fee per gas higher than max fee per gas")]
    TipAboveFeeCap,
    #[error("nonce has max value")]
    NonceMax,
    #[error("special transaction sender is not a signer: {0}")]
    SpecialTxNotFromSigner(Address),
    #[error("intrinsic gas too low: gas {gas}, minimum needed {need}")]
    IntrinsicGas { gas: u64, need: u64 },
    #[error("insufficient gas for floor data gas cost: gas {gas}, minimum needed {need}")]
    FloorDataGas { gas: u64, need: u64 },
    #[error("transaction gas price below minimum: gas tip cap {tip}, minimum needed {min}")]
    GasPriceTooLow { tip: u128, min: u128 },
    #[error("nonce too low: next nonce {next}, tx nonce {tx}")]
    NonceTooLow { next: u64, tx: u64 },
    #[error("nonce too high: pending nonce {pending}, tx nonce {tx}")]
    NonceTooHigh { pending: u64, tx: u64 },
    #[error("insufficient funds for gas * price + value")]
    InsufficientFunds,
    #[error("transaction gas price under xdc tier minimum")]
    UnderMinGasPrice,
    #[error("EIP-7702 transaction with empty auth list")]
    EmptyAuthList,
    #[error("EIP-7702 transaction cannot be used to create contract")]
    SetCodeTxCreate,
    #[error("authority already reserved")]
    AuthorityReserved,
    #[error("gapped-nonce tx from delegated accounts")]
    OutOfOrderTxFromDelegated,
    #[error("in-flight transaction limit reached for delegated accounts")]
    InflightTxLimitReached,
    #[error("transaction underpriced")]
    Underpriced,
    #[error("replacement transaction underpriced")]
    ReplaceUnderpriced,
    #[error("txpool is full")]
    PoolOverflow,
    #[error("future transaction tries to replace pending")]
    FutureReplacePending,
    #[error("duplicate a special transaction")]
    DuplicateSpecialTransaction,
    #[error("chain rules at the head: {0}")]
    Spec(String),
    /// EIP-8141: a frame transaction the pool does not take.
    #[error("frame transaction rejected: {0}")]
    FrameTx(String),
    /// geth-XDC `ErrBlacklisted` (`legacypool.go:67`, checked at `:640-655`). The relaying peer is
    /// not penalised for it.
    #[error("transaction sender or recipient is blacklisted: {side} {address}")]
    Denylisted {
        side: &'static str,
        address: Address,
    },
    /// geth-XDC `ValidateXDCZApplyTransaction` / `ValidateXDCXApplyTransaction`
    /// (`legacypool.go`, `validateTx`): an `apply(token)` call whose token failed a probe. The
    /// text is the validator's.
    #[error("{0}")]
    ApplyToken(String),
}

/// Runs the apply-token probes for a transaction on the pool's head state, with the head header
/// (geth `ValidateXDCZApplyTransaction` / `ValidateXDCXApplyTransaction` with a nil block
/// number). The node supplies it ([`Pool::set_apply_prober`]); without one the pool does not probe.
pub trait ApplyProber: Send + Sync {
    fn probe(&self, state: &dyn StateRead, tx: &Decoded) -> Result<(), String>;
}

/// EIP-8141 admission, static part: the frame checks and a recognized validation prefix
/// ([`frame::prefix`]). Blob-carrying transactions are admitted; their EIP-7594 wrapper is
/// checked on the way in ([`xone_executor::tx::check_sidecar`]). The pool gas is the
/// transaction's max gas, so `cost` is its fee pre-charge.
fn frame_admit(tx: &mut Decoded) -> Result<(), Error> {
    let Some(f) = tx.frame.as_deref() else {
        return Ok(());
    };
    let c = xone_evm::frame::validate(f).map_err(|e| Error::FrameTx(e.to_string()))?;
    frame::prefix(f)?;
    tx.gas = c.max_gas;
    Ok(())
}

impl From<SpecError> for Error {
    fn from(e: SpecError) -> Self {
        Self::Spec(e.to_string())
    }
}

impl Error {
    /// The text of the geth error without its detail (everything before the first `": "`).
    pub fn name(&self) -> String {
        let s = self.to_string();
        s.split_once(": ").map_or(s.clone(), |(a, _)| a.to_owned())
    }
}

/// Where a transaction is (geth `TxStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Unknown,
    Queued,
    Pending,
}

/// The head the pool validates against.
pub(crate) struct Head {
    pub(crate) number: u64,
    /// Timestamp of the head block ([`Pool::set_head_info`]); the time forks of an Ethereum chain
    /// (Cancun, Prague, Osaka) are read at it. 0 until the node gives one.
    pub(crate) time: u64,
    pub(crate) gas_limit: u64,
    /// The gas tables of geth `Config.Rules(head.Number, ..)` as xone-evm computes them, built once per head.
    pub(crate) gas: IntrinsicTables,
    pub(crate) rules: xone_evm::spec::XdcRules,
}

impl Head {
    pub(crate) fn new(
        spec: &ChainSpec,
        number: u64,
        time: u64,
        gas_limit: u64,
    ) -> Result<Self, Error> {
        let r = rules(spec, number)?;
        Ok(Self {
            number,
            time,
            gas_limit,
            gas: IntrinsicTables::new(&r),
            rules: r,
        })
    }
}

/// TRC21 token-fee admission data of one head (geth-XDC `trc21Data`, `legacypool.go:611-635`): the
/// fee capacity of every registered token and the TRC21 gas price of the pending block. Read once
/// per head.
#[derive(Debug, Clone, Default)]
pub struct Trc21Fees {
    pub caps: BTreeMap<Address, U256>,
    /// `TRC21GasPriceForBlock(head + 1)`.
    pub price: u128,
    /// The head these were read at.
    pub at: Option<u64>,
}

impl Trc21Fees {
    /// Reads the capacities from the head state.
    pub fn read<S: StateRead>(spec: &ChainSpec, state: &S, head: u64) -> Self {
        use xone_state::system_contracts::trc21_issuer;
        Self {
            caps: trc21_issuer::capacities(state, trc21_issuer::issuer(spec)),
            price: xone_evm::fees::trc21_gas_price(spec, head.saturating_add(1)),
            at: Some(head),
        }
    }

    /// For a transaction to a registered token: its capacity and its cost at the TRC21 price
    /// (`trc21Cost`: price * gas + value).
    pub fn cost(&self, t: &PoolTx) -> Option<(U256, Option<U256>)> {
        let cap = *self.caps.get(&t.tx.to?)?;
        let cost = U256::from(self.price)
            .checked_mul(U256::from(t.tx.gas))
            .and_then(|c| c.checked_add(t.tx.value));
        Some((cap, cost))
    }
}

/// What [`Pool::clear_generation`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClearReport {
    /// Transactions removed.
    pub removed: usize,
    /// Hashes of the generation that were no longer in the pool.
    pub already_absent: usize,
    /// Transactions in the pool afterwards (later arrivals, kept special transactions).
    pub retained: usize,
    /// Of the generation, special transactions kept because `include_special` was false.
    pub kept_special: usize,
}

pub struct Pool {
    pub(crate) spec: ChainSpec,
    pub(crate) trc21: Trc21Fees,
    pub(crate) cfg: Config,
    /// geth `gasTip`: `Init(gasTip)` and `SetGasTip`.
    pub(crate) min_tip: u128,
    pub(crate) head: Head,
    pub(crate) authority: Authority,
    pub(crate) pending: BTreeMap<Address, List>,
    pub(crate) queue: Queue,
    pub(crate) all: Lookup,
    /// EIP-8141 frame transactions with keyed nonces, one per sender. They do not use the
    /// account nonce, so they live beside the per-sender lists and are always executable.
    pub(crate) keyed: BTreeMap<Address, Arc<PoolTx>>,
    /// Runs the validation prefix of a frame transaction that needs simulation.
    pub(crate) sim: Option<Arc<dyn frame::PrefixSimulator>>,
    /// Runs the apply-token probes of a TRC21 or XDCX listing `apply(token)` call.
    pub(crate) apply_prober: Option<Arc<dyn ApplyProber>>,
    pub(crate) priced: Priced,
    pub(crate) nonces: Noncer,
    /// The next [`Pool::reset_touched`] must be a full reset (set by a change the touched set cannot describe).
    pub(crate) full_next: bool,
    /// Drops since the last reorg run (`changesSinceReorg`).
    pub(crate) changes_since_reorg: usize,
    /// The time of the entry point being served: queue heartbeats are stamped with it.
    pub(crate) now: u64,
    /// Transactions that went to pending without a promotion (`queueTxEvent`), by sender and nonce.
    events: BTreeMap<Address, BTreeMap<u64, Tx>>,
    /// New executable transactions for the caller to send out; see [`Pool::take_new`].
    outbox: Vec<Tx>,
    /// Timestamp of the head the next reset uses ([`Pool::set_head_info`]).
    pub(crate) head_time: u64,
    /// Ethereum rules: the EIP-1559 base fee of the next block, from the head header
    /// ([`Pool::set_head_info`]). XDC chains price with the fixed tier instead.
    pub(crate) next_base_fee: Option<u128>,
    /// Recent replacements, for [`Pool::diagnose`].
    pub(crate) replaced: diagnose::Replaced,
    /// Bounded lifecycle stream.
    lifecycle: lifecycle::Bus,
    /// local senders, exempt from the price floor and from price eviction.
    pub(crate) locals: BTreeSet<Address>,
    /// priority senders, exempt from price eviction and first in a block.
    pub(crate) priority: BTreeSet<Address>,
    /// Locals and priority senders: never picked for price eviction.
    pub(crate) protected: BTreeSet<Address>,
}

impl Pool {
    /// Lets the pool refuse an `apply(token)` call whose token fails the apply-token probes.
    pub fn set_apply_prober(&mut self, prober: Arc<dyn ApplyProber>) {
        self.apply_prober = Some(prober);
    }
}

impl Pool {
    /// A pool at the head (`number`, `gas_limit`). `authority` says who may send special
    /// transactions; give [`Authority::Syncing`] until the node is synced.
    pub fn new(
        spec: ChainSpec,
        cfg: &Config,
        authority: Authority,
        number: u64,
        gas_limit: u64,
    ) -> Result<Self, Error> {
        let cfg = cfg.sanitized();
        let head = Head::new(&spec, number, 0, gas_limit)?;
        Ok(Self {
            head_time: 0,
            next_base_fee: None,
            min_tip: u128::from(cfg.price_limit),
            trc21: Trc21Fees::default(),
            spec,
            cfg,
            head,
            authority,
            pending: BTreeMap::new(),
            queue: Queue::default(),
            all: Lookup::default(),
            keyed: BTreeMap::new(),
            sim: None,
            apply_prober: None,
            priced: Priced::default(),
            nonces: Noncer::default(),
            full_next: false,
            changes_since_reorg: 0,
            now: 0,
            events: BTreeMap::new(),
            outbox: Vec::new(),
            replaced: diagnose::Replaced::default(),
            lifecycle: lifecycle::Bus::default(),
            locals: BTreeSet::new(),
            priority: BTreeSet::new(),
            protected: BTreeSet::new(),
        })
    }

    /// Who may send special transactions (`SetIsSigner`, `legacypool.go:317`).
    pub fn set_authority(&mut self, a: Authority) {
        self.authority = a;
        // a change of candidates is a transition the incremental reset does not track
        self.full_next = true;
    }

    pub fn head_number(&self) -> u64 {
        self.head.number
    }

    /// Cancun, Prague and Osaka at the pool head ([`time_forks`]).
    pub fn time_forks(&self) -> [bool; 3] {
        time_forks(&self.spec, &self.head)
    }

    /// geth `SetGasTip`, `legacypool.go:442-463`: raising the minimum drops everything below it.
    pub fn set_gas_tip<S: StateRead>(&mut self, state: &S, tip: u128) {
        self.set_min_tip(state, tip, true);
    }

    /// The minimum tip a transaction needs for admission (`miner_getMinPriorityFee`).
    pub fn min_tip(&self) -> u128 {
        self.min_tip
    }

    /// How many transactions the pool holds at most: pending plus queued slots.
    pub fn capacity(&self) -> u64 {
        self.cfg.global_slots.saturating_add(self.cfg.global_queue)
    }

    /// Updates the minimum tip for future admission. Already held transactions stay
    /// unless `revalidate` is set, in which case those below the new tip are dropped as in
    /// [`Self::set_gas_tip`].
    pub fn set_min_tip<S: StateRead>(&mut self, state: &S, tip: u128, revalidate: bool) {
        let old = self.min_tip;
        self.min_tip = tip;
        if revalidate && tip > old {
            let drop: Vec<B256> = self
                .all
                .values()
                .filter(|t| t.tip_cap() < tip)
                .map(|t| t.hash)
                .collect();
            for h in &drop {
                self.remove_tx(state, *h, false);
            }
            self.priced.removed(drop.len(), &self.all);
        }
    }

    /// Transactions of the pool by hash.
    pub fn get(&self, hash: &B256) -> Option<&Arc<PoolTx>> {
        self.all.get(hash)
    }

    pub fn has(&self, hash: &B256) -> bool {
        self.all.get(hash).is_some()
    }

    /// drops those of `hashes` that the pool holds and that go to 0x91 to 0x94. The empty route
    /// leaves the sender nonce as it was, so the state never passes such a transaction and a block
    /// that held it would otherwise hold it again. Call it with the hashes of the head block.
    pub fn drop_included_xdcx<S: StateRead>(&mut self, state: &S, hashes: &[B256]) -> usize {
        let hit: Vec<B256> = hashes
            .iter()
            .filter(|h| {
                self.get(h)
                    .and_then(|t| t.tx.to)
                    .is_some_and(|to| (0x91..=0x94).contains(&to.0[19]) && to.0[..19] == [0; 19])
            })
            .copied()
            .collect();
        for h in &hit {
            self.remove_tx(state, *h, true);
        }
        hit.len()
    }

    /// Development control: removes one transaction by hash, as the pool removes a
    /// replaced one (later pending transactions of the sender go back to the queue). Returns
    /// whether it was in the pool.
    pub fn drop_tx<S: StateRead>(&mut self, state: &S, hash: B256) -> bool {
        if !self.has(&hash) {
            return false;
        }
        self.remove_tx(state, hash, true);
        true
    }

    /// Development control: removes every transaction; returns how many there were.
    pub fn drop_all<S: StateRead>(&mut self, state: &S) -> usize {
        let all: Vec<B256> = self.all.values().map(|t| t.hash).collect();
        for h in &all {
            self.remove_tx(state, *h, true);
        }
        all.len()
    }

    /// The hashes in the pool now: the generation a later [`Pool::clear_generation`] may remove.
    /// Taking it changes nothing.
    pub fn generation(&self) -> Vec<B256> {
        self.all.values().map(|t| t.hash).collect()
    }

    /// Removes the transactions of `generation` that are still in the pool, through the normal
    /// removal path (indexes, raw bytes and nonce tracking follow it). A transaction that
    /// arrived after the snapshot is not in `generation` and stays. Special transactions (the
    /// validator sign transactions) stay too unless `include_special`; they are counted as
    /// `retained`. Removing locally does not recall what was already sent to other nodes.
    pub fn clear_generation<S: StateRead>(
        &mut self,
        state: &S,
        generation: &[B256],
        include_special: bool,
    ) -> ClearReport {
        let (mut removed, mut already_absent, mut kept_special) = (0, 0, 0);
        for h in generation {
            match self.all.get(h).map(|t| t.is_special()) {
                None => already_absent += 1,
                Some(true) if !include_special => kept_special += 1,
                Some(_) => {
                    self.remove_tx(state, *h, true);
                    removed += 1;
                }
            }
        }
        ClearReport {
            removed,
            already_absent,
            retained: self.all.count(),
            kept_special,
        }
    }

    /// `(size of the lookup in tx, in slots)`.
    pub fn len(&self) -> (usize, usize) {
        (self.all.count(), self.all.slots())
    }

    pub fn is_empty(&self) -> bool {
        self.all.count() == 0
    }

    /// geth `Stats`: executable and queued counts.
    pub fn stats(&self) -> (usize, usize) {
        (
            self.pending.values().map(List::len).sum::<usize>() + self.keyed.len(),
            self.queue.stats(),
        )
    }

    pub fn status(&self, hash: &B256) -> Status {
        let Some(tx) = self.all.get(hash) else {
            return Status::Unknown;
        };
        let (from, n) = (tx.from(), tx.tx.nonce);
        if self.keyed.get(&from).is_some_and(|t| t.hash == *hash) {
            return Status::Pending;
        }
        if self.pending.get(&from).is_some_and(|l| l.contains(n)) {
            Status::Pending
        } else if self.queue.get(&from).is_some_and(|l| l.contains(n)) {
            Status::Queued
        } else {
            Status::Unknown
        }
    }

    /// geth `Nonce`: the next nonce of `addr` with every executable transaction applied.
    pub fn nonce<S: StateRead>(&mut self, state: &S, addr: Address) -> u64 {
        self.nonces.get(state, addr)
    }

    /// geth `Content`: `(pending, queued)` by sender, each sorted by nonce.
    #[allow(clippy::type_complexity)]
    pub fn content(
        &self,
    ) -> (
        BTreeMap<Address, Vec<Arc<PoolTx>>>,
        BTreeMap<Address, Vec<Arc<PoolTx>>>,
    ) {
        let mut p: BTreeMap<Address, Vec<Arc<PoolTx>>> = self
            .pending
            .iter()
            .filter(|(_, l)| !l.is_empty())
            .map(|(a, l)| (*a, l.flatten()))
            .collect();
        for (a, t) in &self.keyed {
            p.entry(*a).or_default().push(t.clone());
        }
        (p, self.queue.content())
    }

    /// The new executable transactions since the last call (geth's `NewTxsEvent`, which
    /// `BroadcastTransactions` consumes). Feed them to [`propagate::broadcast`].
    pub fn take_new(&mut self) -> Vec<Arc<PoolTx>> {
        std::mem::take(&mut self.outbox)
    }

    /// Lifecycle events since the last call. Hashes and reasons only.
    pub fn take_lifecycle(&mut self) -> Vec<lifecycle::Event> {
        self.lifecycle.take()
    }

    /// last retained lifecycle status of `hash`.
    pub fn lifecycle_of(&self, hash: alloy_primitives::B256) -> Option<lifecycle::Record> {
        self.lifecycle.lookup(hash).cloned()
    }

    pub(crate) fn emit(&mut self, ev: lifecycle::Event) {
        self.lifecycle.emit(ev);
    }

    /// A transaction refused for a reason that later state cannot change.
    pub fn emit_invalid(&mut self, hash: B256) {
        self.emit(lifecycle::Event::Invalid(hash));
    }

    pub(crate) fn queue_tx_event(&mut self, tx: &Tx) {
        self.events
            .entry(tx.from())
            .or_default()
            .insert(tx.tx.nonce, tx.clone());
    }

    /// Hand the events and the promoted transactions to the outbox (end of `runReorg`,
    /// `legacypool.go:1684-1721`); `promoted` keeps only what truncation left in the pool (XDC-31).
    pub(crate) fn flush_events(&mut self, promoted: Vec<Tx>) {
        for t in promoted {
            if self.all.get(&t.hash).is_some() {
                self.events
                    .entry(t.from())
                    .or_default()
                    .insert(t.tx.nonce, t);
            }
        }
        for (_, m) in std::mem::take(&mut self.events) {
            for t in m.into_values() {
                self.emit(lifecycle::Event::Pending(t.hash));
                self.outbox.push(t);
            }
        }
        // Bounded if the caller never drains it: the oldest go first, as in a peer's queue.
        let cap = usize::try_from(self.cfg.global_slots.saturating_add(self.cfg.global_queue))
            .unwrap_or(usize::MAX);
        if self.outbox.len() > cap {
            self.outbox.drain(..self.outbox.len() - cap);
        }
    }

    /// Drop events of nonces the new state has passed (`events[addr].Forward`, `legacypool.go:1625-1629`).
    pub(crate) fn forward_events<S: StateRead>(&mut self, state: &S) {
        let addrs: Vec<Address> = self.events.keys().copied().collect();
        for a in addrs {
            let n = self.nonces.get(state, a);
            if let Some(m) = self.events.get_mut(&a) {
                *m = m.split_off(&n);
                if m.is_empty() {
                    self.events.remove(&a);
                }
            }
        }
    }

    /// The head header facts that block numbers alone do not give, read by the next
    /// [`Pool::reset`]: its timestamp (Ethereum time forks) and, under Ethereum rules, the base fee
    /// of the next block. XDC chains have block forks and a tier price, so both are ignored there.
    pub fn set_head_info(&mut self, time: u64, next_base_fee: Option<u128>) {
        self.head_time = time;
        self.next_base_fee = next_base_fee;
    }

    /// [`Self::set_head_info`] for the head the pool was built on, applied at once: a pool on a
    /// chain that does not move yet (a node started on an imported chain, as Hive runs it) gates
    /// the time forks at that head before any reset. Only for a new pool: a reset compares
    /// the old head's time forks with the new head's.
    pub fn start_at(&mut self, time: u64, next_base_fee: Option<u128>) -> Result<(), Error> {
        self.set_head_info(time, next_base_fee);
        self.head = Head::new(&self.spec, self.head.number, time, self.head.gas_limit)?;
        Ok(())
    }

    /// The base fee the pending block will charge: the EIP-1559 value under Ethereum rules, the
    /// fixed tier price on XDC chains from London; `None` before London.
    pub(crate) fn pending_base_fee(&self, number: u64) -> Option<u128> {
        let next = number.saturating_add(1);
        if !self.spec.london.is_active(next) {
            return None;
        }
        if self.spec.ethereum_rules {
            return self.next_base_fee;
        }
        Some(tier_price(&self.spec, next))
    }

    /// Transactions of `a` in the pool, pending and queued.
    pub fn count_from(&self, a: &Address) -> usize {
        self.pending.get(a).map_or(0, List::len) + self.queue.get(a).map_or(0, List::len)
    }

    /// Every account with a pooled transaction.
    pub fn senders(&self) -> BTreeSet<Address> {
        self.pending
            .keys()
            .chain(self.queue.addresses().iter())
            .copied()
            .collect()
    }
}

/// Cancun, Prague and Osaka at the head ([`ChainSpec::is_cancun_at`]): block forks on XDC chains,
/// timestamps on Ethereum chains (Hoodi, Sepolia and mainnet have no block number for them).
pub(crate) fn time_forks(spec: &ChainSpec, head: &Head) -> [bool; 3] {
    [
        spec.is_cancun_at(head.number, head.time),
        spec.is_prague_at(head.number, head.time),
        spec.is_osaka_at(head.number, head.time),
    ]
}

/// `params.XDCBaseFeeForBlock` without the `Eip1559Block` gate (`params/xdc_gas.go:36-42`): the tier price
/// of block `number`. `CalcBaseFee` (the pending base fee) and the pool floor both read it.
pub(crate) fn tier_price(spec: &ChainSpec, number: u64) -> u128 {
    let base = u128::from(XDC_BASE_FEE);
    if spec.gas2500x.is_active(number) {
        base * u128::from(GAS_2500X_MULTIPLIER)
    } else {
        base
    }
}

#[cfg(test)]
mod head_info_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// under Ethereum rules the pending base fee is the head's EIP-1559 value; an
    /// XDC pool keeps the fixed tier price and ignores the value it is given.
    #[test]
    fn pending_base_fee_follows_the_chain_rules() {
        let hoodi = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        let mut p = Pool::new(
            hoodi,
            &Config::default(),
            Authority::Syncing,
            10,
            36_000_000,
        )
        .unwrap();
        assert_eq!(p.pending_base_fee(10), None);
        p.set_head_info(1_742_999_832, Some(7));
        assert_eq!(p.pending_base_fee(10), Some(7));
        let net = xone_chainspec::Network::Mainnet;
        let n = 90_000_000;
        let mut x = Pool::new(
            net.spec(),
            &Config::default(),
            Authority::Syncing,
            n,
            50_000_000,
        )
        .unwrap();
        let tier = x.pending_base_fee(n);
        x.set_head_info(1, Some(7));
        assert_eq!(x.pending_base_fee(n), tier);
        assert_eq!(tier, Some(tier_price(&net.spec(), n + 1)));
    }
}

#[cfg(test)]
mod trc21_short_calldata_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use alloy_primitives::Bytes;
    use xone_executor::tx::Tx;
    use xone_state::{Account, StateRead};

    struct Rich;
    impl StateRead for Rich {
        fn account(&self, _: Address) -> Option<Account> {
            Some(Account {
                balance: U256::from(10u64).pow(U256::from(24)).into(),
                ..Account::default()
            })
        }
        fn storage(&self, _: Address, _: alloy_primitives::B256) -> U256 {
            U256::ZERO
        }
    }

    /// P1 (the geth panic on a TRC21 transaction with short calldata): the reader slices the calldata only after
    /// the length check (`validate_trc21_tx`, geth `ValidateTRC21Tx`: shorter than a selector is refused), so a
    /// registered token that gets 0 to 3 bytes of data is refused with `InsufficientFunds`, 4 or 5 bytes is
    /// admitted on its fee, and nothing panics.
    #[test]
    fn audit_p1_a_trc21_transaction_with_short_calldata_is_refused_not_a_panic() {
        const HEAD: u64 = 85_000_000;
        let token = Address::repeat_byte(0x77);
        let from = Address::repeat_byte(0x11);
        let mut p = Pool::new(
            xone_chainspec::Network::Apothem.spec(),
            &Config::default(),
            Authority::Syncing,
            HEAD,
            50_000_000,
        )
        .unwrap();
        p.reset(&Rich, 1_700_000_000, HEAD, 50_000_000).unwrap();
        p.trc21
            .caps
            .insert(token, U256::from(10u64).pow(U256::from(24)));
        let mut outcomes = Vec::new();
        for (nonce, len) in [0usize, 1, 3, 4, 5].into_iter().enumerate() {
            let nonce = u64::try_from(nonce).unwrap();
            let mut h = [0u8; 32];
            h[0] = 0x77;
            h[31] = u8::try_from(len).unwrap();
            let t = Arc::new(PoolTx {
                hash: alloy_primitives::B256::from(h),
                size: 120,
                tx: Tx {
                    ty: 0,
                    chain_id: Some(51),
                    nonce,
                    gas_price: U256::from(625_000_000_000u64),
                    priority_fee: None,
                    gas: 200_000,
                    to: Some(token),
                    value: U256::ZERO,
                    data: Bytes::from(vec![0xa9u8; len]),
                    access_list: vec![],
                    from,
                    blob_fee_cap: None,
                    blob_hashes: vec![],
                    authorizations: vec![],
                    frame: None,
                },
            });
            let cost = p.trc21.cost(&t);
            assert!(cost.is_some(), "a registered token has a cost, data {len}");
            let r = p.add_decoded(&Rich, 1_700_000_000, vec![Ok(t)]);
            assert_eq!(r.len(), 1);
            outcomes.push(format!("{:?}", r[0]));
        }
        assert_eq!(
            outcomes,
            [
                "Err(InsufficientFunds)",
                "Err(InsufficientFunds)",
                "Err(InsufficientFunds)",
                "Ok(())",
                "Ok(())"
            ]
        );
    }
}

#[cfg(test)]
mod frame_admit_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use alloy_primitives::Bytes;
    use k256::ecdsa::SigningKey;
    use xone_evm::frame::{Frame, FrameTx, Mode, Scheme, Signature};

    fn signed(flags: u8, keys: Vec<U256>) -> Decoded {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pk = key.verifying_key().to_encoded_point(false);
        let sender = Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..]);
        let mut f = FrameTx {
            chain_id: 1,
            nonce_keys: keys,
            nonce_seq: 0,
            sender,
            frames: vec![Frame {
                mode: Mode::Verify,
                flags,
                to: None,
                execution_gas: 50_000,
                state_gas: 0,
                value: U256::ZERO,
                data: Bytes::new(),
            }],
            signatures: vec![Signature {
                scheme: Scheme::Secp256k1,
                signer: Bytes::new(),
                message: Bytes::new(),
                signature: Bytes::from(vec![0u8; 65]),
            }],
            max_fee: Bytes::from_static(&[10]),
            max_priority_fee: Bytes::from_static(&[1]),
            blob_hashes: vec![],
        };
        let (sig, rec) = key
            .sign_prehash_recoverable(f.signature_hash().as_slice())
            .unwrap();
        let mut b = vec![rec.to_byte()];
        b.extend_from_slice(&sig.to_bytes());
        f.signatures[0].signature = Bytes::from(b);
        Decoded {
            ty: 6,
            chain_id: Some(1),
            nonce: 0,
            gas_price: U256::from(10),
            priority_fee: Some(U256::from(1)),
            gas: 0,
            to: None,
            value: U256::ZERO,
            from: sender,
            data: Bytes::new(),
            access_list: vec![],
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: Some(Box::new(f)),
        }
    }

    /// EIP-8141: the pool takes the basic self-relay prefix, priced at its max gas, keyed nonces
    /// included (their sequences are checked against state later), and refuses a lone
    /// execution-only VERIFY frame and a bad signature.
    #[test]
    fn self_relay_only() {
        let mut t = signed(3, vec![]);
        frame_admit(&mut t).unwrap();
        let want = xone_evm::frame::validate(t.frame.as_deref().unwrap())
            .unwrap()
            .max_gas;
        assert_eq!(t.gas, want);
        assert!(t.gas > 50_000);
        let mut t = signed(2, vec![]);
        assert!(matches!(frame_admit(&mut t), Err(Error::FrameTx(_))));
        let mut t = signed(3, vec![U256::from(1)]);
        frame_admit(&mut t).unwrap();
        let mut t = signed(3, vec![]);
        if let Some(f) = t.frame.as_deref_mut() {
            f.nonce_seq = 1;
        }
        assert!(matches!(frame_admit(&mut t), Err(Error::FrameTx(_))));
    }

    /// Before Bogota a frame transaction is not a supported type.
    #[test]
    fn type_6_waits_for_bogota() {
        let hoodi = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        let p = Pool::new(
            hoodi,
            &Config::default(),
            Authority::Syncing,
            10,
            36_000_000,
        )
        .unwrap();
        let mut t = signed(3, vec![]);
        frame_admit(&mut t).unwrap();
        let tx = PoolTx {
            hash: B256::ZERO,
            size: 200,
            tx: t,
        };
        assert!(matches!(
            validate::basics(&p, &tx),
            Err(Error::TypeNotSupported(_))
        ));
    }
}
