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

pub mod announce;
pub mod censor;
pub mod diagnose;
pub mod evict;
pub mod frame;
pub mod lifecycle;
mod list;
pub mod locals;
pub mod pending;
pub mod pq;
pub mod prop_stats;
pub mod propagate;
pub mod queued;
pub mod special;
pub mod validate;

use alloy_primitives::{Address, B256, U256};
use evict::{Lookup, Priced};
use list::{List, Tx};
use queued::{Noncer, Queue};
use special::Authority;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use xone_chainspec::ChainSpec;
use xone_evm::frame::Profile;
use xone_evm::{
    basefee::{GAS_2500X_MULTIPLIER, XDC_BASE_FEE},
    gas::IntrinsicTables,
    route::is_special_tx,
    spec::{rules, SpecError},
};
use xone_executor::tx::{decode_in, Tx as Decoded, TxError};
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
    /// Operator cap on one transaction's gas (`--txpool.max-tx-gas`); 0 keeps the protocol cap only.
    /// Special transactions are exempt.
    pub max_tx_gas: u64,
    /// Operator cap on one transaction's size in bytes (`--txpool.max-tx-size`); 0 or above
    /// [`TX_MAX_SIZE`] means [`TX_MAX_SIZE`]. Special transactions are exempt.
    pub max_tx_size: u64,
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
            max_tx_gas: 0,
            max_tx_size: TX_MAX_SIZE,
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
            max_tx_gas: self.max_tx_gas,
            max_tx_size: or(self.max_tx_size, TX_MAX_SIZE).min(TX_MAX_SIZE),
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
    /// The PQ part of a type `0x50` transaction ([`pq`]); `None` for every other type.
    pub pq: Option<Arc<xone_primitives::pq_tx::PqTx>>,
}

impl PoolTx {
    /// Decode a consensus-encoded transaction, check its signature for `chain_id` and recover the sender.
    /// Trailing bytes after a typed payload are an error (geth `UnmarshalBinary`): they would give one
    /// transaction two hashes.
    pub fn decode(raw: &[u8], chain_id: u64) -> Result<Arc<Self>, Error> {
        Self::decode_in(raw, chain_id, Profile::Hegota0)
    }

    /// [`Self::decode`] under the frame-transaction [`Profile`] of the pool head
    /// ([`Pool::frame_profile`]); only a type-6 transaction reads it.
    pub fn decode_in(raw: &[u8], chain_id: u64, profile: Profile) -> Result<Arc<Self>, Error> {
        #[cfg(feature = "pq-devnet")]
        if raw.first() == Some(&xone_primitives::pq_tx::PQ_TX_TYPE) {
            return pq::decode(raw, chain_id);
        }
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
        let mut tx = decode_in(&cons, chain_id, None, true, profile).map_err(|e| match e {
            TxError::Type(t) => Error::TypeNotSupported(format!("received type {t}")),
            e => Error::InvalidSender(e.to_string()),
        })?;
        frame_admit(&mut tx)?;
        Ok(Arc::new(Self {
            hash: xone_executor::tx::tx_hash(&cons),
            size: u64::try_from(cons.len()).unwrap_or(u64::MAX),
            tx,
            pq: None,
        }))
    }

    /// [`Self::decode`] with a known sender: signature values are still checked, recovery is skipped.
    /// Used only for impersonated admission.
    pub fn decode_from(
        raw: &[u8],
        chain_id: u64,
        from: Address,
        profile: Profile,
    ) -> Result<Arc<Self>, Error> {
        #[cfg(feature = "pq-devnet")]
        if raw.first() == Some(&xone_primitives::pq_tx::PQ_TX_TYPE) {
            let t = pq::decode(raw, chain_id)?;
            if t.from() != from {
                return Err(Error::InvalidSender("type 0x50 sender mismatch".into()));
            }
            return Ok(t);
        }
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
        let mut tx =
            decode_in(&cons, chain_id, Some(from), true, profile).map_err(|e| match e {
                TxError::Type(t) => Error::TypeNotSupported(format!("received type {t}")),
                e => Error::InvalidSender(e.to_string()),
            })?;
        frame_admit(&mut tx)?;
        Ok(Arc::new(Self {
            hash: xone_executor::tx::tx_hash(&cons),
            size: u64::try_from(cons.len()).unwrap_or(u64::MAX),
            tx,
            pq: None,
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

    /// Per-gas fee cap. For EIP-8141 frame transactions `tx.gas_price` is the total `max_fee`,
    /// so the per-gas cap is `max_fee / max_gas`.
    pub fn per_gas_fee_cap(&self) -> u128 {
        if self.tx.frame.is_some() {
            if self.tx.gas == 0 {
                return 0;
            }
            return u128::try_from(self.tx.gas_price / U256::from(self.tx.gas))
                .unwrap_or(u128::MAX);
        }
        self.fee_cap()
    }

    /// Effective per-gas tip at `base_fee`; `None` when the transaction cannot cover `base_fee`.
    /// For EIP-8141 frame transactions, matches the executor's charged tip
    /// `min(max_priority_fee, (max_fee - max_gas * base_fee) / max_gas)`.
    pub fn effective_tip(&self, base_fee: u128) -> Option<u128> {
        if self.tx.frame.is_some() {
            if self.tx.gas == 0 {
                return None;
            }
            let base_total = U256::from(self.tx.gas).checked_mul(U256::from(base_fee))?;
            let rem = self.tx.gas_price.checked_sub(base_total)?;
            let room = u128::try_from(rem / U256::from(self.tx.gas)).unwrap_or(u128::MAX);
            return Some(room.min(self.tip_cap()));
        }
        self.fee_cap()
            .checked_sub(base_fee)
            .map(|room| room.min(self.tip_cap()))
    }

    /// Tip used for pool `min_tip` checks and tip ordering when `base_fee` is optional.
    /// Frame transactions use their charged effective tip at `base_fee` (or per-gas cap when
    /// no base fee is active); non-frame transactions use `tip_cap()`.
    pub fn min_tip_value(&self, base_fee: Option<u128>) -> u128 {
        if self.tx.frame.is_some() {
            return match base_fee {
                Some(b) => self.effective_tip(b).unwrap_or(0),
                None => self.per_gas_fee_cap().min(self.tip_cap()),
            };
        }
        self.tip_cap()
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
    /// An EIP-8141 frame transaction's `gasPrice` is its `max_fee`, already the most its payer can
    /// be charged in all (`calculate_frame_transaction_fees`); that, not `max gas x max_fee`, is
    /// its cost. At XDC's 625 gwei base fee the product is out of every lab payer's reach.
    pub fn cost(&self) -> Option<U256> {
        if self.tx.frame.is_some() {
            return self.tx.gas_price.checked_add(self.tx.value);
        }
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
    /// `--txpool.max-tx-size`: local policy, so a gossiping peer is not charged for it.
    #[error("transaction size {size} above the node's pool cap {limit}")]
    OperatorSizeCap { size: u64, limit: u64 },
    /// `--txpool.max-tx-gas`: local policy, so a gossiping peer is not charged for it.
    #[error("transaction gas {gas} above the node's pool cap {cap}")]
    OperatorGasCap { cap: u64, gas: u64 },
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
    /// PQ transaction type (`pq-tx-type.md` section 3 step 3): a classical transaction from an account with a
    /// PQ registry entry, which the next block refuses ([`xone_executor::hybrid`]).
    #[error("classical transaction from a hybrid account: {0}")]
    HybridSender(Address),
    /// EIP-7851 (the XDC devnet row `setSelfDelegateBlock`): the sender holds `0xef0101 ||
    /// delegate`, its ECDSA key is retired, and the next block refuses it on every route.
    #[error("sender key retired by an 0xef0101 delegation: {0}")]
    RetiredKeySender(Address),
    /// A type `0x50` to 0x89, 0x90 or an XDCx receiver: the block runs a `0x50` only in the EVM,
    /// except a mode 1 from a 0x88 candidate on the 0x89 sign route.
    #[error("type 0x50 transaction to a special address")]
    PqRoute,
    /// The registry refuses the mode transition at the head (it may pass at a later head).
    #[error("type 0x50 registry: {0}")]
    PqTransition(String),
    /// The secp256k1 or the PQ part of `auth` does not verify.
    #[error("invalid type 0x50 signature: {0}")]
    PqSignature(String),
    /// The origin has no PQ verify left ([`pq::VerifyBudget`]); it may send again later.
    #[error("type 0x50 verify budget of the origin is spent")]
    PqVerifyBudget,
}

/// Contract code by hash, for the admission checks that read a sender's code (EIP-7851 retired
/// keys, [`validate::refused_as_retired`]). The node supplies it ([`Pool::set_code_reader`]);
/// without one the pool reads no code.
pub trait CodeReader: Send + Sync {
    fn code(&self, hash: B256) -> Option<alloy_primitives::Bytes>;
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
    let c = xone_evm::frame::validate(f).map_err(|e| {
        // a frame rule of the EIP (structure, limits): one bounded label, not the message
        frame::counters::refused(frame::counters::FRAME_RULES);
        Error::FrameTx(e.to_string())
    })?;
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
    /// The rules of the next block, the one a pooled transaction goes into: a type `0x50` is
    /// gated, priced and verified under them ([`pq`]).
    #[cfg(feature = "pq-devnet")]
    pub(crate) next_rules: xone_evm::spec::XdcRules,
}

impl Head {
    pub(crate) fn new(
        spec: &ChainSpec,
        number: u64,
        time: u64,
        gas_limit: u64,
    ) -> Result<Self, Error> {
        let r = rules(spec, number)?;
        // rules the next block cannot have fall back to the head's
        #[cfg(feature = "pq-devnet")]
        let next_rules = rules(spec, number.saturating_add(1)).unwrap_or_else(|_| r.clone());
        Ok(Self {
            number,
            time,
            gas_limit,
            gas: IntrinsicTables::new(&r),
            rules: r,
            #[cfg(feature = "pq-devnet")]
            next_rules,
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

    /// The running TRC21 capacity of a block being built, read at its parent: a transaction to a
    /// registered token is taken only if the capacity left covers `gas * price` (the executor's
    /// `buyGas` check), and then `used * price` is taken from it (`SettleTRC21TokenFee`). False
    /// skips the transaction, as geth's miner does with a transaction the apply refuses. Any
    /// other transaction is taken.
    pub fn charge(&mut self, t: &PoolTx, used: u64) -> bool {
        let Some(cap) = t.tx.to.and_then(|to| self.caps.get_mut(&to)) else {
            return true;
        };
        let price = U256::from(self.price);
        if *cap < price.saturating_mul(U256::from(t.tx.gas)) {
            return false;
        }
        *cap = cap.saturating_sub(price.saturating_mul(U256::from(used)));
        true
    }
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
    /// Runs the validation prefix of a frame transaction that needs simulation.
    pub(crate) sim: Option<Arc<dyn frame::PrefixSimulator>>,
    /// Runs the apply-token probes of a TRC21 or XDCX listing `apply(token)` call.
    pub(crate) apply_prober: Option<Arc<dyn ApplyProber>>,
    /// Reads a sender's code ([`CodeReader`]).
    pub(crate) code_reader: Option<Arc<dyn CodeReader>>,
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
    /// Who handed in the batch being admitted ([`Pool::add_decoded_from`]).
    pub(crate) origin: pq::Origin,
    /// PQ verifies per origin, and the shared bucket ([`pq::VerifyBudget`]).
    pub(crate) pq_budget: pq::VerifyBudget,
    pub(crate) pq_stats: pq::PqStats,
    /// Signature verdicts made outside the pool lock, by transaction hash, until the admission of
    /// that transaction uses them or its batch ends ([`Pool::pq_record`]).
    pub(crate) pq_verdicts: BTreeMap<B256, pq::Verdict>,
    /// Set while [`Pool::pq_prepare`] runs the admission checks: the PQ stage keeps a ticket in
    /// `pq_ticket` and does not verify.
    pub(crate) pq_defer: bool,
    pub(crate) pq_ticket: Option<pq::PqTicket>,
    /// Signatures that verified for a hash and a registry stamp ([`pq::VerifiedCache`]).
    pub(crate) pq_cache: pq::VerifiedCache,
    /// Set by the PQ checks when the signature is accepted: the hash and the stamp to cache if
    /// the transaction is admitted.
    pub(crate) pq_verified: Option<(B256, B256)>,
    /// The accept came from [`pq::VerifiedCache`], so a later refusal spends no token.
    pub(crate) pq_from_cache: bool,
}

impl Pool {
    /// Lets the pool refuse an `apply(token)` call whose token fails the apply-token probes.
    pub fn set_apply_prober(&mut self, prober: Arc<dyn ApplyProber>) {
        self.apply_prober = Some(prober);
    }

    /// Lets the pool read a sender's code: from `setSelfDelegateBlock` it refuses and drops the
    /// transactions of a sender whose key an EIP-7851 delegation retired.
    pub fn set_code_reader(&mut self, reader: Arc<dyn CodeReader>) {
        self.code_reader = Some(reader);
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
            sim: None,
            apply_prober: None,
            code_reader: None,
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
            origin: pq::Origin::Local,
            pq_budget: pq::VerifyBudget::default(),
            pq_stats: pq::PqStats::default(),
            pq_verdicts: BTreeMap::new(),
            pq_defer: false,
            pq_ticket: None,
            pq_cache: pq::VerifiedCache::default(),
            pq_verified: None,
            pq_from_cache: false,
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

    /// EIP-7851 is on for the block `next` when the XDC devnet row `setSelfDelegateBlock` is
    /// reached or when Bogota is on at the pool head's time, the same rule as the block rules
    /// (`xone_evm` spec: `set_self_delegate = row || bogota`). Bogota lab chains set
    /// `bogotaTime` and no row, so gating on the row alone let the pool admit and keep
    /// transactions from retired (`0xef0101`) senders that every block refuses.
    pub(crate) fn retired_key_rule_on(&self, next: u64) -> bool {
        self.spec.set_self_delegate.is_active(next) || self.spec.is_bogota_at(next, self.head.time)
    }

    /// The frame-transaction profile at the pool head: EIP-8141 PROOF frames once `proofFramesTime`
    /// has passed, else bogota/2.
    pub fn frame_profile(&self) -> Profile {
        xone_evm::spec::frame_profile(&self.spec, self.head.number, self.head.time)
    }

    /// Whether the pool head is at Bogota, where an EIP-8141 frame transaction (type 6) exists.
    /// Before it the type is unknown, as to a client without EIP-8141.
    pub fn frame_txs_on(&self) -> bool {
        self.spec.is_bogota_at(self.head.number, self.head.time)
    }

    /// Cancun, Prague and Osaka at the pool head ([`time_forks`]).
    pub fn time_forks(&self) -> [bool; 3] {
        time_forks(&self.spec, &self.head)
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
    /// geth `SetGasTip`, `legacypool.go:442-463`.
    pub fn set_min_tip<S: StateRead>(&mut self, state: &S, tip: u128, revalidate: bool) {
        let old = self.min_tip;
        self.min_tip = tip;
        if revalidate && tip > old {
            let base = self.pending_base_fee(self.head.number);
            let drop: Vec<B256> = self
                .all
                .values()
                .filter(|t| t.min_tip_value(base) < tip)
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
            self.pending.values().map(List::len).sum::<usize>(),
            self.queue.stats(),
        )
    }

    pub fn status(&self, hash: &B256) -> Status {
        let Some(tx) = self.all.get(hash) else {
            return Status::Unknown;
        };
        let (from, n) = (tx.from(), tx.tx.nonce);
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
        let p: BTreeMap<Address, Vec<Arc<PoolTx>>> = self
            .pending
            .iter()
            .filter(|(_, l)| !l.is_empty())
            .map(|(a, l)| (*a, l.flatten()))
            .collect();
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

    /// A transaction a reorg took off the chain and the pool accepted again.
    pub fn emit_reinjected(&mut self, hash: B256) {
        self.emit(lifecycle::Event::Reinjected(hash));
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
    use xone_state::Account;

    use xone_state::testkit::MemState;

    fn rich() -> MemState {
        MemState::every(Account {
            balance: U256::from(10u64).pow(U256::from(24)).into(),
            ..Account::default()
        })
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
        p.reset(&rich(), 1_700_000_000, HEAD, 50_000_000).unwrap();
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
                    authorities: vec![],
                    frame: None,
                },
                pq: None,
            });
            let cost = p.trc21.cost(&t);
            assert!(cost.is_some(), "a registered token has a cost, data {len}");
            let r = p.add_decoded(&rich(), 1_700_000_000, vec![Ok(t)]);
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
    use xone_evm::frame::{Frame, FrameTx, Mode};

    fn signed(flags: u8, keys: Vec<U256>) -> Decoded {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pk = key.verifying_key().to_encoded_point(false);
        let sender = Address::from_slice(&alloy_primitives::keccak256(&pk.as_bytes()[1..])[12..]);
        let f = FrameTx {
            chain_id: 1,
            profile: xone_evm::frame::Profile::Hegota0,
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
            max_fee: Bytes::from_static(&[10]),
            max_priority_fee: Bytes::from_static(&[1]),
            blob_hashes: vec![],
        };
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
            authorities: vec![],
            frame: Some(Box::new(f)),
        }
    }

    /// EIP-8141: the pool takes the basic self-relay prefix, priced at its max gas, and refuses a
    /// lone execution-only VERIFY frame and a nonce key (reserved at hegota-devnet-0). The nonce
    /// sequence is checked against state later, not at admission.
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
            pq: None,
        };
        assert!(matches!(
            validate::basics(&p, &tx),
            Err(Error::TypeNotSupported(_))
        ));
    }
}
