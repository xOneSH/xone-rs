//! Block execution for xOne: one block on the state of its parent, in the order of geth-XDC
//! `StateProcessor.Process` (`core/state_processor.go:115-290`), and nothing copied from the header.
//! The commitments of the result (transactions root, receipts root, bloom, state root, gas used)
//! are computed here from the body and the executed state; the caller compares them with the
//! header. The order is written down in `spec/execution/block-processing-order.md`.
#![deny(unsafe_code)]

pub mod analysis;
pub mod apply_token;
mod bal;
mod bal_catchup;
pub mod call;
pub mod code_cache;
pub mod console;
pub mod dev_patch;
pub mod erc7562;
pub mod frame_sim;
#[cfg(test)]
mod gas_bench;
pub mod live;
mod overlay;
mod parallel;
pub mod requests;
pub mod simulate;
pub mod stateless;
pub mod trace;
pub mod tx;
pub mod witness;

pub use bal::{
    offer_hint, record_bal, verified_hint, Bal, BalTallies, Hint, HintRefuse, BAL_SIZE_BUCKETS,
    BAL_TALLIES, HINT_KEYS_MAX,
};
pub use bal_catchup::{try_apply_bal_block, BalRefuse, LiveState};
pub use overlay::OverlayError;
pub use parallel::{
    bal_blocks as bal_parallel_blocks, enabled as parallel_execution,
    set_enabled as set_parallel_execution,
};

static TX_STATE_HIST: AtomicBool = AtomicBool::new(false);
static STORE_REWARD: AtomicBool = AtomicBool::new(false);

/// Flags for `eth_simulateV1`. Default (all false) is ordinary block execution.
#[derive(Clone, Copy, Debug, Default)]
pub struct SimFlags {
    pub disable_nonce_check: bool,
    pub disable_eip3607: bool,
    pub disable_base_fee: bool,
    /// When set, skip the EIP-7825 `tx_gas_limit_cap` (geth `SkipExecutionGasCapCheck`).
    pub disable_tx_gas_cap: bool,
}

thread_local! {
    static SIM_FLAGS: std::cell::Cell<SimFlags> = const { std::cell::Cell::new(SimFlags {
        disable_nonce_check: false,
        disable_eip3607: false,
        disable_base_fee: false,
        disable_tx_gas_cap: false,
    }) };
    static PRECOMPILE_MOVES: std::cell::RefCell<Vec<(Address, Address)>> = const {
        std::cell::RefCell::new(Vec::new())
    };
    static SIM_BLOB_BASE_FEE: std::cell::Cell<Option<u128>> = const { std::cell::Cell::new(None) };
    /// the gas fill of the simulated block that is running; `None` outside
    /// [`execute_simulated_filled`], so block import never sees it.
    static SIM_GAS_FILL: std::cell::RefCell<Option<SimGasFill>> = const { std::cell::RefCell::new(None) };
    /// Set while [`execute_simulated`] runs: simulated calls are messages, not signed
    /// transactions, so the signer gate ([`signer_admits`]) does not apply to them.
    static SIMULATING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// the state override of [`execute_overridden`], applied before the first transaction.
    static BLOCK_OVERRIDES: RefCell<Option<BTreeMap<Address, call::AccountOverride>>> = const { RefCell::new(None) };
}

/// the gas limits of simulated calls set as the block runs, as geth's `eth_simulateV1` sets
/// them: call `k` gets `min(requested[k], header.gas_limit - block gas used before k, cap - receipt
/// gas used before k)`. Then a block of calls with omitted gas runs once instead of once per call.
#[derive(Debug, Clone, Default)]
pub struct SimGasFill {
    /// The RPC gas budget left at the start of the block (`u64::MAX` for no cap).
    pub cap: u64,
    /// Per transaction: the gas the call asked for (`u64::MAX` when omitted), or `None` to keep the
    /// limit of the transaction as it is.
    pub requested: Vec<Option<u64>>,
    /// Out: the limit each filled transaction ran with (the input limit for the others).
    pub limits: Vec<u64>,
}

/// The limit of simulated transaction `index` when a fill is installed and covers it. A
/// call with a set, non-zero gas and nothing left is refused like geth (`GasLimitReached`).
fn sim_gas_for(
    index: usize,
    gas_limit: u64,
    gas_so_far: impl FnOnce() -> (u64, u64),
) -> Result<Option<u64>, ExecError> {
    SIM_GAS_FILL.with(|f| {
        let mut f = f.borrow_mut();
        let Some(fill) = f.as_mut() else {
            return Ok(None);
        };
        let Some(Some(req)) = fill.requested.get(index).copied() else {
            return Ok(None);
        };
        let (block_used, receipts_used) = gas_so_far();
        let left = gas_limit
            .saturating_sub(block_used)
            .min(fill.cap.saturating_sub(receipts_used));
        if req != u64::MAX && req > left && left == 0 {
            return Err(ExecError::GasLimitReached { index });
        }
        let gas = req.min(left);
        if let Some(l) = fill.limits.get_mut(index) {
            *l = gas;
        }
        Ok(Some(gas))
    })
}

/// Clears the gas fill when [`execute_simulated_filled`] returns, also on an error.
struct SimGasFillGuard;

impl Drop for SimGasFillGuard {
    fn drop(&mut self) {
        SIM_GAS_FILL.with(|f| f.borrow_mut().take());
    }
}

/// Rule B7: whether the signer of block `number` accepts a transaction of type `ty`.
/// geth-XDC `MakeSigner` (`core/types/transaction_signing.go:41-60` at `conformance/PIN`) picks
/// the Cancun or Prague signer first, then, on an XDC chain, the London signer only from
/// `Eip1559Block` and the EIP-155 signer before it. The EIP-155 signer refuses every typed
/// transaction (`ErrTxTypeNotSupported`), so on an XDC chain a type 1 or 2 transaction before
/// `Eip1559Block` makes the block invalid, even between `londonBlock` and `Eip1559Block`.
/// Only the Prague signer knows a type 4 (EIP-7702) transaction; every earlier signer refuses it,
/// and geth recovers the sender of every transaction before routing it, so a set-code transaction
/// to 0x89 or 0x91-0x94 (which never reaches revm's own fork check) also makes the block invalid.
/// Ethereum rules keep the upstream order (Berlin, London), checked elsewhere.
pub fn signer_admits(spec: &ChainSpec, number: u64, timestamp: u64, ty: u8) -> bool {
    if spec.ethereum_rules {
        return true;
    }
    match ty {
        1 | 2 => {
            spec.is_prague_at(number, timestamp)
                || spec.is_cancun_at(number, timestamp)
                || spec.is_eip1559(number)
        }
        4 => spec.is_prague_at(number, timestamp),
        _ => true,
    }
}

struct SimFlagsGuard;

impl SimFlagsGuard {
    fn apply(flags: SimFlags) -> Self {
        SIM_FLAGS.with(|c| c.set(flags));
        SIMULATING.with(|c| c.set(true));
        Self
    }
}

impl Drop for SimFlagsGuard {
    fn drop(&mut self) {
        SIM_FLAGS.with(|c| c.set(SimFlags::default()));
        SIMULATING.with(|c| c.set(false));
        PRECOMPILE_MOVES.with(|c| c.borrow_mut().clear());
        SIM_BLOB_BASE_FEE.with(|c| c.set(None));
    }
}

/// Install precompile relocations for the next simulated block (ethereum_rules).
pub fn set_sim_precompile_moves(moves: Vec<(Address, Address)>) {
    PRECOMPILE_MOVES.with(|c| *c.borrow_mut() = moves);
}

/// geth `BlockOverrides.BlobBaseFee` for the next simulated block. `None` keeps the price from `excessBlobGas`.
pub fn set_sim_blob_base_fee(fee: Option<u128>) {
    SIM_BLOB_BASE_FEE.with(|c| c.set(fee));
}

/// Opt-in per-transaction historical state. Default off: no extra rows are written.
pub fn set_tx_state_history(on: bool) {
    TX_STATE_HIST.store(on, Ordering::Relaxed);
}

/// Whether `--history.tx-state` is on.
pub fn tx_state_history() -> bool {
    TX_STATE_HIST.load(Ordering::Relaxed)
}

/// `--store-reward`: [`BlockOutcome::reward`] carries the record of each paying block. Default off.
pub fn set_store_reward(on: bool) {
    STORE_REWARD.store(on, Ordering::Relaxed);
}

pub use tx::{Tx, TxError};
pub use witness::{
    export as export_witness, replay as replay_witness, Witness, WitnessError,
    VERSION as WITNESS_VERSION,
};

use alloy_primitives::{address, keccak256, Address, Bloom, Bytes, B256, U256};
use alloy_rlp::Decodable;
use alloy_trie::root::ordered_trie_root_encoded;
use live::{LiveHooks, LiveTxOutcome};
use overlay::Overlay;
use revm::{
    context::{result::EVMError, ContextSetters, TxEnv},
    context_interface::{
        either::Either, result::ExecutionResult, transaction::SignedAuthorization, JournalTr,
    },
    handler::Handler,
    inspector::InspectorHandler,
    primitives::TxKind,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use trace::{Frame, StructResult, TraceKind, TxTrace, TxTracer};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::{
    chain::{self, BlockReader, SignTxCounter},
    reward::{self, tiered, v1 as reward_v1, v2 as reward_v2, Holders, RewardWindow, Rule},
    v2::epoch_switch,
    verify::{
        Body, BodyError, BodyVerifier, Context as VerifyContext, Derive, HeaderError,
        HeaderVerifier,
    },
};
use xone_evm::{
    basefee::{self, BaseFeeError},
    fees::{self, block_author},
    handler::{build_evm_inspected, XdcHandler},
    journal::account_true_balance,
    route::{route, Route},
    spec::{rules_at, SpecError, XdcBlock},
    special::{apply_empty_tx, apply_sign_tx, tip_signing_wipe, Receipt, SpecialError},
};
use xone_primitives::{Header, SealError, WideBalance};
use xone_state::{
    system_contracts::{minted_record_0x9a as minted, trc21_issuer, validator_0x88},
    Missing, StateDiff, StateRead,
};

/// What block execution reads besides the parent state: the chain the block extends and the code
/// store. Every answer is about the canonical chain of the block being executed.
pub trait Env: BlockReader {
    /// This environment as a `Sync` one, when it is: parallel workers then read it directly.
    fn as_sync(&self) -> Option<&(dyn Env + Sync)> {
        None
    }
    /// The hash of canonical block `number` (BLOCKHASH).
    fn hash_of(&self, number: u64) -> Option<B256>;
    /// Whether to run block-level system operations (EIP-4788, EIP-2935, Ethereum
    /// block rewards, Prague/Amsterdam queue calls). Full blocks and `blocktest`
    /// leave this true. A `statetest` case is one transaction on the fixture
    /// pre-state and must not invent those writes.
    fn block_ops(&self) -> bool {
        true
    }
    /// The masternodes listed in the `extraData` of the V1 checkpoint header `number`
    /// (geth `GetMasternodesFromCheckpointHeader`).
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>>;
    /// Every account whose balance is above 2^256, with its true balance, in the parent state.
    fn wide_balances(&self) -> Vec<(Address, WideBalance)>;
    /// Contract code by hash.
    fn code(&self, hash: B256) -> Option<Bytes>;
    /// Persisted jumpdest analysis for `hash`. `None` analyses the code from scratch.
    fn analysis(&self, hash: B256) -> Option<Bytes> {
        let _ = hash;
        None
    }
    /// geth `GetStandbynodes` (`engine_v2/engine.go:3351-3375`) for the epoch-switch header
    /// `switch`: the candidates of the epoch's gap snapshot minus its masternodes and penalties.
    /// `None` when the snapshot is not held.
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>>;
    /// `baseFee * gasUsed` of canonical block `number`, zero when its header has no base fee (the
    /// burnt amount the tiered reward records, `engine_v2_hooks.go:967-969`).
    fn burn(&self, number: u64) -> Option<U256>;
    /// Analysed bytecode kept across blocks; `None` analyses the code at every load.
    fn code_cache(&self) -> Option<&code_cache::CodeCache> {
        None
    }
}

pub struct ExecCtx<'a, E> {
    pub parent: &'a Header,
    /// What the header verifier needs of the block's epoch (masternodes, snapshot signers).
    pub verify: &'a VerifyContext,
    pub env: &'a E,
    /// V2 only: computes the `Validators` and `Penalties` an epoch-switch header must carry, from
    /// the gap snapshot and the penalty engine. With it a V2 header goes through
    /// `HeaderVerifier::verify_derived`; without it `verify` compares with the lists in `verify`.
    pub derive: Option<Derive<'a>>,
}

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("header: {0}")]
    Header(#[from] HeaderError),
    #[error("base fee: {0}")]
    BaseFee(#[from] BaseFeeError),
    #[error("seal: {0}")]
    Seal(#[from] SealError),
    #[error("rules: {0}")]
    Spec(#[from] SpecError),
    #[error("transaction {index}: {error}")]
    Tx { index: usize, error: TxError },
    #[error("transaction {index}: gas limit reached")]
    GasLimitReached { index: usize },
    #[error("transaction {index}: {reason}")]
    Execution { index: usize, reason: String },
    #[error("transaction {index}: {error}")]
    Special { index: usize, error: SpecialError },
    #[error("state: {0}")]
    State(#[from] OverlayError),
    #[error("reward: {0}")]
    Reward(#[from] chain::Error),
    #[error("state view: {0}")]
    View(#[from] Missing),
    #[error("v2: {0}")]
    V2(#[from] xone_consensus::v2::Error),
    #[error("the extra data of block {0} has no V2 fields")]
    NoV2Fields(u64),
    #[error("the standby pool of epoch switch {0} is not available")]
    NoStandby(u64),
    #[error("the burnt fees of block {0} are not available")]
    NoBurn(u64),
    #[error("not supported by the block executor: {0}")]
    Unsupported(&'static str),
    /// EIP-7928 size constraint, geth-XDC `BlockAccessList.ValidateSize`
    /// (`core/types/bal/bal_encoding.go:96-120`): `items <= gas_limit / 2000`.
    #[error("block access list exceeds size constraint: items={items}, limit={limit}")]
    AccessListTooLarge { items: u64, limit: u64 },
    /// geth-XDC `core/state_processor.go:223-229`: from the denylist block on, a block with a
    /// listed sender or recipient is invalid. The sender is checked first.
    #[error("tx {index}: {side} {address} is blacklisted")]
    Denylisted {
        index: usize,
        address: Address,
        side: DenySide,
    },
}

/// Which address of a transaction is on the denylist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenySide {
    Sender,
    Recipient,
}

impl std::fmt::Display for DenySide {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Sender => "sender",
            Self::Recipient => "recipient",
        })
    }
}

/// The denylist rule for one transaction of block `number`: sender first, then recipient.
pub fn check_denylist(
    spec: &ChainSpec,
    number: u64,
    index: usize,
    from: Address,
    to: Option<Address>,
) -> Result<(), ExecError> {
    if !spec.is_denylist(number) {
        return Ok(());
    }
    if xone_chainspec::is_denylisted(&from) {
        return Err(ExecError::Denylisted {
            index,
            address: from,
            side: DenySide::Sender,
        });
    }
    match to {
        Some(to) if xone_chainspec::is_denylisted(&to) => Err(ExecError::Denylisted {
            index,
            address: to,
            side: DenySide::Recipient,
        }),
        _ => Ok(()),
    }
}

/// The result of executing one block.
#[derive(Debug)]
pub struct BlockOutcome {
    /// Hash of the header as given (its fields are not changed by execution).
    pub hash: B256,
    pub diff: StateDiff,
    /// Contract code deployed by the block.
    pub codes: BTreeMap<B256, Bytes>,
    pub receipts: Vec<Receipt>,
    /// `Receipt.MarshalBinary` of each receipt.
    pub receipt_encodings: Vec<Bytes>,
    /// The sign transactions of the block in block order, with the status of their own receipt:
    /// what later checkpoints count (`chain::SignTx`).
    pub signs: Vec<chain::SignTx>,
    pub gas_used: u64,
    pub bloom: Bloom,
    pub state_root: B256,
    pub receipt_root: B256,
    pub tx_root: B256,
    /// From Amsterdam: the hash of the block access list this execution built (geth
    /// `ValidateState`, `core/block_validator.go:239-253`); the caller compares it with the
    /// header's `blockAccessListHash`.
    pub bal_hash: Option<B256>,
    /// From Amsterdam: the encoded block access list this execution built.
    pub bal: Option<Bytes>,
    /// JSON form of [`Self::bal`].
    pub bal_json: Option<serde_json::Value>,
    /// Return data of each transaction, in block order (`eth_simulateV1`).
    pub outputs: Vec<Bytes>,
    /// `MaxUsedGas` of each transaction, in block order (`eth_simulateV1`).
    pub max_used: Vec<u64>,
    /// Halt reason of each transaction, when the EVM halted rather than reverted
    /// (`eth_simulateV1` `out of gas` vs an empty-payload revert).
    pub halts: Vec<Option<String>>,
    /// geth `ValidateBody` and the receipt checks of `ValidateState`, run with the receipts and
    /// roots computed above. `Err` is a block geth would refuse; the caller reports the first
    /// differing field before it reports this. Run by [`execute_block`] only: the callers of
    /// [`execute_verified`] and [`execute_unsealed`] check the body themselves or have no roots
    /// yet, and get `Ok(())`.
    pub body_check: Result<(), BodyError>,
    /// Incremental per-transaction diffs when [`tx_state_history`] is on. `None` if off.
    pub tx_diffs: Option<Vec<StateDiff>>,
    /// EIP-7685 requests this execution produced; `Some` on a Prague block under Ethereum rules
    /// only. The caller compares [`requests::requests_hash`] of it with the header.
    pub requests: Option<Vec<Bytes>>,
    /// With `--store-reward`: the reward record of a paying block (geth `--store-reward` file,
    /// amounts as decimal strings). `None` on any other block or with the flag off.
    pub reward: Option<xone_consensus::reward::Record>,
}

fn evm_error(index: usize, e: impl std::fmt::Display) -> ExecError {
    ExecError::Execution {
        index,
        reason: e.to_string(),
    }
}

/// geth `HookVerifyMNs` (F-2026-19462, geth #1988): the `validators` (M2) bytes of a V1 checkpoint
/// must be the list [`xone_consensus::v1::m2`] computes from the 0x90 randomize state of the
/// parent, which is `parent_view` here. Skipped where geth skips it: Apothem, the ignore-listed
/// checkpoints, V2 and Ethereum-layout blocks. It runs on block import, not in the header
/// verifier, because only import holds the parent's state (geth runs it again in body validation
/// for the same reason).
fn verify_checkpoint_validators<V: StateRead>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
) -> Result<(), ExecError> {
    use xone_consensus::v1::{checkpoint, double_validation::EPOCH_BLOCK_RANDOMIZE, m2};
    use xone_state::system_contracts::randomize_0x90 as r90;
    let n = header.number;
    let v1 = spec.xdpos.v2.as_ref().is_none_or(|v| n <= v.switch_block);
    if !v1
        || spec.ethereum_rules
        || header.ethereum_layout
        || n == 0
        || !n.is_multiple_of(spec.xdpos.epoch)
        || !n.is_multiple_of(EPOCH_BLOCK_RANDOMIZE)
        || spec.chain_id == 51
        || checkpoint::is_ignore_signer_check_block(spec.chain_id, n)
    {
        return Ok(());
    }
    let masternodes = checkpoint::masternodes_of(&header.extra_data)?;
    if masternodes.is_empty() {
        return Err(HeaderError::InvalidCheckpointValidators.into());
    }
    let randomize: Vec<_> = masternodes
        .iter()
        .map(|m| (r90::secrets(parent_view, *m), r90::opening(parent_view, *m)))
        .collect();
    if m2::validators(&randomize) != header.validators.as_ref() {
        return Err(HeaderError::InvalidCheckpointValidators.into());
    }
    Ok(())
}

/// Execute `header` and `body` on `parent_view`, the state after `ctx.parent`.
pub fn execute_block<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    body: &Body,
    ctx: &ExecCtx<'_, E>,
) -> Result<BlockOutcome, ExecError> {
    // geth `engine.VerifyHeader` and `eip1559.VerifyEIP1559Header`: before any state is touched.
    match (ctx.verify, ctx.derive) {
        (VerifyContext::V2(c), Some(derive)) => {
            HeaderVerifier::new(spec).verify_derived(header, ctx.parent, u64::MAX, c, derive)?
        }
        _ => HeaderVerifier::new(spec).verify(header, ctx.parent, u64::MAX, ctx.verify)?,
    }
    basefee::verify(spec, header.number, header.base_fee)?;
    verify_checkpoint_validators(spec, parent_view, header)?;
    let author = block_author(spec, header)?;
    let mut out = run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        None,
        None,
        ctx.parent,
        ctx.env,
        None,
        None,
        true,
    )?
    .ok_or(ExecError::Unsupported("a traced run"))?;
    out.body_check = BodyVerifier::new(spec).verify(header, body, &out.receipt_encodings);
    Ok(out)
}

/// [`execute_block`] for a header the caller has already verified against `parent` with
/// `HeaderVerifier::verify` (the node's `Chain::insert` does it once per block, geth
/// `insertChain` once per header), with the senders of `body.transactions` recovered ahead of
/// execution (geth `SenderCacher`, `core/blockchain.go:2526`): `senders[i]` is the sender
/// `tx::decode` recovers from transaction `i`; `None` recovers them here. Every other check of
/// `execute_block` runs. The body must have passed `BodyVerifier::verify_body` (as `Chain::insert`
/// does before it executes): its transactions root is taken from the header, not derived again.
pub fn execute_verified<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    body: &Body,
    senders: Option<&[Address]>,
    parent: &Header,
    env: &E,
) -> Result<BlockOutcome, ExecError> {
    if senders.is_some_and(|s| s.len() != body.transactions.len()) {
        return Err(ExecError::Unsupported(
            "the senders do not match the transactions",
        ));
    }
    basefee::verify(spec, header.number, header.base_fee)?;
    verify_checkpoint_validators(spec, parent_view, header)?;
    let author = block_author(spec, header)?;
    // `ValidateBody` already compared the header's transactions root with the body: it is
    // not derived a second time
    debug_assert_eq!(
        ordered_trie_root_encoded(&body.transactions),
        header.tx_root,
        "execute_verified on a body that was not verified"
    );
    run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        senders,
        Some(header.tx_root),
        parent,
        env,
        None,
        None,
        true,
    )?
    .ok_or(ExecError::Unsupported("a traced run"))
}

/// [`execute_verified`] with a pull stream: transaction *i* is recovered as the executor
/// reaches it, so later senders overlap earlier execution. `pull(txs, up_to)` must
/// append until `txs` holds index `up_to`. A bad signature is reported at that index.
pub fn execute_verified_pull<V, E, F>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    body: &Body,
    mut pull: F,
    parent: &Header,
    env: &E,
) -> Result<BlockOutcome, ExecError>
where
    V: StateRead,
    E: Env,
    F: FnMut(&mut Vec<Tx>, usize) -> Result<(), ExecError>,
{
    basefee::verify(spec, header.number, header.base_fee)?;
    verify_checkpoint_validators(spec, parent_view, header)?;
    let author = block_author(spec, header)?;
    debug_assert_eq!(
        ordered_trie_root_encoded(&body.transactions),
        header.tx_root,
        "execute_verified on a body that was not verified"
    );
    run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        None,
        Some(header.tx_root),
        parent,
        env,
        None,
        Some(&mut pull),
        true,
    )?
    .ok_or(ExecError::Unsupported("a traced run"))
}

/// The producer's execution of a block it is building: everything `execute_block` does after the
/// header checks, for a header whose roots and seal do not exist yet. `author` is the creator that the
/// seal will name. The sealed block is imported through `execute_block` in full, so no check is skipped
/// for a block that leaves the node: this only computes the roots to put in the header.
pub fn execute_unsealed<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    author: Address,
    body: &Body,
    parent: &Header,
    env: &E,
) -> Result<BlockOutcome, ExecError> {
    basefee::verify(spec, header.number, header.base_fee)?;
    run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        None,
        None,
        parent,
        env,
        None,
        None,
        true,
    )?
    .ok_or(ExecError::Unsupported("a traced run"))
}

/// `--dev.fork-tx`: the state after the first `n` transactions of the sealed block
/// `header` on `parent_view`, with the block's own environment and author. Block-level operations
/// (withdrawals, rewards, system calls, request queues) do not run: they belong to the end of the
/// block, not to a point between two transactions. The outcome's receipts are those `n`.
pub fn execute_prefix<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    body: &Body,
    n: usize,
    parent: &Header,
    env: &E,
) -> Result<BlockOutcome, ExecError> {
    let author = block_author(spec, header)?;
    let prefix = Body {
        transactions: body.transactions.iter().take(n).cloned().collect(),
        uncles: vec![],
        withdrawals: body.withdrawals.as_ref().map(|_| vec![]),
    };
    let env = NoBlockOps(env);
    run_block(
        spec,
        parent_view,
        header,
        author,
        &prefix,
        None,
        None,
        parent,
        &env,
        None,
        None,
        false,
    )?
    .ok_or(ExecError::Unsupported("a traced run"))
}

/// An [`Env`] that answers as `E` but runs no block-level operation ([`execute_prefix`]).
struct NoBlockOps<'a, E>(&'a E);

impl<E: Env> BlockReader for NoBlockOps<'_, E> {
    fn header(&self, hash: B256, number: u64) -> Option<xone_consensus::chain::HeaderView> {
        self.0.header(hash, number)
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<chain::SignTx>> {
        self.0.sign_txs(hash, number)
    }
}

impl<E: Env> Env for NoBlockOps<'_, E> {
    fn hash_of(&self, number: u64) -> Option<B256> {
        self.0.hash_of(number)
    }
    fn block_ops(&self) -> bool {
        false
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.0.masternodes_at(checkpoint)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.0.wide_balances()
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        self.0.code(hash)
    }
    fn analysis(&self, hash: B256) -> Option<Bytes> {
        self.0.analysis(hash)
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        self.0.standby_pool(switch)
    }
    fn burn(&self, number: u64) -> Option<U256> {
        self.0.burn(number)
    }
}

/// `overlay_getLogs`: re-execute a past block on `parent_view` with `overrides` applied
/// to the state before its first transaction, and return the logs of each transaction. Nothing
/// is verified or written; the state root is not computed.
#[allow(clippy::too_many_arguments)]
pub fn execute_overridden<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    body: &Body,
    parent: &Header,
    env: &E,
    overrides: BTreeMap<Address, call::AccountOverride>,
) -> Result<Vec<Vec<alloy_primitives::Log>>, ExecError> {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            BLOCK_OVERRIDES.with(|c| c.borrow_mut().take());
        }
    }
    /// A historical view has no trie to root: the root of an overridden run means nothing anyway.
    struct NoRoot<'a, V>(&'a V);
    impl<V: StateRead> StateRead for NoRoot<'_, V> {
        fn account(&self, a: Address) -> Option<xone_state::Account> {
            self.0.account(a)
        }
        fn storage(&self, a: Address, k: B256) -> U256 {
            self.0.storage(a, k)
        }
        fn root_with(&self, _: &StateDiff) -> Result<B256, xone_state::Missing> {
            Ok(B256::ZERO)
        }
    }
    BLOCK_OVERRIDES.with(|c| *c.borrow_mut() = Some(overrides));
    let _guard = Guard;
    let author = block_author(spec, header)?;
    let out = run_block(
        spec,
        &NoRoot(parent_view),
        header,
        author,
        body,
        None,
        None,
        parent,
        env,
        None,
        None,
        false,
    )?
    .ok_or(ExecError::Unsupported("a traced run"))?;
    Ok(out.receipts.into_iter().map(|r| r.logs).collect())
}

/// [`execute_unsealed`] with known senders, so unsigned type-2 transactions used by
/// `eth_simulateV1` (zero `v`, `r`, `s`) can still be executed.
#[allow(
    clippy::too_many_arguments,
    reason = "simulation needs independent block, sender, parent, and environment inputs"
)]
pub fn execute_simulated<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    author: Address,
    body: &Body,
    senders: &[Address],
    parent: &Header,
    env: &E,
    flags: SimFlags,
) -> Result<BlockOutcome, ExecError> {
    let _guard = SimFlagsGuard::apply(flags);
    basefee::verify(spec, header.number, header.base_fee)?;
    run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        Some(senders),
        None,
        parent,
        env,
        None,
        None,
        false,
    )?
    .ok_or(ExecError::Unsupported("a traced run"))
}

/// [`execute_simulated`] with the gas of the calls set as the block runs ([`SimGasFill`]).
/// `fill.limits` comes back with the limit each transaction ran with, so the caller can build the
/// final transactions; a run with those limits and no fill gives the same outcome.
#[allow(
    clippy::too_many_arguments,
    reason = "simulation needs independent block, sender, parent, and environment inputs"
)]
pub fn execute_simulated_filled<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    author: Address,
    body: &Body,
    senders: &[Address],
    parent: &Header,
    env: &E,
    flags: SimFlags,
    fill: &mut SimGasFill,
) -> Result<BlockOutcome, ExecError> {
    let mut f = std::mem::take(fill);
    f.limits = vec![0; body.transactions.len()];
    SIM_GAS_FILL.with(|c| *c.borrow_mut() = Some(f));
    let guard = SimGasFillGuard;
    let out = execute_simulated(
        spec,
        parent_view,
        header,
        author,
        body,
        senders,
        parent,
        env,
        flags,
    );
    if let Some(f) = SIM_GAS_FILL.with(|c| c.borrow_mut().take()) {
        *fill = f;
    }
    drop(guard);
    out
}

/// What [`trace_block`] traces and collects or streams.
struct BlockTrace<'a> {
    kind: Option<TraceKind>,
    /// The one transaction to trace; `None` traces every transaction.
    index: Option<usize>,
    out: Vec<TxTrace>,
    sink: Option<&'a mut dyn FnMut(TxTrace) -> Result<(), ExecError>>,
    cancel: Option<&'a AtomicBool>,
    live: Option<Rc<RefCell<dyn LiveHooks>>>,
    live_budget: u64,
    live_deadline: Option<Instant>,
    live_out: Vec<LiveTxOutcome>,
}

impl BlockTrace<'_> {
    fn wants(&self, index: usize) -> bool {
        self.index.is_none_or(|i| i == index)
    }

    fn cancelled(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn emit(&mut self, t: TxTrace) -> Result<(), ExecError> {
        if let Some(s) = self.sink.as_mut() {
            s(t)
        } else {
            self.out.push(t);
            Ok(())
        }
    }
}

/// geth `traceBlock` / `traceTx` (`eth/tracers/api.go`): re-executes `header` and `body` on
/// `parent_view`, the state after `parent`, and runs `kind` on transaction `index`, or on every
/// transaction; one result per traced transaction. Execution stops after the traced transaction;
/// no root is computed. A special transaction (a sign or an XDCx empty transaction) runs no EVM:
/// its call trace is its top frame with no gas used and its prestate is empty.
#[allow(clippy::too_many_arguments)]
pub fn trace_block<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    body: &Body,
    parent: &Header,
    env: &E,
    kind: TraceKind,
    index: Option<usize>,
) -> Result<Vec<TxTrace>, ExecError> {
    if index.is_some_and(|i| i >= body.transactions.len()) {
        return Err(ExecError::Unsupported("transaction index out of range"));
    }
    let author = block_author(spec, header)?;
    let mut t = BlockTrace {
        kind: Some(kind),
        index,
        out: Vec::new(),
        sink: None,
        cancel: None,
        live: None,
        live_budget: 0,
        live_deadline: None,
        live_out: Vec::new(),
    };
    run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        None,
        None,
        parent,
        env,
        Some(&mut t),
        None,
        false,
    )?;
    Ok(t.out)
}

/// [`trace_block`] for a header with no seal (`xone evm statetest --json`): `author` is the
/// fee recipient the seal would name, as in [`execute_unsealed`].
#[allow(clippy::too_many_arguments)]
pub fn trace_unsealed<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    author: Address,
    body: &Body,
    parent: &Header,
    env: &E,
    kind: TraceKind,
) -> Result<Vec<TxTrace>, ExecError> {
    let mut t = BlockTrace {
        kind: Some(kind),
        index: None,
        out: Vec::new(),
        sink: None,
        cancel: None,
        live: None,
        live_budget: 0,
        live_deadline: None,
        live_out: Vec::new(),
    };
    run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        None,
        None,
        parent,
        env,
        Some(&mut t),
        None,
        false,
    )?;
    Ok(t.out)
}

/// Re-execute a block and run `hook` on transaction `index`, or on every transaction.
///
/// `budget` caps the number of JS (or other hook) steps of the request; `deadline` aborts a hook
/// that overruns the trace timeout. The hook is reset after each transaction.
#[allow(clippy::too_many_arguments)]
pub fn trace_block_live<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    body: &Body,
    parent: &Header,
    env: &E,
    index: Option<usize>,
    hook: Rc<RefCell<dyn LiveHooks>>,
    budget: u64,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<LiveTxOutcome>, ExecError> {
    if index.is_some_and(|i| i >= body.transactions.len()) {
        return Err(ExecError::Unsupported("transaction index out of range"));
    }
    let author = block_author(spec, header)?;
    let mut t = BlockTrace {
        kind: None,
        index,
        out: Vec::new(),
        sink: None,
        cancel,
        live: Some(hook),
        live_budget: budget,
        live_deadline: deadline,
        live_out: Vec::new(),
    };
    run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        None,
        None,
        parent,
        env,
        Some(&mut t),
        None,
        false,
    )?;
    Ok(t.live_out)
}

/// Whether `raw` is the exact consensus RLP of a block access list (EIP-7928): it decodes and
/// encodes back to the same bytes (sorted, no trailing data).
pub fn is_block_access_list(raw: &[u8]) -> bool {
    bal::Bal::decode(raw).is_ok_and(|b| b.encode() == raw)
}

/// Re-execute `header`/`body` on `parent_view` and return the block access list when
/// Amsterdam is active. The caller must check the hash against the header commitment.
pub fn block_access_list<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    body: &Body,
    parent: &Header,
    env: &E,
) -> Result<Option<(B256, Bytes, serde_json::Value)>, ExecError> {
    if !spec.is_amsterdam_at(header.number, header.timestamp) {
        return Ok(None);
    }
    let author = block_author(spec, header)?;
    let out = run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        None,
        None,
        parent,
        env,
        None,
        None,
        false,
    )?
    .ok_or(ExecError::Unsupported("a traced run"))?;
    match (out.bal_hash, out.bal, out.bal_json) {
        (Some(h), Some(raw), Some(js)) => Ok(Some((h, raw, js))),
        _ => Ok(None),
    }
}

/// Like [`trace_block`], but each transaction's trace is handed to `sink` and dropped;
/// traces are not collected into a Vec. `cancel` stops the run between transactions.
#[allow(clippy::too_many_arguments)]
pub fn trace_block_each<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    body: &Body,
    parent: &Header,
    env: &E,
    kind: TraceKind,
    index: Option<usize>,
    cancel: Option<&AtomicBool>,
    sink: &mut dyn FnMut(TxTrace) -> Result<(), ExecError>,
) -> Result<(), ExecError> {
    if index.is_some_and(|i| i >= body.transactions.len()) {
        return Err(ExecError::Unsupported("transaction index out of range"));
    }
    let author = block_author(spec, header)?;
    let mut t = BlockTrace {
        kind: Some(kind),
        index,
        out: Vec::new(),
        sink: Some(sink),
        cancel,
        live: None,
        live_budget: 0,
        live_deadline: None,
        live_out: Vec::new(),
    };
    run_block(
        spec,
        parent_view,
        header,
        author,
        body,
        None,
        None,
        parent,
        env,
        Some(&mut t),
        None,
        false,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn note_tx_diff<V: StateRead, E: Env>(
    db: &Overlay<'_, V, E>,
    last: &mut StateDiff,
    out: &mut Option<Vec<StateDiff>>,
) {
    let Some(v) = out.as_mut() else {
        return;
    };
    let now = db.peek_diff();
    v.push(now.since(last));
    *last = now;
}

fn intrinsic_of(spec: &ChainSpec, header: &Header, t: &tx::Tx) -> u64 {
    let Ok(rules) = rules_at(spec, header.number, header.timestamp, header.difficulty) else {
        return 21_000;
    };
    let accounts = u64::try_from(t.access_list.len()).unwrap_or(u64::MAX);
    let slots = t
        .access_list
        .iter()
        .map(|i| u64::try_from(i.keys.len()).unwrap_or(0))
        .fold(0u64, u64::saturating_add);
    xone_evm::gas::intrinsic_gas(&rules, &t.data, t.to.is_none(), accounts, slots, None)
        .initial_total_gas()
}

/// EIP-8253: set the nonce of every listed account to one. The balance, code and storage stay; an
/// account that is missing is created with nonce one. Each account is read first, so the block
/// access list names it and records one nonce change (0 to 1) at index 0.
fn bump_zero_nonce_accounts<S: StateRead, E: Env>(
    db: &mut Overlay<'_, S, E>,
    accounts: &[Address],
) -> Result<(), ExecError> {
    for a in accounts {
        let _ = db.account(*a);
        db.set_nonce(*a, 1)?;
    }
    Ok(())
}

/// `CheckGasAmsterdam` (`core/gaspool.go:64-74`): the execution part of the limit (capped by
/// `MaxTxGas`) and the state part must each fit their dimension of the block.
fn amsterdam_fits(gas: u64, gas_limit: u64, exec_sum: u64, state_sum: u64) -> bool {
    const MAX_TX_GAS: u64 = 1 << 24;
    gas.min(MAX_TX_GAS) <= gas_limit.saturating_sub(exec_sum)
        && gas <= gas_limit.saturating_sub(state_sum)
}

/// A block body holds the consensus encoding of each transaction. geth `UnmarshalBinary` decodes
/// a type-3 (or blob-carrying type-6) payload as the transaction itself, so the EIP-4844 network
/// wrapper `type || rlp([payload, blobs, commitments, proofs])` fails there ("expected input string
/// or byte") and the block is invalid. [`tx::decode_at`] also accepts the wrapper (pool and p2p
/// delivery use it), so a body is checked here, before any decode or KZG work.
fn refuse_network_wrappers(raws: &[Bytes]) -> Result<(), ExecError> {
    match raws.iter().position(|raw| tx::is_network_wrapper(raw)) {
        Some(index) => Err(ExecError::Tx {
            index,
            error: tx::network_wrapper_in_block(),
        }),
        None => Ok(()),
    }
}

/// Callback that tops up the pending transaction list up to a given length.
type PullFn<'a> = dyn FnMut(&mut Vec<Tx>, usize) -> Result<(), ExecError> + 'a;

#[allow(
    clippy::too_many_arguments,
    reason = "the chain spec, the parent view, the block and its execution context; a struct would be a redesign of block execution"
)]
fn run_block<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    author: Address,
    body: &Body,
    senders: Option<&[Address]>,
    tx_root: Option<B256>,
    parent: &Header,
    env: &E,
    mut trace: Option<&mut BlockTrace>,
    mut pull: Option<&mut PullFn<'_>>,
    apply_probes: bool,
) -> Result<Option<BlockOutcome>, ExecError> {
    // a simulation request served earlier on this pool thread may have left its precompile moves
    // or blob price behind (`simulate`, an early `Err` of `simulate_full`); only a simulated block
    // reads them
    if !SIMULATING.with(|c| c.get()) {
        PRECOMPILE_MOVES.with(|c| c.borrow_mut().clear());
        SIM_BLOB_BASE_FEE.with(|c| c.set(None));
    }
    let number = header.number;
    let r = rules_at(spec, number, header.timestamp, header.difficulty)?;
    let eip158 = spec.eip158.is_active(number);
    let homestead = spec.homestead.is_active(number);
    let n_txs = body.transactions.len();
    refuse_network_wrappers(&body.transactions)?;
    let mut txs: Vec<Tx> = Vec::with_capacity(n_txs);
    // a pull stream yields transaction i as soon as its sender is known; the default
    // path still recovers the whole block first.
    // With a pull stream, wait until after the pre-execution work so recovery overlaps it.
    if pull.is_none() {
        fill_txs(
            &mut txs,
            n_txs.saturating_sub(1),
            body,
            senders,
            spec.chain_id,
            homestead,
            &mut pull,
        )?;
    }
    // B7: geth-XDC's signer for this block refuses the typed transactions it does not know.
    let admit = |index: usize, t: &Tx| -> Result<(), ExecError> {
        // EIP-8141: frame transactions only from Bogota.
        if t.ty == 6 && !r.bogota {
            return Err(ExecError::Tx {
                index,
                error: TxError::Type(t.ty),
            });
        }
        if !SIMULATING.with(|c| c.get()) && !signer_admits(spec, number, header.timestamp, t.ty) {
            return Err(ExecError::Tx {
                index,
                error: TxError::Type(t.ty),
            });
        }
        Ok(())
    };
    for (index, t) in txs.iter().enumerate() {
        admit(index, t)?;
    }

    // a block access list the engine verified against the header names every account and slot
    // the block reads or writes, so the read-ahead needs no guess. Any other block is guessed.
    // The list itself schedules the transactions under `--exec.parallel` (`parallel::try_run_bal`).
    let (hint, received) = match header
        .block_access_list_hash
        .and_then(|_| bal::take_hint(header.hash()))
    {
        Some((h, b)) => (Some(h), Some(b)),
        None => (None, None),
    };
    // read-only parent-state prefetch. Bounded, never writes, a miss is a normal later read.
    match &hint {
        Some(h) => warm_view(parent_view, &h.reads),
        None => prefetch_parent(parent_view, author, &txs, PREFETCH_MAX),
    }

    // bounded root worker on the immutable parent view. Hints are speculative;
    // Drop cancels and joins; finish() runs before the authoritative root.
    let mut root_task = parent_view.root_task();
    let hint_tx = |t: &xone_state::RootTask, tx: &Tx| {
        t.hint(
            std::iter::once(tx.from).chain(tx.to),
            tx.access_list
                .iter()
                .flat_map(|item| item.keys.iter().map(|k| (item.address, *k))),
        );
    };
    if let (Some(t), Some(h)) = (root_task.as_ref(), hint.as_ref()) {
        t.hint(
            std::iter::once(author).chain(h.accounts.iter().copied()),
            h.slots.iter().copied(),
        );
    } else if let Some(t) = root_task.as_ref() {
        t.hint(std::iter::once(author), std::iter::empty());
        for tx in &txs {
            hint_tx(t, tx);
        }
    }

    let mut overlay = Overlay::new(parent_view, env);
    BLOCK_OVERRIDES.with(|c| {
        for (a, o) in c.borrow().iter().flatten() {
            overlay.override_account(
                *a,
                o.balance,
                o.nonce,
                o.code.as_ref(),
                o.state.as_ref(),
                o.state_diff.as_ref(),
            );
        }
    });
    // `ApplyTIPSigningHardFork`, `core/state_processor.go:152`, `:321-327`: before the first transaction.
    if let Some(wiped) = tip_signing_wipe(spec, number) {
        overlay.delete(wiped);
        if let Some(t) = root_task.as_ref() {
            t.hint(std::iter::once(wiped), std::iter::empty());
        }
    }
    // a `--dev` block's fixtures, before its first transaction (empty on any other node)
    let dev_fix = dev_patch::patch_for(number, header.parent_hash);
    if let Some(p) = &dev_fix {
        dev_patch::apply(&mut overlay, p);
        if let Some(t) = root_task.as_ref() {
            t.hint(
                p.keys().copied(),
                p.iter()
                    .flat_map(|(a, x)| x.storage.keys().map(move |k| (*a, *k))),
            );
        }
    }
    if spec.ethereum_rules && spec.is_bogota_fork_block(parent.timestamp, header.timestamp) {
        if let Some(t) = root_task.as_ref() {
            t.hint(
                spec.zero_nonce_storage_accounts.iter().copied(),
                std::iter::empty(),
            );
        }
    }
    // geth `Process` (`core/state_processor.go`): the DAO fork block of a pro-fork chain drains
    // the DAO accounts before its first transaction
    let dao = spec.dao_fork() == Some((number, true));
    if dao {
        overlay.dao_drain(eip158)?;
        if let Some(t) = root_task.as_ref() {
            t.hint(
                xone_chainspec::dao::DAO_DRAIN
                    .into_iter()
                    .chain([xone_chainspec::dao::DAO_REFUND]),
                std::iter::empty(),
            );
        }
    }
    let amsterdam = spec.is_amsterdam_at(number, header.timestamp);
    let mut bal = amsterdam.then(Bal::default);
    // EIP-4788 / EIP-2935 under Ethereum rules run through the EVM once it is built (below);
    // XDC has no EIP-4788 and keeps the native EIP-2935 path (geth-XDC `PreExecution`).
    if env.block_ops() && !spec.ethereum_rules && spec.is_prague_at(number, header.timestamp) {
        let slot = ring_slot(number - 1);
        let before = overlay.slot(HISTORY, slot);
        prague_pre_execution(spec, &mut overlay, env, number, header.parent_hash)?;
        // EIP-7928: the system call is block access index 0 (`core/state_processor.go:589-664`).
        if let Some(b) = bal.as_mut() {
            if before == overlay.slot(HISTORY, slot) {
                b.storage_read(HISTORY, slot);
            } else {
                b.storage_write(0, HISTORY, slot, header.parent_hash);
            }
        }
    }
    // `getCoinbaseOwner`, `core/state_processor.go:103`, `:182`: the fee owner is read before the loop, from the parent state.
    let owner = if r.fee_to_owner {
        validator_0x88::candidate_owner(parent_view, author)
    } else {
        None
    };
    // canonical v3 (`coinbaseOwnerPerTxBlock`, Apothem 83,600,000): `GetOwner(coinbase)`
    // before each transaction on the live state (`ApplyTransactionWithEVM`); runs serially.
    let owner_per_tx = r.fee_to_owner && spec.coinbase_owner_per_tx.is_active(number);
    let block = XdcBlock {
        number,
        timestamp: header.timestamp,
        beneficiary: author,
        gas_limit: header.gas_limit,
        difficulty: header.difficulty,
        base_fee: header
            .base_fee
            .map(u64::try_from)
            .transpose()
            .map_err(|_| ExecError::Unsupported("base fee above 2^64"))?,
        prevrandao: Some(header.mix_digest),
        excess_blob_gas: header.excess_blob_gas,
        blob_base_fee: SIM_BLOB_BASE_FEE.with(|c| c.get()),
        slot_num: header.slot_number.unwrap_or(0),
    };
    let tracer = match trace.as_deref() {
        Some(b) if b.live.is_some() => match b.live.clone() {
            Some(hook) => TxTracer::new(b.kind).with_live(hook, b.live_budget, b.live_deadline),
            None => TxTracer::new(b.kind),
        },
        other => TxTracer::new(other.and_then(|t| t.kind)),
    };
    let mut evm = build_evm_inspected(overlay, spec, r.clone(), &block, owner, tracer);
    // geth `ProcessBeaconBlockRoot` / `ProcessParentBlockHash` (`core/state_processor.go:552-...`):
    // unchecked system calls at block access index 0; a failed call keeps its reads only.
    if env.block_ops() && spec.ethereum_rules {
        let cancun = spec.is_cancun_at(number, header.timestamp);
        let prague = spec.is_prague_at(number, header.timestamp);
        if bal.is_some() {
            evm.ctx.journaled_state.db_and_state_mut().0.record();
        }
        // EIP-8253: the Bogota fork block sets the nonce of each listed account to one, before the
        // system calls and every transaction (`zero_nonce_storage_accounts.py`).
        if spec.is_bogota_fork_block(parent.timestamp, header.timestamp) {
            bump_zero_nonce_accounts(
                evm.ctx.journaled_state.db_and_state_mut().0,
                &spec.zero_nonce_storage_accounts,
            )?;
        }
        if let (true, Some(root)) = (cancun, header.parent_beacon_root) {
            system_call_unchecked(
                &mut evm,
                BEACON_ROOTS,
                Bytes::copy_from_slice(root.as_slice()),
                eip158,
            )?;
        }
        if prague {
            system_call_unchecked(
                &mut evm,
                HISTORY,
                Bytes::copy_from_slice(header.parent_hash.as_slice()),
                eip158,
            )?;
        }
        let adopted = std::mem::take(&mut evm.ctx.journaled_state.adopted);
        if let Some(b) = bal.as_mut() {
            let db = evm.ctx.journaled_state.db_and_state_mut().0;
            db.forget_account(bal::SYSTEM_ADDRESS);
            finalise_bal(b, 0, db, BTreeMap::new(), &adopted)?;
        }
    }
    let sim_flags = SIM_FLAGS.with(|c| c.get());
    if sim_flags.disable_nonce_check {
        evm.ctx.cfg.disable_nonce_check = true;
    }
    if sim_flags.disable_eip3607 {
        evm.ctx.cfg.disable_eip3607 = true;
    }
    if sim_flags.disable_base_fee {
        evm.ctx.cfg.disable_base_fee = true;
    }
    if sim_flags.disable_tx_gas_cap {
        evm.ctx.cfg.tx_gas_limit_cap = Some(u64::MAX);
    }
    PRECOMPILE_MOVES.with(|c| {
        let moves = c.borrow();
        if !moves.is_empty() {
            evm.precompiles.apply_moves(&moves);
        }
    });
    // geth-XDC `BigBalance` (`core/state/state_object.go`): the journal carries the true balance of
    // every wide account in a side map that lives for the whole block (`xone_evm::journal`).
    for (a, w) in env.wide_balances() {
        evm.ctx.journaled_state.side.insert(a, w);
    }

    // TRC21 token fees: the capacity of every registered token is read once from the state before the
    // block and drawn down as the block executes (`core/state_processor.go:184-191`).
    let issuer = trc21_issuer::issuer(spec);
    let mut tokens_fee = trc21_issuer::capacities(parent_view, issuer);
    let mut fee_updated: BTreeMap<Address, U256> = BTreeMap::new();
    // the probe environment of an apply-token transaction, built for the first one
    let mut probe_head: Option<apply_token::ProbeHead> = None;
    let mut total_fee_used = U256::ZERO;
    let token_price = fees::trc21_gas_price(spec, number);

    // Parallel execution needs the whole block; the serial path pulls each transaction as
    // recovery finishes, so the later senders overlap the earlier execution.
    if pull.is_some() && n_txs > 0 {
        let already = txs.len();
        fill_txs(
            &mut txs,
            if parallel::enabled() && trace.is_none() && !sim_flags.disable_nonce_check {
                n_txs.saturating_sub(1)
            } else {
                already.saturating_sub(1) // keep what we have; more in the loop
            },
            body,
            senders,
            spec.chain_id,
            homestead,
            &mut pull,
        )?;
        for (index, t) in txs.iter().enumerate().skip(already.saturating_sub(0)) {
            if index < already {
                continue;
            }
            admit(index, t)?;
        }
        if hint.is_none() {
            prefetch_parent(parent_view, author, &txs, PREFETCH_MAX);
        }
        if let (Some(t), None) = (root_task.as_ref(), hint.as_ref()) {
            for tx in txs.iter().skip(already) {
                hint_tx(t, tx);
            }
        }
    }
    let mut receipts: Vec<Receipt> = Vec::with_capacity(n_txs);
    let mut outputs: Vec<Bytes> = Vec::with_capacity(n_txs);
    let mut max_used: Vec<u64> = Vec::with_capacity(n_txs);
    let mut halts: Vec<Option<String>> = Vec::with_capacity(n_txs);
    let mut used = 0u64;
    // EIP-8037 two-dimensional block gas (`core/gaspool.go:92-148`): the block uses the larger of the
    // execution and state sums; the receipts carry the sum of what each transaction paid.
    let (mut exec_sum, mut state_sum) = (0u64, 0u64);
    // Accounts a special transaction changed since the last `Finalise` and their nonce before it:
    // the sign path finalises without the access list (`core/state_processor.go:886`, rules without
    // Amsterdam), so its change is recorded by the next transaction's finalise, or the post phase.
    let mut pending: BTreeMap<Address, u64> = BTreeMap::new();
    let mut tx_diffs = tx_state_history().then(Vec::new);
    let mut last_tx_diff = StateDiff::default();
    let mut skipped_serial = false;
    let sim_active = sim_flags.disable_nonce_check
        || sim_flags.disable_eip3607
        || sim_flags.disable_base_fee
        || PRECOMPILE_MOVES.with(|c| !c.borrow().is_empty())
        || SIM_GAS_FILL.with(|c| c.borrow().is_some())
        || BLOCK_OVERRIDES.with(|c| c.borrow().is_some());
    // a patched dev block runs sequentially: speculation reads the parent view, not the patch
    // a historical balance patch is applied by the serial loop only
    let patched = txs
        .iter()
        .any(|t| xone_chainspec::historical_balance(number, t.from).is_some());
    if parallel::enabled()
        && trace.is_none()
        && !sim_active
        && dev_fix.is_none()
        && !dao
        && !patched
        && !owner_per_tx
    {
        let db = evm.ctx.journaled_state.db_and_state_mut().0;
        if let (Some(b), Some(list)) = (bal.as_mut(), received.as_ref()) {
            // an Amsterdam block with its verified access list; a fallback runs serially
            if let Some(done) = parallel::try_run_bal(
                spec,
                parent_view,
                header,
                &txs,
                env,
                &r,
                &block,
                owner,
                eip158,
                list,
                b,
                db,
            )? {
                receipts = done.receipts;
                used = done.used;
                exec_sum = done.regular;
                state_sum = done.state;
                for x in done.bals {
                    b.absorb(x);
                }
                if let Some(v) = tx_diffs.as_mut() {
                    *v = done.tx_diffs;
                }
                outputs = done.outputs;
                max_used = done.max_used;
                halts = done.halts;
                skipped_serial = true;
            }
        } else {
            match parallel::try_run(
                spec,
                parent_view,
                header,
                &txs,
                env,
                &r,
                &block,
                owner,
                eip158,
                db,
            ) {
                Ok(Some(done)) => {
                    receipts = done.receipts;
                    used = done.used;
                    if let Some(v) = tx_diffs.as_mut() {
                        *v = done.tx_diffs;
                    }
                    outputs = done.outputs;
                    max_used = done.max_used;
                    halts = done.halts;
                    skipped_serial = true;
                }
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }
    }
    if !skipped_serial {
        for index in 0..n_txs {
            fill_txs(
                &mut txs,
                index,
                body,
                senders,
                spec.chain_id,
                homestead,
                &mut pull,
            )?;
            if txs.len() == index + 1 {
                admit(index, &txs[index])?;
                if hint.is_none() {
                    prefetch_parent(parent_view, author, &txs[index..index + 1], PREFETCH_MAX);
                }
                if let (Some(t), None) = (root_task.as_ref(), hint.as_ref()) {
                    hint_tx(t, &txs[index]);
                }
            }
            let t = &txs[index];
            if trace.as_ref().is_some_and(|b| b.cancelled()) {
                return Err(ExecError::Unsupported("request cancelled"));
            }
            // only `eth_simulateV1` installs a fill; block import keeps `t` as it is.
            let filled;
            let gas_so_far = || {
                let block = if amsterdam {
                    exec_sum.max(state_sum)
                } else {
                    used
                };
                (block, receipts.iter().map(|r| r.gas_used).sum::<u64>())
            };
            let t = match sim_gas_for(index, header.gas_limit, gas_so_far)? {
                Some(gas) => {
                    filled = Tx { gas, ..t.clone() };
                    &filled
                }
                None => t,
            };
            check_denylist(spec, number, index, t.from, t.to)?;
            if owner_per_tx {
                let db = evm.ctx.journaled_state.db_and_state_mut().0;
                evm.ctx.chain.fee_owner = validator_0x88::candidate_owner(&*db, author);
            }
            // geth `Process`: the apply-token probes before the transaction, on a copy of the
            // state so far, called with the chain's current header (the parent)
            if apply_probes && apply_token::applies(spec, number, t) {
                if probe_head.is_none() {
                    probe_head = Some(apply_token::ProbeHead::of(spec, parent)?);
                }
                if let Some(head) = probe_head.as_ref() {
                    let db = evm.ctx.journaled_state.db_and_state_mut().0;
                    apply_token::check_in_block(spec, head, db, t)
                        .map_err(|reason| ExecError::Execution { index, reason })?;
                }
            }
            let traced = trace
                .as_deref()
                .filter(|b| b.wants(index))
                .and_then(|b| b.kind);
            // a special transaction runs no EVM: its trace is its bare top frame / an empty prestate
            if let (Some(kind), Route::SignTx | Route::XdcxEmpty) = (traced, route(&r, t.to)) {
                if let Some(b) = trace.as_deref_mut() {
                    b.emit(match kind {
                        TraceKind::Call { .. } => TxTrace::Call(Frame {
                            kind: "CALL",
                            from: t.from,
                            to: t.to,
                            value: Some(t.value),
                            gas: t.gas,
                            input: t.data.clone(),
                            output: Some(Bytes::new()),
                            ..Frame::default()
                        }),
                        TraceKind::Prestate(cfg) => TxTrace::Prestate {
                            pre: BTreeMap::new(),
                            post: cfg.diff_mode.then(BTreeMap::new),
                        },
                        TraceKind::Struct(_) => TxTrace::Struct(StructResult::default()),
                        TraceKind::Opcodes => TxTrace::Opcodes(trace::OpcodeSummary::default()),
                        TraceKind::Console => TxTrace::Console(console::ConsoleTrace::default()),
                        TraceKind::Keccak => TxTrace::Keccak(BTreeMap::new()),
                        TraceKind::Erc7562(_) => TxTrace::Erc7562(erc7562::Erc7562Frame {
                            call: Frame {
                                kind: "CALL",
                                from: t.from,
                                to: t.to,
                                value: Some(t.value),
                                gas: t.gas,
                                input: t.data.clone(),
                                output: Some(Bytes::new()),
                                ..Frame::default()
                            },
                            ..Default::default()
                        }),
                    })?;
                }
            }
            let live_special = trace
                .as_ref()
                .is_some_and(|b| b.live.is_some() && b.wants(index))
                && matches!(route(&r, t.to), Route::SignTx | Route::XdcxEmpty);
            if live_special {
                let outcome = LiveTxOutcome {
                    typ: "CALL",
                    from: t.from,
                    to: t.to,
                    input: t.data.clone(),
                    gas: t.gas,
                    gas_used: 0,
                    gas_price: t.gas_price,
                    value: t.value,
                    block: header.number,
                    output: Bytes::new(),
                    error: None,
                    intrinsic_gas: 0,
                    block_hash: header.hash(),
                    tx_index: index,
                    tx_hash: keccak256(&body.transactions[index]),
                    coinbase: author,
                    result: serde_json::Value::Null,
                };
                let out = evm
                    .inspector
                    .live_finish(&mut evm.ctx, outcome)
                    .map_err(|e| ExecError::Execution {
                        index,
                        reason: format!("JS tracer: {e}"),
                    })?;
                if let Some(b) = trace.as_deref_mut() {
                    b.live_out.push(out);
                }
            }
            let bal_index = u32::try_from(index + 1).unwrap_or(u32::MAX);
            if let Some(f) = &t.frame {
                // EIP-8141 (Bogota): EELS `process_frame_transaction`.
                let frame_err = |error| ExecError::Tx {
                    index,
                    error: TxError::Frame(error),
                };
                let checked = xone_evm::frame::validate(f).map_err(frame_err)?;
                // `check_block_gas_capacity`: the frames' exact budgets in each dimension
                let exec_res = (checked.intrinsic.execution + checked.execution_grant)
                    .max(checked.intrinsic.calldata_floor);
                if exec_res > header.gas_limit.saturating_sub(exec_sum)
                    || checked.state_reservation > header.gas_limit.saturating_sub(state_sum)
                {
                    return Err(frame_err(xone_evm::frame::FrameError::BlockGas));
                }
                evm.ctx.journaled_state.db_and_state_mut().0.record();
                evm.ctx.chain.token_fee = None;
                let run =
                    xone_evm::frame_exec::run(&mut evm, f, &checked).map_err(|e| match e {
                        xone_evm::frame_exec::RunError::Invalid(error) => frame_err(error),
                        xone_evm::frame_exec::RunError::Evm(EVMError::Database(e)) => {
                            ExecError::State(e)
                        }
                        xone_evm::frame_exec::RunError::Evm(other) => evm_error(index, other),
                    })?;
                let state = evm.ctx.journaled_state.finalize();
                let true_balances: BTreeMap<Address, WideBalance> = state
                    .iter()
                    .map(|(a, acct)| {
                        (
                            *a,
                            account_true_balance(acct, evm.ctx.journaled_state.side.get(a)),
                        )
                    })
                    .collect();
                let touched: Vec<Address> = state.keys().copied().collect();
                let db = evm.ctx.journaled_state.db_and_state_mut().0;
                db.commit(state, |a, _| true_balances[a].clone(), eip158)?;
                if let Some(t) = root_task.as_ref() {
                    t.hint(touched.iter().copied(), std::iter::empty());
                }
                let gone: Vec<Address> = touched
                    .into_iter()
                    .filter(|a| db.account(*a).is_none())
                    .collect();
                for a in gone {
                    evm.ctx.journaled_state.side.forget(&a);
                }
                used += run.gas_used;
                exec_sum += run.block_exec;
                state_sum += run.block_state;
                let adopted = std::mem::take(&mut evm.ctx.journaled_state.adopted);
                if let Some(b) = bal.as_mut() {
                    let db = evm.ctx.journaled_state.db_and_state_mut().0;
                    finalise_bal(b, bal_index, db, std::mem::take(&mut pending), &adopted)?;
                }
                let receipt = Receipt::frame(
                    used,
                    run.gas_used,
                    xone_evm::special::FrameTxReceipt {
                        payer: run.payer,
                        frames: run.receipts,
                    },
                );
                outputs.push(Bytes::new());
                max_used.push(run.gas_used);
                halts.push(None);
                receipts.push(receipt);
                let db = evm.ctx.journaled_state.db_and_state_mut().0;
                note_tx_diff(db, &mut last_tx_diff, &mut tx_diffs);
                continue;
            }
            // `RouteTransaction`, `core/state_processor.go:856-872`, used at `:235-258`.
            match route(&r, t.to) {
                Route::SignTx => {
                    let db = evm.ctx.journaled_state.db_and_state_mut().0;
                    let state_nonce = db.account(t.from).map_or(0, |a| a.nonce);
                    let cumulative = if amsterdam {
                        exec_sum.max(state_sum)
                    } else {
                        used
                    };
                    pending.clear();
                    pending.insert(t.from, state_nonce);
                    let (nonce, receipt) =
                        apply_sign_tx(spec, number, state_nonce, t.nonce, cumulative)
                            .map_err(|error| ExecError::Special { index, error })?;
                    db.set_nonce(t.from, nonce)?;
                    outputs.push(Bytes::new());
                    max_used.push(receipt.gas_used);
                    halts.push(None);
                    receipts.push(receipt);
                    note_tx_diff(db, &mut last_tx_diff, &mut tx_diffs);
                }
                Route::XdcxEmpty if amsterdam => {
                    return Err(ExecError::Unsupported(
                        "an XDCx empty transaction in Amsterdam",
                    ));
                }
                Route::XdcxEmpty => {
                    let to =
                        t.to.ok_or(ExecError::Unsupported("empty transaction without a target"))?;
                    let receipt = apply_empty_tx(spec, number, to, used)
                        .map_err(|error| ExecError::Special { index, error })?;
                    outputs.push(Bytes::new());
                    max_used.push(receipt.gas_used);
                    halts.push(None);
                    receipts.push(receipt);
                    let db = evm.ctx.journaled_state.db_and_state_mut().0;
                    note_tx_diff(db, &mut last_tx_diff, &mut tx_diffs);
                }
                Route::RandomizeTx | Route::Evm => {
                    // a value or fee wider than 256 bits decodes (saturated) only to a target that
                    // may skip fees ([`tx::has_wide_field`]); in the EVM geth refuses it before
                    // `buyGas` (`ErrFeeCapVeryHigh`, `ErrTipVeryHigh`, `ErrUint256Overflow`)
                    let saturated = t.value == U256::MAX
                        || t.gas_price == U256::MAX
                        || t.priority_fee == Some(U256::MAX);
                    if saturated
                        && body
                            .transactions
                            .get(index)
                            .is_some_and(|raw| tx::has_wide_field(raw))
                    {
                        return Err(ExecError::Tx {
                            index,
                            error: TxError::Rlp("value or fee wider than 256 bits".into()),
                        });
                    }
                    // `applyHistoricalBalanceBypass`, canonical `core/state_processor.go:439`: for
                    // 60 mainnet blocks the sender's balance is set before its transaction
                    if let Some(b) = xone_chainspec::historical_balance(number, t.from)
                        .filter(|_| !r.ethereum_rules)
                    {
                        let db = evm.ctx.journaled_state.db_and_state_mut().0;
                        db.override_account(t.from, Some(b), None, None, None, None);
                    }
                    // `gp.SubGas(msg.GasLimit)`, `core/state_transition.go`: the pool must hold the whole limit;
                    // from Amsterdam `CheckGasAmsterdam` (`core/gaspool.go:64-74`): the execution part (the
                    // limit capped by `MaxTxGas`) and the state part must each fit their dimension.
                    let fits = if amsterdam {
                        amsterdam_fits(t.gas, header.gas_limit, exec_sum, state_sum)
                    } else {
                        t.gas <= header.gas_limit.saturating_sub(used)
                    };
                    if !fits {
                        return Err(ExecError::GasLimitReached { index });
                    }
                    if amsterdam {
                        evm.ctx.journaled_state.db_and_state_mut().0.record();
                    }
                    // `preCheck` (`core/state_transition.go`): tip against fee cap at full width,
                    // before the fields are narrowed or repriced for a TRC21 token call
                    if let Some(tip) = t.priority_fee.filter(|_| t.tip_above_fee_cap()) {
                        return Err(ExecError::Execution {
                            index,
                            reason: format!(
                                "max priority fee per gas higher than max fee per gas: address {:#x}, maxPriorityFeePerGas: {}, maxFeePerGas: {}",
                                t.from,
                                tip,
                                t.gas_price
                            ),
                        });
                    }
                    // `ApplyTRC21TokenFee`, `core/state_processor.go:977-993`
                    let token =
                        t.to.and_then(|to| tokens_fee.get(&to).map(|capacity| (to, *capacity)));
                    let mut env = tx_env(spec, t);
                    if token.is_some() {
                        // geth `TransactionToMessage` replaces only `msg.GasPrice` with the token
                        // price; `preCheck` still tests the transaction's own fee cap and tip
                        // (`ErrTipAboveFeeCap`, `ErrFeeCapTooLow`), so run those checks first, as
                        // for any other call. With `token_fee` set, the handler then never compares
                        // the token price with the base fee (geth only sizes the capacity with it).
                        evm.ctx.chain.token_fee = None;
                        evm.ctx.set_tx(env.clone());
                        XdcHandler::<Overlay<'_, V, E>, TxTracer>::default()
                            .validate_env(&mut evm)
                            .map_err(|e| evm_error(index, e))?;
                        env.gas_price = token_price;
                        env.gas_priority_fee = env.gas_priority_fee.map(|_| token_price);
                    }
                    evm.ctx.chain.token_fee = token.map(|(_, capacity)| capacity);
                    evm.ctx.set_tx(env);
                    let mut handler = XdcHandler::<Overlay<'_, V, E>, TxTracer>::default();
                    let live_this = trace
                        .as_ref()
                        .is_some_and(|b| b.live.is_some() && b.wants(index));
                    let inspect = (traced.is_some() && evm.inspector.inspects()) || live_this;
                    let result = if inspect {
                        handler.inspect_run(&mut evm)
                    } else {
                        handler.run(&mut evm)
                    }
                    .map_err(|e| match e {
                        EVMError::Database(e) => ExecError::State(e),
                        other => evm_error(index, other),
                    })?;
                    let (gas, split, success, logs, output, halt) = match result {
                        ExecutionResult::Success {
                            gas, logs, output, ..
                        } => (gas.tx_gas_used(), gas, true, logs, output.into_data(), None),
                        ExecutionResult::Revert { gas, output, .. } => {
                            (gas.tx_gas_used(), gas, false, vec![], output, None)
                        }
                        ExecutionResult::Halt { gas, reason, .. } => (
                            gas.tx_gas_used(),
                            gas,
                            false,
                            vec![],
                            Bytes::new(),
                            Some(crate::call::halt_text(&reason)),
                        ),
                    };
                    let state = evm.ctx.journaled_state.finalize();
                    if let (Some(kind), Some(b)) = (traced, trace.as_deref_mut()) {
                        b.emit(match kind {
                            TraceKind::Call { .. }
                            | TraceKind::Struct(_)
                            | TraceKind::Opcodes
                            | TraceKind::Console
                            | TraceKind::Keccak
                            | TraceKind::Erc7562(_) => evm
                                .inspector
                                .finish(t.gas, gas, !success, output.clone())
                                .ok_or(ExecError::Unsupported("a call trace without a frame"))?,
                            TraceKind::Prestate(cfg) => trace::prestate(
                                evm.ctx.journaled_state.db_and_state_mut().0,
                                &state,
                                cfg,
                                evm.ctx.block.beneficiary,
                            )?,
                        })?;
                    }
                    if live_this {
                        let error = if success {
                            None
                        } else {
                            halt.clone()
                                .or_else(|| Some("execution reverted".to_owned()))
                        };
                        let outcome = LiveTxOutcome {
                            typ: if t.to.is_none() { "CREATE" } else { "CALL" },
                            from: t.from,
                            to: t.to,
                            input: t.data.clone(),
                            gas: t.gas,
                            gas_used: gas,
                            gas_price: t.gas_price,
                            value: t.value,
                            block: header.number,
                            output: output.clone(),
                            error,
                            intrinsic_gas: intrinsic_of(spec, header, t),
                            block_hash: header.hash(),
                            tx_index: index,
                            tx_hash: keccak256(&body.transactions[index]),
                            coinbase: author,
                            result: serde_json::Value::Null,
                        };
                        let out =
                            evm.inspector
                                .live_finish(&mut evm.ctx, outcome)
                                .map_err(|e| ExecError::Execution {
                                    index,
                                    reason: format!("JS tracer: {e}"),
                                })?;
                        if let Some(b) = trace.as_deref_mut() {
                            b.live_out.push(out);
                        }
                    }
                    let true_balances: BTreeMap<Address, WideBalance> = state
                        .iter()
                        .map(|(a, acct)| {
                            (
                                *a,
                                account_true_balance(acct, evm.ctx.journaled_state.side.get(a)),
                            )
                        })
                        .collect();
                    let touched: Vec<Address> = state.keys().copied().collect();
                    let db = evm.ctx.journaled_state.db_and_state_mut().0;
                    db.commit(state, |a, _| true_balances[a].clone(), eip158)?;
                    if let Some(t) = root_task.as_ref() {
                        t.hint(touched.iter().copied(), std::iter::empty());
                    }
                    let gone: Vec<Address> = touched
                        .into_iter()
                        .filter(|a| db.account(*a).is_none())
                        .collect();
                    for a in gone {
                        evm.ctx.journaled_state.side.forget(&a);
                    }
                    // `SettleTRC21TokenFee`, `core/state_processor.go:999-1010`
                    if let Some((token, capacity)) = token {
                        let db = evm.ctx.journaled_state.db_and_state_mut().0;
                        if !success {
                            pay_fee_on_failure(db, t.from, token);
                        }
                        let fee = U256::from(gas) * U256::from(token_price);
                        let left = capacity.checked_sub(fee).ok_or(ExecError::Unsupported(
                            "a TRC21 fee above the token capacity",
                        ))?;
                        tokens_fee.insert(token, left);
                        fee_updated.insert(token, left);
                        total_fee_used += fee;
                    }
                    used += gas;
                    exec_sum += split.block_regular_gas_used();
                    state_sum += split.block_state_gas_used();
                    let adopted = std::mem::take(&mut evm.ctx.journaled_state.adopted);
                    if let Some(b) = bal.as_mut() {
                        let db = evm.ctx.journaled_state.db_and_state_mut().0;
                        finalise_bal(b, bal_index, db, std::mem::take(&mut pending), &adopted)?;
                    }
                    let mut receipt = Receipt::new(t.ty, success, used, gas, logs);
                    if !spec.byzantium.is_active(number) {
                        let db = evm.ctx.journaled_state.db_and_state_mut().0;
                        receipt.post_state =
                            Some(StateRead::root_with(parent_view, &db.peek_diff())?);
                    }
                    outputs.push(output);
                    max_used.push(split.total_gas_spent());
                    halts.push(halt);
                    receipts.push(receipt);

                    let db = evm.ctx.journaled_state.db_and_state_mut().0;
                    note_tx_diff(db, &mut last_tx_diff, &mut tx_diffs);
                }
            }
            if trace.as_deref().is_some_and(|b| b.index == Some(index)) {
                return Ok(None);
            }
        }
    } // !skipped_serial
    if trace.is_some() {
        return Ok(None);
    }

    {
        let db = evm.ctx.journaled_state.db_and_state_mut().0;
        // EIP-7928 post-execution phase, index `n + 1`: withdrawals and the
        // EIP-7002 / EIP-7251 queue calls. Record reads from here so
        // `finalise_bal` sees them; the rewards after it are not listed.
        if bal.is_some() {
            db.record();
        }
        // `UpdateTRC21Fee`, `core/state/trc21_reader.go:135-148`: after the loop, before `Finalize`.
        if !fee_updated.is_empty() {
            for (token, capacity) in &fee_updated {
                db.set_slot(issuer, trc21_issuer::capacity_slot(*token), *capacity);
            }
            db.debit(issuer, total_fee_used, eip158)?;
        }
        apply_withdrawals(body, db, eip158)?;
    }
    // EIP-7002 / EIP-7251, and from Amsterdam EIP-8282: system calls drain
    // the request queues and change state.
    let mut requests = None;
    // EIP-7928: the system caller of these calls is not an access; a read by a transaction or
    // a withdrawal before them stays listed.
    let system_read = evm
        .ctx
        .journaled_state
        .db_and_state_mut()
        .0
        .recorded_account(bal::SYSTEM_ADDRESS);
    if env.block_ops() && spec.ethereum_rules && spec.is_prague_at(number, header.timestamp) {
        let (withdrawals, consolidations) = apply_prague_queue_calls(&mut evm, eip158)?;
        let mut parts = vec![
            (0u8, deposit_requests(spec, &receipts)?),
            (1, withdrawals.to_vec()),
            (2, consolidations.to_vec()),
        ];
        if spec.is_amsterdam_at(number, header.timestamp) {
            let (deposits, exits) = apply_amsterdam_queue_calls(&mut evm, eip158)?;
            parts.push((3, deposits.to_vec()));
            parts.push((4, exits.to_vec()));
        }
        requests = Some(requests::request_list(parts));
    }

    let adopted = std::mem::take(&mut evm.ctx.journaled_state.adopted);
    let db = evm.ctx.journaled_state.db_and_state_mut().0;
    if !system_read {
        db.forget_account(bal::SYSTEM_ADDRESS);
    }
    if let Some(b) = bal.as_mut() {
        let post_index = u32::try_from(txs.len() + 1).unwrap_or(u32::MAX);
        finalise_bal(b, post_index, db, std::mem::take(&mut pending), &adopted)?;
        let (items, limit) = (b.items(), header.gas_limit / bal::ITEM_COST);
        // `eth_simulateV1` builds no block for import, and geth does not check
        // the size there (Hive ethSimulate-override-all-in-BlockStateCalls, gasLimit 0x3ec)
        if items > limit && !SIMULATING.with(|c| c.get()) {
            return Err(ExecError::AccessListTooLarge { items, limit });
        }
    }
    // `Engine().Finalize` (rewards) runs after the access list is complete
    // (`core/state_processor.go:269-286`): its writes are not listed.
    let mut reward = None;
    if env.block_ops() {
        if spec.ethereum_rules {
            // Pre-merge Ethereum (Hive) pays the Ethash block reward and uncle rewards.
            pay_ethereum_block_reward(spec, header, body, db, eip158)?;
        } else {
            reward = pay_checkpoint_reward(spec, parent, env, parent_view, header, db, eip158)?
                .filter(|_| STORE_REWARD.load(Ordering::Relaxed));
        }
    }
    let signs = txs
        .iter()
        .zip(&receipts)
        .filter_map(|(t, r)| {
            chain::signed_hash(t.to, &t.data).map(|signed| chain::SignTx {
                sender: t.from,
                signed,
                ok: r.success,
            })
        })
        .collect();
    let (diff, codes) = db.take();
    if let Some(task) = root_task.take() {
        task.hint_diff(&diff);
        task.finish();
    }
    let (tx_root, (receipt_encodings, receipt_root, bloom), state_root) =
        roots(&body.transactions, tx_root, &receipts, || {
            StateRead::root_with(parent_view, &diff)
        });
    let state_root = state_root?;
    Ok(Some(BlockOutcome {
        hash: header.hash(),
        diff,
        codes,
        receipts,
        receipt_encodings,
        signs,
        gas_used: if amsterdam {
            exec_sum.max(state_sum)
        } else {
            used
        },
        bloom,
        state_root,
        receipt_root,
        tx_root,
        bal_hash: bal.as_ref().map(|b| b.hash()),
        bal: bal.as_ref().map(|b| Bytes::from(b.encode())),
        bal_json: bal.as_ref().map(|b| b.json()),
        requests,
        outputs,
        max_used,
        halts,
        body_check: Ok(()),
        tx_diffs,
        reward,
    }))
}

fn tx_env(spec: &ChainSpec, t: &Tx) -> TxEnv {
    TxEnv {
        tx_type: t.ty,
        caller: t.from,
        gas_limit: t.gas,
        gas_price: t.gas_price_u128(),
        gas_priority_fee: t.priority_fee_u128(),
        kind: t.to.map_or(TxKind::Create, TxKind::Call),
        value: t.value,
        data: t.data.clone(),
        nonce: t.nonce,
        chain_id: (t.ty >= 1).then_some(spec.chain_id),
        access_list: t
            .access_list
            .iter()
            .map(|i| revm::context::transaction::AccessListItem {
                address: i.address,
                storage_keys: i.keys.clone(),
            })
            .collect::<Vec<_>>()
            .into(),
        blob_hashes: t.blob_hashes.clone(),
        max_fee_per_blob_gas: t.blob_fee_cap.unwrap_or(0),
        authorization_list: t
            .authorizations
            .iter()
            .map(|a| {
                Either::Left(SignedAuthorization::new_unchecked(
                    revm::context_interface::transaction::Authorization {
                        chain_id: a.chain_id,
                        address: a.address,
                        nonce: a.nonce,
                    },
                    a.y,
                    a.r,
                    a.s,
                ))
            })
            .collect(),
    }
}

/// geth `PayFeeWithTRC21TxFail` (`core/state/trc21_reader.go:71-91`): a failed token-fee
/// transaction costs its sender the token's `minFee` (at most the sender's token balance), paid to
/// the token's issuer.
fn pay_fee_on_failure<S: xone_state::StateRead, E: Env>(
    db: &mut Overlay<'_, S, E>,
    from: Address,
    token: Address,
) {
    let balance_key = trc21_issuer::balance_slot(from);
    let balance = db.slot(token, balance_key);
    if balance.is_zero() {
        return;
    }
    let issuer = trc21_issuer::token_issuer(db.slot(token, trc21_issuer::token_issuer_slot()));
    let fee = db.slot(token, trc21_issuer::min_fee_slot());
    let used = fee.min(balance);
    db.set_slot(token, balance_key, balance - used);
    let issuer_key = trc21_issuer::balance_slot(issuer);
    let issuer_balance = db.slot(token, issuer_key);
    db.set_slot(token, issuer_key, issuer_balance.wrapping_add(used));
}

const MULTICALL3: Address = address!("cA11bde05977b3631167028862bE2a173976CA11");
const HISTORY: Address = address!("0000F90827F1C53a10cb7A02335B175320002935");
const BEACON_ROOTS: Address = address!("000F3df6D732807Ef1319fB7B8bb8522d0Beac02");
/// EIP-7002 withdrawal-request contract.
const WITHDRAWAL_REQUESTS: Address = address!("00000961ef480eb55e80d19ad83579a64c007002");
/// EIP-7251 consolidation-request contract.
const CONSOLIDATION_REQUESTS: Address = address!("0000bbddc7ce488642fb579f8b00f3a590007251");
/// EIP-8282 builder-deposit contract.
const BUILDER_DEPOSIT: Address = address!("0000bff46984e3725691fa540a8c7589300d8282");
/// EIP-8282 builder-exit contract.
const BUILDER_EXIT: Address = address!("000064d678505ad48f8ccb093bc65613800e8282");

/// geth `PreExecution` on a Prague block (`core/state_processor.go:331-353`), in its order:
///
/// 1. `ApplyMulticall3HardFork` (`:62-93`, not on chain 5551): the canonical Multicall3 runtime code
///    (`params/multicall3.go`) is installed where the address has none, with nonce 1; balance and
///    storage stay. Other code at the address is a panic in geth, an error here.
/// 2. `ProcessParentBlockHash` (`:589-664`): EIP-2935. Where the history contract has no code and
///    the block is at or after `PragueBlock` (XDC has no history contract in genesis, `:603-608`) it
///    is deployed: account created, nonce 1 if 0, code `params.HistoryStorageCode`
///    (`params/protocol_params.go:271`), and the ring buffer is back-filled with the hashes of
///    blocks `max(number - 8191, pragueBlock - 1) ..= number - 1` (`:618-636`, a block without a
///    known hash is skipped). Then the system call stores the parent hash at `(number - 1) % 8191`
///    (`:670-677`, the contract's own code does the same SSTORE).
fn prague_pre_execution<S: xone_state::StateRead, E: Env>(
    spec: &ChainSpec,
    db: &mut Overlay<'_, S, E>,
    env: &E,
    number: u64,
    parent: B256,
) -> Result<(), ExecError> {
    // `params.HistoryStorageCode`, `params/protocol_params.go:271`
    const HISTORY_CODE: [u8; 83] = alloy_primitives::hex!(
        "3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500"
    );
    const WINDOW: u64 = 8191;
    let code_of = |db: &Overlay<'_, S, E>, a: Address| {
        db.account(a)
            .filter(|x| x.code_hash != alloy_primitives::KECCAK256_EMPTY)
    };
    if spec.installs_multicall3(number) {
        let want = Bytes::from(
            alloy_primitives::hex::decode(include_str!("multicall3.hex").trim())
                .map_err(|_| ExecError::Unsupported("the Multicall3 runtime code"))?,
        );
        match code_of(db, MULTICALL3) {
            None => {
                db.set_code(MULTICALL3, want)?;
                db.set_nonce(MULTICALL3, 1)?;
            }
            Some(x) if x.code_hash == alloy_primitives::keccak256(&want) => {}
            Some(_) => {
                return Err(ExecError::Unsupported(
                    "other code at the Multicall3 address",
                ));
            }
        }
    }
    match code_of(db, HISTORY) {
        Some(x) if x.code_hash != alloy_primitives::keccak256(HISTORY_CODE) => {
            return Err(ExecError::Unsupported("other code at the EIP-2935 address"));
        }
        Some(_) => {}
        None => {
            let ForkBlock::At(fork) = spec.prague else {
                return Err(ExecError::Unsupported("Prague without a block number"));
            };
            db.set_code(HISTORY, Bytes::from_static(&HISTORY_CODE))?;
            if db.account(HISTORY).is_some_and(|x| x.nonce == 0) {
                db.set_nonce(HISTORY, 1)?;
            }
            let end = number - 1;
            let mut start = if end + 1 > WINDOW {
                end + 1 - WINDOW
            } else {
                end
            };
            if fork > 0 {
                start = start.max(fork - 1);
            }
            for n in start..=end {
                if let Some(h) = env.hash_of(n).filter(|h| !h.is_zero()) {
                    db.set_slot(HISTORY, ring_slot(n), U256::from_be_bytes(h.0));
                }
            }
        }
    }
    db.set_slot(
        HISTORY,
        ring_slot(number - 1),
        U256::from_be_bytes(parent.0),
    );
    Ok(())
}

/// geth `finaliseAmsterdam` (`core/state/statedb.go:887-953`) for one transaction at `index`: every
/// account and slot it read is listed; a slot whose value changed is a write of its new value
/// (`state_object.go:255-285`), and a balance, nonce or code that differs from its value before the
/// transaction is a change (`recordAccessListChanges`, `statedb.go:854-885`). `pending` are the
/// accounts a sign transaction changed since the last finalise, with their nonce before it: geth's
/// journal still holds that mutation, so it is recorded here, against the nonce before the sign
/// transaction.
fn finalise_bal<S: StateRead, E: Env>(
    b: &mut Bal,
    index: u32,
    db: &mut Overlay<'_, S, E>,
    pending: BTreeMap<Address, u64>,
    adopted: &[Address],
) -> Result<(), ExecError> {
    let reads = db.take_reads().ok_or(ExecError::Unsupported(
        "an access list without its read record",
    ))?;
    for ((a, k), before) in reads.slots {
        let now = db.slot(a, k);
        if now == before {
            b.storage_read(a, k);
        } else {
            b.storage_write(index, a, k, B256::from(now.to_be_bytes::<32>()));
        }
    }
    let balance =
        |x: &Option<xone_state::Account>| x.as_ref().map_or(U256::ZERO, |x| x.balance.low());
    let nonce = |x: &Option<xone_state::Account>| x.as_ref().map_or(0, |x| x.nonce);
    let code_hash = |x: &Option<xone_state::Account>| {
        x.as_ref()
            .map_or(alloy_primitives::KECCAK256_EMPTY, |x| x.code_hash)
    };
    for (a, before) in &reads.accounts {
        let now = db.account(*a);
        b.read(*a);
        if balance(before) != balance(&now) {
            b.balance(index, *a, balance(&now));
        }
        if pending.get(a).copied().unwrap_or(nonce(before)) != nonce(&now) {
            b.nonce(index, *a, nonce(&now));
        }
        if code_hash(before) != code_hash(&now) && adopted.contains(a) {
            // EIP-8298 `AdoptedCodeChange`: the hash, not the bytecode
            b.adopted_code(index, *a, code_hash(&now));
        } else if code_hash(before) != code_hash(&now) {
            let code = match code_hash(&now) {
                h if h == alloy_primitives::KECCAK256_EMPTY => Bytes::new(),
                h => revm::Database::code_by_hash(db, h)?.original_bytes(),
            };
            b.code(index, *a, code);
        }
    }
    for (a, was) in pending {
        let now = nonce(&db.account(a));
        if now != was && !reads.accounts.contains_key(&a) {
            b.nonce(index, a, now);
        }
    }
    Ok(())
}

/// Blocks with this many transactions or more compute the tx root and the receipts root on scoped
/// threads beside the state root; a smaller block stays on one thread (two spawns cost more than
/// its roots).
const PARALLEL_ROOTS: usize = 64;

/// The tx root, the receipts (encodings, root and bloom) and the state root of a block: three
/// independent pure functions, so a large block computes them at the same time (ethrex merkleizes
/// beside execution, `crates/blockchain/blockchain.rs:1250`). `state_root` runs on this thread.
/// `tx_root`: the root `BodyVerifier::verify_body` already compared with the header, else
/// derived here.
fn roots<T>(
    txs: &[Bytes],
    tx_root: Option<B256>,
    receipts: &[Receipt],
    state_root: impl FnOnce() -> T,
) -> (B256, (Vec<Bytes>, B256, Bloom), T) {
    let tx_root = || tx_root.unwrap_or_else(|| ordered_trie_root_encoded(txs));
    let receipts_root = || {
        let enc: Vec<Bytes> = receipts.iter().map(|x| Bytes::from(x.encode())).collect();
        let root = ordered_trie_root_encoded(&enc);
        (
            enc,
            root,
            receipts.iter().fold(Bloom::ZERO, |b, x| b | x.bloom),
        )
    };
    if txs.len() < PARALLEL_ROOTS {
        return (tx_root(), receipts_root(), state_root());
    }
    std::thread::scope(|s| {
        let t = s.spawn(tx_root);
        let r = s.spawn(receipts_root);
        let st = state_root();
        (join(t), join(r), st)
    })
}

/// A scoped thread's result; its panic goes on in the caller.
fn join<T>(h: std::thread::ScopedJoinHandle<'_, T>) -> T {
    h.join().unwrap_or_else(|p| std::panic::resume_unwind(p))
}

/// Below this many transactions a block is decoded on the calling thread: a thread costs more
/// than a few recoveries.
const DECODE_SEQUENTIAL_BELOW: usize = 32;
/// The smallest share of one thread (about 8 ms of recovery at 0.5 ms per signature).
const DECODE_MIN_CHUNK: usize = 16;

/// The chunk length that splits `len` transactions over `cores` threads, `len` itself when the
/// block is decoded on the calling thread.
fn decode_chunk(len: usize, cores: usize) -> usize {
    if len < DECODE_SEQUENTIAL_BELOW || cores <= 1 {
        return len.max(1);
    }
    len.div_ceil(cores).max(DECODE_MIN_CHUNK)
}

/// Decodes every transaction and recovers its sender. Recovery dominates a large block (about 0.5 ms
/// per signature on a busy host), so a long list is split over every core (as ethrex does with
/// rayon); the result, and the first error by index, are those of the sequential loop.
static PREWARM: AtomicBool = AtomicBool::new(true);

/// whether the parent prefetch warms a disk-backed view in parallel first (on by default).
/// Off is the serial path the parity tests compare with.
pub fn set_prewarm(on: bool) {
    PREWARM.store(on, Ordering::Relaxed);
}

/// Accounts and slots warmed from the parent view before the first transaction runs.
pub const PREFETCH_MAX: usize = 1024;

/// Touch senders, targets, access-list slots and the block author on `view`. Stops at `budget`
/// reads. Execution results are unchanged: this only fills caches of a disk-backed view.
fn prefetch_parent<V: StateRead>(view: &V, author: Address, txs: &[Tx], budget: usize) {
    warm_view(view, &prefetch_keys(author, txs, budget));
}

/// Warm `keys` on `view` (in parallel first where the backend can), then read each once.
fn warm_view<V: StateRead + ?Sized>(view: &V, keys: &[(Address, Option<B256>)]) {
    // a disk-backed view reads the rows on several threads first; the serial reads below
    // then find the pages in memory. The parity oracle turns it off (`set_prewarm`).
    if PREWARM.load(Ordering::Relaxed) {
        view.warm(keys);
    }
    for &(a, slot) in keys {
        match slot {
            None => {
                let _ = view.account(a);
            }
            Some(s) => {
                let _ = view.storage(a, s);
            }
        }
    }
}

/// the accounts and slots the pool transactions `txs` name (senders, targets, 7702
/// delegates, access lists), each once, at most `budget`. Nothing is read here.
pub fn pending_keys(txs: &[Tx], budget: usize) -> Vec<(Address, Option<B256>)> {
    // the first key of `prefetch_keys` is the block author: none here, so it is dropped
    prefetch_keys(Address::ZERO, txs, budget.saturating_add(1))
        .into_iter()
        .skip(1)
        .collect()
}

/// read `keys` once each on `view`. Reads only; a miss is a normal later read.
pub fn warm_keys<V: StateRead + ?Sized>(view: &V, keys: &[(Address, Option<B256>)]) {
    warm_view(view, keys);
}

/// The reads of [`prefetch_parent`] in first-use order, each key once. A block of swaps
/// names the same router, token and sender many times, and the repeats used to spend the
/// budget before the later distinct keys were read. A slot follows its account, and a
/// 7702 delegate (the code a delegated account runs) follows the tx targets.
fn prefetch_keys(author: Address, txs: &[Tx], budget: usize) -> Vec<(Address, Option<B256>)> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut push = |k: (Address, Option<B256>)| {
        if out.len() >= budget {
            return false;
        }
        if seen.insert(k) {
            out.push(k);
        }
        true
    };
    if !push((author, None)) {
        return out;
    }
    for t in txs {
        let accounts = std::iter::once(t.from)
            .chain(t.to)
            .chain(t.authorizations.iter().map(|a| a.address));
        for a in accounts {
            if !push((a, None)) {
                return out;
            }
        }
        for item in &t.access_list {
            if !push((item.address, None)) {
                return out;
            }
            for k in &item.keys {
                if !push((item.address, Some(*k))) {
                    return out;
                }
            }
        }
    }
    out
}

/// Pull transactions `0..=up_to` into `txs`. With `pull`, only those that are not yet in `txs`
/// are requested, so execution can overlap recovery. Without it, the whole block is
/// decoded once (with pre-recovered senders when they are given).
fn fill_txs(
    txs: &mut Vec<Tx>,
    up_to: usize,
    body: &Body,
    senders: Option<&[Address]>,
    chain_id: u64,
    homestead: bool,
    pull: &mut Option<&mut PullFn<'_>>,
) -> Result<(), ExecError> {
    if body.transactions.is_empty() {
        return Ok(());
    }
    if txs.len() > up_to {
        return Ok(());
    }
    if let Some(p) = pull.as_mut() {
        return p(txs, up_to);
    }
    if !txs.is_empty() {
        return Ok(());
    }
    *txs = match senders {
        Some(from) => {
            if from.len() != body.transactions.len() {
                return Err(ExecError::Unsupported(
                    "the senders do not match the transactions",
                ));
            }
            body.transactions
                .iter()
                .zip(from)
                .enumerate()
                .map(|(index, (raw, a))| {
                    tx::decode_at(raw, chain_id, Some(*a), homestead)
                        .map_err(|error| ExecError::Tx { index, error })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        None => decode_all(&body.transactions, chain_id, homestead)?,
    };
    Ok(())
}

fn decode_all(raws: &[Bytes], chain_id: u64, homestead: bool) -> Result<Vec<Tx>, ExecError> {
    let one = move |index: usize, raw: &Bytes| {
        tx::decode_at(raw, chain_id, None, homestead)
            .map_err(|error| ExecError::Tx { index, error })
    };
    let cores = xone_primitives::cpus::cpus();
    let chunk = decode_chunk(raws.len(), cores);
    if raws.len() <= chunk {
        return raws.iter().enumerate().map(|(i, r)| one(i, r)).collect();
    }
    std::thread::scope(|s| {
        let parts: Vec<_> = raws
            .chunks(chunk)
            .enumerate()
            .map(|(c, part)| {
                s.spawn(move || {
                    part.iter()
                        .enumerate()
                        .map(|(i, r)| one(c * chunk + i, r))
                        .collect::<Result<Vec<_>, _>>()
                })
            })
            .collect();
        let mut out = Vec::with_capacity(raws.len());
        for p in parts {
            out.extend(p.join().unwrap_or_else(|e| std::panic::resume_unwind(e))?);
        }
        Ok(out)
    })
}

/// `historyStorageKey` (`core/state_processor.go:672`): block number modulo 8191, as a 32-byte key.
fn ring_slot(number: u64) -> B256 {
    B256::from(U256::from(number % 8191).to_be_bytes::<32>())
}

/// geth / EELS Amsterdam: EIP-8282 builder deposit (0x03) then builder exit (0x04).
fn apply_amsterdam_queue_calls<V: StateRead, E: Env, I>(
    evm: &mut xone_evm::handler::XdcEvm<Overlay<'_, V, E>, I>,
    eip158: bool,
) -> Result<(Bytes, Bytes), ExecError> {
    Ok((
        system_queue_call(evm, BUILDER_DEPOSIT, eip158)?,
        system_queue_call(evm, BUILDER_EXIT, eip158)?,
    ))
}

/// EIP-6110: the deposit requests in the logs of the deposit contract of the chain.
fn deposit_requests(spec: &ChainSpec, receipts: &[Receipt]) -> Result<Vec<u8>, ExecError> {
    // Hive/EEST genesis files name it; the mainnet contract otherwise.
    let contract = spec
        .eip7910
        .as_ref()
        .and_then(|i| i.deposit_contract)
        .unwrap_or(address!("00000000219ab540356cBB839Cbe05303d7705Fa"));
    requests::parse_deposits(receipts.iter().flat_map(|r| r.logs.iter()), contract)
        .map_err(|reason| ExecError::Execution { index: 0, reason })
}

/// geth `ProcessWithdrawalQueue` / `ProcessConsolidationQueue` (EIP-7002 / EIP-7251):
/// a system call with empty calldata drains each queue and returns its EIP-7685 requests
/// data (withdrawals, consolidations) and updates the contract storage.
fn apply_prague_queue_calls<V: StateRead, E: Env, I>(
    evm: &mut xone_evm::handler::XdcEvm<Overlay<'_, V, E>, I>,
    eip158: bool,
) -> Result<(Bytes, Bytes), ExecError> {
    Ok((
        system_queue_call(evm, WITHDRAWAL_REQUESTS, eip158)?,
        system_queue_call(evm, CONSOLIDATION_REQUESTS, eip158)?,
    ))
}

/// A system call whose revert or halt is ignored (EIP-4788, EIP-2935); its state is committed
/// either way, so the reads of a failed call stay listed.
fn system_call_unchecked<V: StateRead, E: Env, I>(
    evm: &mut xone_evm::handler::XdcEvm<Overlay<'_, V, E>, I>,
    to: Address,
    data: Bytes,
    eip158: bool,
) -> Result<(), ExecError> {
    evm.ctx
        .set_tx(<TxEnv as revm::handler::SystemCallTx>::new_system_tx(
            to, data,
        ));
    XdcHandler::<Overlay<'_, V, E>, I>::default()
        .run_system_call(evm)
        .map_err(|e| match e {
            EVMError::Database(err) => ExecError::State(err),
            other => ExecError::Execution {
                index: 0,
                reason: format!("system call to {to}: {other}"),
            },
        })?;
    let state = evm.ctx.journaled_state.finalize();
    let true_balances: BTreeMap<Address, WideBalance> = state
        .iter()
        .map(|(a, acct)| {
            (
                *a,
                account_true_balance(acct, evm.ctx.journaled_state.side.get(a)),
            )
        })
        .collect();
    let db = evm.ctx.journaled_state.db_and_state_mut().0;
    db.commit(state, |a, _| true_balances[a].clone(), eip158)?;
    Ok(())
}

fn system_queue_call<V: StateRead, E: Env, I>(
    evm: &mut xone_evm::handler::XdcEvm<Overlay<'_, V, E>, I>,
    to: Address,
    eip158: bool,
) -> Result<Bytes, ExecError> {
    // EELS `process_checked_system_transaction`: a contract with no code (read through the
    // block's own state, so a deploy earlier in the block counts) makes the block invalid.
    if evm
        .ctx
        .journaled_state
        .load_account_with_code(to)?
        .info
        .is_empty_code_hash()
    {
        return Err(ExecError::Execution {
            index: 0,
            reason: format!("system contract {to} has no code"),
        });
    }
    // XdcHandler, not revm's MainnetHandler: its `tx_gas` splits the EIP-8037 system-call budget.
    evm.ctx
        .set_tx(<TxEnv as revm::handler::SystemCallTx>::new_system_tx(
            to,
            Bytes::new(),
        ));
    let result = XdcHandler::<Overlay<'_, V, E>, I>::default()
        .run_system_call(evm)
        .map_err(|e| match e {
            EVMError::Database(err) => ExecError::State(err),
            other => ExecError::Execution {
                index: 0,
                reason: format!("prague system call to {to}: {other}"),
            },
        })?;
    let output = match result {
        ExecutionResult::Success { output, .. } => output.into_data(),
        ExecutionResult::Revert { output, .. } => {
            return Err(ExecError::Execution {
                index: 0,
                reason: format!("prague system call to {to} reverted: {output}"),
            });
        }
        ExecutionResult::Halt { reason, .. } => {
            return Err(ExecError::Execution {
                index: 0,
                reason: format!("prague system call to {to} halted: {reason:?}"),
            });
        }
    };
    let state = evm.ctx.journaled_state.finalize();
    let true_balances: BTreeMap<Address, WideBalance> = state
        .iter()
        .map(|(a, acct)| {
            (
                *a,
                account_true_balance(acct, evm.ctx.journaled_state.side.get(a)),
            )
        })
        .collect();
    let db = evm.ctx.journaled_state.db_and_state_mut().0;
    db.commit(state, |a, _| true_balances[a].clone(), eip158)?;
    Ok(output)
}

/// EIP-4895: credit each withdrawal amount (in gwei) to its address.
fn apply_withdrawals<V: StateRead, E: Env>(
    body: &Body,
    db: &mut Overlay<'_, V, E>,
    eip158: bool,
) -> Result<(), ExecError> {
    let Some(items) = &body.withdrawals else {
        return Ok(());
    };
    let gwei = U256::from(1_000_000_000u64);
    for raw in items {
        let mut s: &[u8] = raw.as_ref();
        let bad = |_| ExecError::Unsupported("withdrawal RLP");
        let list = alloy_rlp::Header::decode(&mut s).map_err(bad)?;
        if !list.list {
            return Err(ExecError::Unsupported("withdrawal RLP"));
        }
        let _index = u64::decode(&mut s).map_err(bad)?;
        let _validator = u64::decode(&mut s).map_err(bad)?;
        let address = Address::decode(&mut s).map_err(bad)?;
        let amount = u64::decode(&mut s).map_err(bad)?;
        db.credit(address, U256::from(amount) * gwei, eip158)?;
    }
    Ok(())
}

/// Which beneficiary of an Ethash block reward an entry is (Parity `rewardType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RewardKind {
    Block,
    Uncle,
}

/// geth `ethash.AccumulateRewards` (`consensus/ethash/consensus.go`) as a list: the block reward
/// (5, 3 or 2 ETH plus 1/32 per counted uncle) to the coinbase first, then one `(8-d)/8` reward per
/// uncle. Empty after the merge and on XDPoS chains.
pub fn ethereum_block_rewards(
    spec: &ChainSpec,
    header: &Header,
    uncles: &[Header],
) -> Vec<(Address, RewardKind, U256)> {
    if !spec.ethereum_rules || spec.is_post_merge(header.number, header.difficulty) {
        return vec![];
    }
    let reward = if spec.constantinople.is_active(header.number) {
        U256::from(2_000_000_000_000_000_000u64)
    } else if spec.byzantium.is_active(header.number) {
        U256::from(3_000_000_000_000_000_000u64)
    } else {
        U256::from(5_000_000_000_000_000_000u64)
    };
    let mut miner = reward;
    let mut out = vec![];
    for uncle in uncles {
        if uncle.number >= header.number {
            continue;
        }
        let distance = header.number - uncle.number;
        if !(1..=7).contains(&distance) {
            continue;
        }
        out.push((
            uncle.coinbase,
            RewardKind::Uncle,
            reward * U256::from(8 - distance) / U256::from(8u64),
        ));
        miner += reward / U256::from(32u64);
    }
    out.insert(0, (header.coinbase, RewardKind::Block, miner));
    out
}

fn pay_ethereum_block_reward<V: StateRead, E: Env>(
    spec: &ChainSpec,
    header: &Header,
    body: &Body,
    db: &mut Overlay<'_, V, E>,
    eip158: bool,
) -> Result<(), ExecError> {
    for (who, _, amount) in ethereum_block_rewards(spec, header, &body.uncles) {
        db.credit(who, amount, eip158)?;
    }
    Ok(())
}

/// The reward of a checkpoint or epoch switch, paid from the state read before the transactions
/// (`Finalize`, `consensus/XDPoS/xdpos.go:1498`, `:1593-1612`; V2: `engine_v2/engine.go:769-797`).
///
/// A V1 block (the V2 switch block included) pays when `number % RewardCheckpoint == 0`, a V2 block
/// when it is an epoch switch. Then `HookReward` (`eth/hooks/engine_v2_hooks.go:283-433`): nothing at
/// the first V2 block (`:292`). A V1 block is also skipped up to the first checkpoint. A V1 block
/// counts its fixed window; a V2 block counts the window of the epoch switches. When the V2 walk
/// reaches genesis before two counted switches, `GetSigningTxCount` (`:543-545`) returns an empty
/// result and the hook continues: the tiered rule from `TIPFixedReward` still records the minted
/// and burnt totals in the MintedRecord contract (`:390-429`).
fn pay_checkpoint_reward<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent: &Header,
    env: &E,
    parent_view: &V,
    header: &Header,
    db: &mut Overlay<'_, V, E>,
    eip158: bool,
) -> Result<Option<reward::Record>, ExecError> {
    let number = header.number;
    let period = reward_v1::checkpoint_period(spec);
    let v2 = spec.xdpos.v2.as_ref();
    let is_v2_block = v2.is_some_and(|v| number > v.switch_block);
    let due = if spec.xdpos.subnet {
        xone_consensus::v2::subnet_snapshot::is_epoch_switch(number, spec.xdpos.epoch)
    } else {
        match v2 {
            Some(v) if is_v2_block => epoch_switch::of_header(v, spec.xdpos.epoch, header)?.0,
            _ => number.is_multiple_of(period),
        }
    };
    if !due || v2.is_some_and(|v| number == v.switch_block.saturating_add(1)) {
        return Ok(None);
    }
    if !is_v2_block && number <= period {
        return Ok(None);
    }
    let root = parent.state_root;
    let missing = |n| chain::Error::Missing {
        what: "epoch-switch header",
        number: n,
        hash: B256::ZERO,
    };
    let paid: reward::RewardMap;
    let record: reward::Record;
    let mut burned = U256::ZERO;
    let mut epoch_number = 0;
    if !is_v2_block {
        let at = reward_v1::locate(spec, number)?;
        let blocks = SignTxCounter::new(env).collect((header.parent_hash, number - 1), at.start)?;
        let masternodes = env
            .masternodes_at(at.checkpoint)
            .ok_or(missing(at.checkpoint))?;
        let window = RewardWindow::new(at.start, at.end, blocks, masternodes, vec![], vec![])?;
        let holders = Holders::read(root, parent_view, window.masternodes().iter().copied());
        (paid, record) = reward_v1::rewards_record(spec, number, &window, &holders, root)?;
    } else {
        match reward_v2::locate(spec, env, number, header.parent_hash)? {
            reward_v2::Location::Empty { first } => {
                paid = reward::RewardMap::new();
                record = reward::Record::new();
                if matches!(reward::rule(spec, number), Rule::Tiered { .. }) {
                    let from = first.map(|(_, n)| n).unwrap_or(0);
                    for n in from..number {
                        burned += env.burn(n).ok_or(ExecError::NoBurn(n))?;
                    }
                    let v = v2.ok_or(chain::Error::NoV2)?;
                    let round = header
                        .extra_fields_v2()
                        .map_err(|_| ExecError::NoV2Fields(number))?
                        .round;
                    epoch_number =
                        v.switch_epoch + round.checked_div(spec.xdpos.epoch).unwrap_or(0);
                }
            }
            reward_v2::Location::Found(at) => {
                let blocks =
                    SignTxCounter::new(env).collect((header.parent_hash, number - 1), at.start)?;
                let masternodes = env
                    .masternodes_at(at.switch.1)
                    .ok_or(missing(at.switch.1))?;
                match reward::rule(spec, number) {
                    Rule::V1 => {
                        return Err(ExecError::Unsupported("a V1 reward rule in a V2 block"))
                    }
                    Rule::V2 => {
                        let window = RewardWindow::new(
                            at.start,
                            at.end,
                            blocks,
                            masternodes,
                            vec![],
                            vec![],
                        )?;
                        let holders =
                            Holders::read(root, parent_view, window.masternodes().iter().copied());
                        (paid, record) =
                            reward_v2::rewards_record(spec, number, &window, &holders, root)?;
                    }
                    Rule::Tiered { .. } => {
                        let round = header
                            .extra_fields_v2()
                            .map_err(|_| ExecError::NoV2Fields(number))?
                            .round;
                        let cfg = tiered::config(spec, round)?;
                        let pool = env
                            .standby_pool(at.switch.1)
                            .ok_or(ExecError::NoStandby(at.switch.1))?;
                        let (protectors, observers) = tiered::tiers(cfg, &pool);
                        let nodes: Vec<Address> = masternodes
                            .iter()
                            .chain(&protectors)
                            .chain(&observers)
                            .copied()
                            .collect();
                        let window = RewardWindow::new(
                            at.start,
                            at.end,
                            blocks,
                            masternodes,
                            protectors,
                            observers,
                        )?;
                        let holders = Holders::read(root, parent_view, nodes);
                        (paid, record) =
                            tiered::rewards_record(spec, number, cfg, &window, &holders, root)?;
                        for n in at.end + 1..number {
                            burned += env.burn(n).ok_or(ExecError::NoBurn(n))?;
                        }
                        let v = v2.ok_or(chain::Error::NoV2)?;
                        epoch_number =
                            v.switch_epoch + round.checked_div(spec.xdpos.epoch).unwrap_or(0);
                    }
                }
            }
        }
    }
    let mut sum = U256::ZERO;
    for (holder, amount) in paid {
        db.credit(holder, amount, eip158)?;
        sum += amount;
    }
    if matches!(reward::rule(spec, number), Rule::Tiered { .. }) && is_v2_block {
        record_minted(db, epoch_number, number, sum, burned)?;
    }
    Ok(Some(record))
}

/// The MintedRecord bookkeeping of the tiered reward (`engine_v2_hooks.go:173-212`): the first
/// record stores the onset epoch and block, later ones continue the totals of the nearest earlier
/// epoch that has any; the nonce is incremented so the account is never empty.
fn record_minted<S: xone_state::StateRead, E: Env>(
    db: &mut Overlay<'_, S, E>,
    epoch: u64,
    number: u64,
    reward_sum: U256,
    burned_in_epoch: U256,
) -> Result<(), ExecError> {
    let a = minted::ADDRESS;
    let nonce = db.account(a).map_or(0, |x| x.nonce);
    let (mut total_minted, mut total_burned) = (U256::ZERO, U256::ZERO);
    if nonce == 0 {
        db.set_slot(a, minted::onset_epoch(), U256::from(epoch));
        db.set_slot(a, minted::onset_block(), U256::from(number));
    } else {
        let mut e = epoch;
        while e > 0 {
            e -= 1;
            total_minted = db.slot(a, minted::post_minted(e));
            total_burned = db.slot(a, minted::post_burned(e));
            if !total_minted.is_zero() || !total_burned.is_zero() {
                break;
            }
        }
    }
    // the total saturates at 2^256 - 1 (`engine_v2_hooks.go:196`, `:207`)
    total_minted = total_minted.saturating_add(reward_sum);
    db.set_slot(a, minted::post_minted(epoch), total_minted);
    db.set_slot(a, minted::post_reward_block(epoch), U256::from(number));
    total_burned = total_burned.saturating_add(burned_in_epoch);
    db.set_slot(a, minted::post_burned(epoch), total_burned);
    db.set_nonce(a, nonce + 1)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod decode_tests {
    use super::*;

    /// A transfer of net2040 block 918 (transaction 0, as the archive returned it).
    const TX: &str = "f865808411e1a300825208940223b5b9046a1ebb93669546bd66d6972d1544eb0180821014a096f864b08365bf86f5df595e752295dbb2b03778c0284e5dc60ec969137b29cda02f560843995541ae632a1630ad9d73436dfce0e179dc54926f849d8e265b03ca";

    /// Below and above [`PARALLEL_ROOTS`]: the roots are those of the sequential code, in place.
    #[test]
    fn parallel_roots_are_the_sequential_ones() {
        for n in [0, 1, PARALLEL_ROOTS - 1, PARALLEL_ROOTS, 1_000] {
            let txs: Vec<Bytes> = (0..n)
                .map(|i| Bytes::from(alloy_primitives::keccak256(i.to_be_bytes()).to_vec()))
                .collect();
            let receipts: Vec<Receipt> = (0..n)
                .map(|i| {
                    let log = alloy_primitives::Log::new_unchecked(
                        Address::with_last_byte(u8::try_from(i % 251).unwrap()),
                        vec![B256::with_last_byte(1)],
                        Bytes::from_static(b"x"),
                    );
                    Receipt::new(
                        u8::try_from(i % 3).unwrap(),
                        i % 2 == 0,
                        21_000 * (u64::try_from(i).unwrap() + 1),
                        21_000,
                        vec![log],
                    )
                })
                .collect();
            let (tx_root, (enc, receipt_root, bloom), st) = roots(&txs, None, &receipts, || 7u8);
            let given = roots(&txs, Some(B256::repeat_byte(9)), &receipts, || 7u8);
            assert_eq!(given.0, B256::repeat_byte(9), "{n}");
            let want: Vec<Bytes> = receipts.iter().map(|x| Bytes::from(x.encode())).collect();
            assert_eq!(tx_root, ordered_trie_root_encoded(&txs), "{n}");
            assert_eq!(enc, want, "{n}");
            assert_eq!(receipt_root, ordered_trie_root_encoded(&want), "{n}");
            assert_eq!(
                bloom,
                receipts.iter().fold(Bloom::ZERO, |b, x| b | x.bloom),
                "{n}"
            );
            assert_eq!(st, 7);
        }
    }

    #[test]
    fn threaded_decode_is_the_sequential_one() {
        let good = Bytes::from(alloy_primitives::hex::decode(TX).unwrap());
        let mut raws = vec![good.clone(); 2_000];
        let all = decode_all(&raws, 2040, true).unwrap();
        assert_eq!(all.len(), 2_000);
        let want = tx::decode(&good, 2040).ok().map(|t| t.from);
        assert!(want.is_some() && all.iter().all(|t| Some(t.from) == want));
        // the first error by index wins, whichever thread finds it
        raws[1_700] = Bytes::from_static(&[0xc0]);
        raws[700] = Bytes::from_static(&[0xc0]);
        assert!(matches!(
            decode_all(&raws, 2040, true),
            Err(ExecError::Tx { index: 700, .. })
        ));
    }

    #[test]
    fn decode_splits_by_core_count_and_keeps_small_blocks_sequential() {
        // a small block, or one core: the calling thread
        assert_eq!(decode_chunk(0, 16), 1);
        assert_eq!(decode_chunk(31, 16), 31);
        assert_eq!(decode_chunk(2_000, 1), 2_000);
        // the old rule recovered 256 transactions on one thread and 512 on two
        assert_eq!(decode_chunk(256, 16), 16);
        assert_eq!(decode_chunk(512, 16), 32);
        assert_eq!(decode_chunk(2_048, 32), 64);
        // never below the minimum share
        assert_eq!(decode_chunk(40, 16), 16);
        // the threaded result is the sequential one at every split
        let good = Bytes::from(alloy_primitives::hex::decode(TX).unwrap());
        let mut raws = vec![good; 300];
        raws[250] = Bytes::from_static(&[0xc0]);
        raws[40] = Bytes::from_static(&[0xc0]);
        assert!(matches!(
            decode_all(&raws, 2040, true),
            Err(ExecError::Tx { index: 40, .. })
        ));
    }
}

#[cfg(test)]
mod denylist_tests {
    use super::*;

    const LISTED: Address = address!("5248bfb72fd4f234e062d3e9bb76f08643004fcd");
    const OTHER: Address = address!("00000000000000000000000000000000000000aa");

    #[test]
    fn sender_then_recipient_at_and_after_the_fork_only() {
        let spec = xone_chainspec::mainnet();
        let fork = spec.denylist_block().unwrap();
        assert_eq!(fork, 38_383_838);
        assert!(check_denylist(&spec, fork - 1, 0, LISTED, Some(LISTED)).is_ok());
        assert!(matches!(
            check_denylist(&spec, fork, 3, LISTED, Some(LISTED)),
            Err(ExecError::Denylisted {
                index: 3,
                side: DenySide::Sender,
                ..
            })
        ));
        assert!(matches!(
            check_denylist(&spec, fork, 0, OTHER, Some(LISTED)),
            Err(ExecError::Denylisted {
                side: DenySide::Recipient,
                ..
            })
        ));
        assert!(check_denylist(&spec, fork, 0, OTHER, None).is_ok());
        assert!(check_denylist(&spec, fork, 0, OTHER, Some(OTHER)).is_ok());
    }

    #[test]
    fn genesis_row_overrides_the_chain_default() {
        assert_eq!(xone_chainspec::net2040().denylist_block(), Some(7200));
        assert_eq!(xone_chainspec::apothem().denylist_block(), Some(23_779_191));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
mod prague_tests {
    use super::*;
    use alloy_primitives::b256;
    use xone_consensus::chain::{BlockReader, SignTx};
    use xone_state::Account;

    const HISTORY_CODE_HEX: &str = "3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500";

    #[derive(Default)]
    struct Mem {
        accounts: BTreeMap<Address, Account>,
        hashes: BTreeMap<u64, B256>,
        codes: BTreeMap<B256, Bytes>,
    }
    impl StateRead for Mem {
        fn account(&self, a: Address) -> Option<xone_state::Account> {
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
        fn header(&self, _: B256, _: u64) -> Option<xone_consensus::chain::HeaderView> {
            None
        }
        fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
            None
        }
    }
    impl Env for Mem {
        fn hash_of(&self, n: u64) -> Option<B256> {
            self.hashes.get(&n).copied()
        }
        fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
            vec![]
        }
        fn code(&self, h: B256) -> Option<Bytes> {
            // the only code these tests install is the EIP-2935 history contract, which runs
            // through the EVM under Ethereum rules
            let hist = Bytes::from(alloy_primitives::hex::decode(HISTORY_CODE_HEX).unwrap());
            if let Some(c) = self.codes.get(&h) {
                return Some(c.clone());
            }
            (h == alloy_primitives::keccak256(&hist)).then_some(hist)
        }
        fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn burn(&self, _: u64) -> Option<U256> {
            None
        }
    }

    fn rlp_list(payload: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut out);
        out.extend(payload);
        out
    }

    /// `ty || rlp([payload, sidecar...])` from the consensus encoding `ty || payload`.
    fn network_wrap(cons: &[u8], sidecar: &[Vec<u8>]) -> Bytes {
        let mut inner = cons[1..].to_vec();
        for item in sidecar {
            inner.extend_from_slice(item);
        }
        let mut out = vec![cons[0]];
        out.extend(rlp_list(inner));
        Bytes::from(out)
    }

    /// A signed type-3 transaction for chain 1 with one blob: the versioned hash of the zero blob,
    /// whose KZG commitment and proof are both the point at infinity.
    fn zero_blob_tx() -> (Bytes, B256) {
        use alloy_rlp::Encodable;
        let commitment = zero_point();
        let versioned = xone_evm::kzg::versioned_hash(&commitment);
        let fields = |p: &mut Vec<u8>| {
            1u64.encode(p);
            0u64.encode(p);
            U256::from(1).encode(p);
            U256::from(10_000_000_000u64).encode(p);
            21_000u64.encode(p);
            alloy_primitives::TxKind::Call(Address::repeat_byte(0x42)).encode(p);
            U256::ZERO.encode(p);
            Bytes::new().encode(p);
            p.push(alloy_rlp::EMPTY_LIST_CODE);
            U256::from(1_000_000_000u64).encode(p);
            vec![versioned].encode(p);
        };
        let mut unsigned = Vec::new();
        fields(&mut unsigned);
        let mut pre = vec![3u8];
        pre.extend(rlp_list(unsigned));
        let key = k256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
        let (sig, id) = key
            .sign_prehash_recoverable(keccak256(&pre).as_slice())
            .unwrap();
        let b = sig.to_bytes();
        let mut signed = Vec::new();
        fields(&mut signed);
        id.to_byte().encode(&mut signed);
        U256::from_be_slice(&b[..32]).encode(&mut signed);
        U256::from_be_slice(&b[32..]).encode(&mut signed);
        let mut cons = vec![3u8];
        cons.extend(rlp_list(signed));
        (Bytes::from(cons), versioned)
    }

    /// The compressed G1 point at infinity: the commitment and the proof of the zero blob.
    fn zero_point() -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0xc0;
        p
    }

    /// The zero-blob sidecar as three RLP lists: blobs, commitments, proofs.
    fn zero_blob_sidecar() -> Vec<Vec<u8>> {
        use alloy_rlp::Encodable;
        let item = |b: &[u8]| {
            let mut out = Vec::new();
            b.encode(&mut out);
            rlp_list(out)
        };
        vec![
            item(&vec![0u8; 131_072]),
            item(&zero_point()),
            item(&zero_point()),
        ]
    }

    /// Ethereum mainnet, a Cancun block (before Prague, so no request contracts are needed) with
    /// the blob fields of one blob; the sender of [`zero_blob_tx`] is funded.
    fn run_blob_body(transactions: Vec<Bytes>) -> Result<BlockOutcome, ExecError> {
        let spec = xone_chainspec::EthereumNetwork::Mainnet.spec().unwrap();
        let (cons, _) = zero_blob_tx();
        let sender = tx::decode(&cons, 1).unwrap().from;
        let mut m = Mem::default();
        m.accounts.insert(
            sender,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        let parent = Header {
            number: 19_999_999,
            gas_limit: 30_000_000,
            timestamp: 1_719_999_988,
            base_fee: Some(U256::from(1)),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            ..Header::default()
        };
        let header = Header {
            number: 20_000_000,
            gas_limit: 30_000_000,
            timestamp: 1_720_000_000,
            base_fee: Some(U256::from(1)),
            blob_gas_used: Some(131_072),
            excess_blob_gas: Some(0),
            parent_beacon_root: Some(B256::ZERO),
            parent_hash: parent.hash(),
            ..Header::default()
        };
        let body = Body {
            transactions,
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        execute_unsealed(&spec, &m, &header, Address::ZERO, &body, &parent, &m)
    }

    /// a precompile move and a blob price left on the thread by a simulation do
    /// not reach the next block this thread imports, and are cleared by it.
    #[test]
    fn simulation_leftovers_do_not_reach_a_block_import() {
        let (cons, _) = zero_blob_tx();
        let clean = run_blob_body(vec![cons.clone()]).expect("a clean run");
        set_sim_blob_base_fee(Some(7_000_000_000));
        set_sim_precompile_moves(vec![(
            Address::with_last_byte(1),
            Address::with_last_byte(1),
        )]);
        let dirty = run_blob_body(vec![cons]);
        let left = (
            SIM_BLOB_BASE_FEE.with(|c| c.get()),
            PRECOMPILE_MOVES.with(|c| c.borrow().len()),
        );
        set_sim_blob_base_fee(None);
        set_sim_precompile_moves(vec![]);
        let dirty = dirty.expect("the block runs after a simulation");
        assert_eq!(clean.diff, dirty.diff);
        assert_eq!(clean.receipt_encodings, dirty.receipt_encodings);
        assert_eq!(left, (None, 0));
    }

    /// A type-3 transaction in a block body must be its consensus encoding: the network wrapper
    /// (payload plus blobs, commitments and proofs, here a valid zero-blob sidecar) refuses the
    /// block, as geth `UnmarshalBinary` refuses it, before any decode or KZG work.
    #[test]
    fn a_blob_tx_in_network_wrapper_form_refuses_the_block() {
        let (cons, versioned) = zero_blob_tx();
        let wrapped = network_wrap(&cons, &zero_blob_sidecar());
        // the two forms carry the same transaction, and the sidecar is valid
        assert_eq!(tx::consensus_encoding(&wrapped).unwrap(), cons.to_vec());
        assert_eq!(
            tx::decode(&wrapped, 1).unwrap().blob_hashes,
            vec![versioned]
        );
        assert!(!tx::is_network_wrapper(&cons));
        assert!(tx::is_network_wrapper(&wrapped));
        // the newPayload versioned-hash pre-check takes no hashes from a wrapper
        assert_eq!(tx::payload_blob_hashes(&[&cons], 1), vec![versioned]);
        assert!(tx::payload_blob_hashes(&[&wrapped], 1).is_empty());
        // control: the consensus form executes
        let out = run_blob_body(vec![cons]).expect("the consensus form executes");
        assert!(out.receipts[0].success, "{:?}", out.receipts);
        match run_blob_body(vec![wrapped]) {
            Err(ExecError::Tx {
                index: 0,
                error: TxError::Rlp(msg),
            }) => assert!(msg.contains("network wrapper"), "{msg}"),
            other => panic!("a wrapped blob tx in a block body: {other:?}"),
        }
    }

    /// The same for a type-6 (EIP-8141 frame) transaction in the blob network wrapper: the bytes
    /// are refused as a wrapper at their index, before the frame decoder or any KZG work. The old
    /// code refused these bytes too (as a frame decode error), so this pins the error class only.
    #[test]
    fn a_frame_tx_in_network_wrapper_form_refuses_the_block() {
        let (cons, _) = zero_blob_tx();
        let mut frame = cons.to_vec();
        frame[0] = 6;
        let wrapped = network_wrap(&frame, &zero_blob_sidecar());
        assert!(tx::is_network_wrapper(&wrapped));
        let (plain, _) = zero_blob_tx();
        match run_blob_body(vec![plain, wrapped]) {
            Err(ExecError::Tx {
                index: 1,
                error: TxError::Rlp(msg),
            }) => assert!(msg.contains("network wrapper"), "{msg}"),
            other => panic!("a wrapped frame tx in a block body: {other:?}"),
        }
    }

    fn multicall_code() -> Bytes {
        Bytes::from(alloy_primitives::hex::decode(include_str!("multicall3.hex").trim()).unwrap())
    }
    fn fork(spec: &ChainSpec) -> u64 {
        match spec.prague {
            ForkBlock::At(n) => n,
            _ => panic!("no Prague block"),
        }
    }
    const PARENT: B256 = B256::repeat_byte(0xab);

    /// EIP-8253: the listed accounts end with nonce one and keep their balance and storage; a missing
    /// one is created with nonce one; the recorded reads name each of them with a nonce change.
    #[test]
    fn zero_nonce_accounts_get_nonce_one() {
        let (a, b) = (Address::repeat_byte(0x11), Address::repeat_byte(0x22));
        let mut m = Mem::default();
        m.accounts.insert(
            a,
            Account {
                balance: WideBalance::from(U256::from(5u64)),
                ..Account::default()
            },
        );
        let mut db = Overlay::new(&m, &m);
        db.record();
        bump_zero_nonce_accounts(&mut db, &[a, b]).unwrap();
        assert_eq!(
            db.account(a).map(|x| (x.nonce, x.balance.low())),
            Some((1, U256::from(5u64)))
        );
        assert_eq!(db.account(b).map(|x| x.nonce), Some(1));
        let reads = db.take_reads().unwrap();
        assert_eq!(
            reads
                .accounts
                .get(&a)
                .map(|x| x.as_ref().map_or(0, |x| x.nonce)),
            Some(0)
        );
        assert!(reads.accounts.get(&b).is_some_and(Option::is_none));
    }

    /// At the Prague block: Multicall3 code and nonce 1, history contract deployed with its
    /// canonical code and nonce 1, the parent hash in the ring slot `(number - 1) % 8191`;
    /// a balance already at the Multicall3 address stays (geth `ApplyMulticall3HardFork`).
    #[test]
    fn prague_block_installs_multicall3_and_history() {
        let spec = xone_chainspec::apothem();
        let n = fork(&spec);
        let mut m = Mem::default();
        m.accounts.insert(
            MULTICALL3,
            Account {
                balance: WideBalance::from(U256::from(77u64)),
                ..Account::default()
            },
        );
        let mut db = Overlay::new(&m, &m);
        prague_pre_execution(&spec, &mut db, &m, n, PARENT).unwrap();
        let mc = db.account(MULTICALL3).unwrap();
        assert_eq!(mc.code_hash, alloy_primitives::keccak256(multicall_code()));
        assert_eq!((mc.nonce, mc.balance.low()), (1, U256::from(77u64)));
        let h = db.account(HISTORY).unwrap();
        let want = alloy_primitives::hex::decode(HISTORY_CODE_HEX).unwrap();
        assert_eq!(h.code_hash, alloy_primitives::keccak256(want));
        assert_eq!(h.nonce, 1);
        assert_eq!(
            db.slot(HISTORY, ring_slot(n - 1)),
            U256::from_be_bytes(PARENT.0)
        );
    }

    /// Code already in place is left alone (restart after activation); other code is an error,
    /// never an overwrite.
    #[test]
    fn existing_code_is_kept_and_conflicting_code_fails_closed() {
        let spec = xone_chainspec::apothem();
        let n = fork(&spec) + 5;
        let mut m = Mem::default();
        let hist = Bytes::from(alloy_primitives::hex::decode(HISTORY_CODE_HEX).unwrap());
        for (a, code, nonce) in [(MULTICALL3, multicall_code(), 1), (HISTORY, hist, 1)] {
            m.accounts.insert(
                a,
                Account {
                    nonce,
                    code_hash: alloy_primitives::keccak256(&code),
                    ..Account::default()
                },
            );
        }
        let mut db = Overlay::new(&m, &m);
        prague_pre_execution(&spec, &mut db, &m, n, PARENT).unwrap();
        assert_eq!(db.account(MULTICALL3).unwrap().nonce, 1);
        assert_eq!(
            db.slot(HISTORY, ring_slot(n - 1)),
            U256::from_be_bytes(PARENT.0)
        );
        for a in [MULTICALL3, HISTORY] {
            let mut bad = Mem::default();
            bad.accounts.insert(
                a,
                Account {
                    code_hash: alloy_primitives::keccak256(b"other"),
                    ..Account::default()
                },
            );
            let mut db = Overlay::new(&bad, &bad);
            assert!(matches!(
                prague_pre_execution(&spec, &mut db, &bad, n, PARENT),
                Err(ExecError::Unsupported(_))
            ));
        }
    }

    /// Recorded from the Apothem archive on $XONE_ARCHIVE_SSH (pin 6fc8e8c2), block 84,333,000 (`pragueBlock`):
    /// the state of the two addresses before (84,332,999) and after, and the ring slot.
    #[test]
    fn apothem_block_84_333_000_equals_the_archive() {
        let spec = xone_chainspec::apothem();
        let n = 84_333_000;
        assert_eq!(fork(&spec), n);
        let one_eth = U256::from(10u64).pow(U256::from(18u64));
        let mut m = Mem::default();
        // before: the account holds 1 ETH and has no code (codeHash keccak(""), nonce 0)
        m.accounts.insert(
            MULTICALL3,
            Account {
                balance: WideBalance::from(one_eth),
                ..Account::default()
            },
        );
        let parent = b256!("16ab8153e0df3f96694ae8fae6e5a918664fe9c3cb6c7ed2f6e2ff0f52a1c3f3");
        let mut db = Overlay::new(&m, &m);
        prague_pre_execution(&spec, &mut db, &m, n, parent).unwrap();
        let mc = db.account(MULTICALL3).unwrap();
        assert_eq!(
            mc.code_hash,
            b256!("d5c15df687b16f2ff992fc8d767b4216323184a2bbc6ee2f9c398c318e770891")
        );
        assert_eq!((mc.nonce, mc.balance.low()), (1, one_eth));
        let h = db.account(HISTORY).unwrap();
        assert_eq!(
            h.code_hash,
            b256!("6e49e66782037c0555897870e29fa5e552daf4719552131a0abce779daec0a5d")
        );
        assert_eq!(h.nonce, 1);
        // `eth_getStorageAt(history, 84332999 % 8191, 84333000)`
        assert_eq!(
            db.slot(HISTORY, ring_slot(n - 1)),
            U256::from_be_bytes(parent.0)
        );
    }

    /// Recorded from the net2040 archive on $XONE_ARCHIVE_SSH (pin 6fc8e8c2, port 10071), block 18,000
    /// (`pragueBlock`): both addresses are empty before; after, Multicall3 and the history contract
    /// hold their canonical code at nonce 1, and ring slot `17999 % 8191` holds the parent hash.
    #[test]
    fn net2040_block_18_000_equals_the_archive() {
        let spec = xone_chainspec::net2040();
        let n = 18_000;
        assert_eq!(fork(&spec), n);
        let parent = b256!("74860c8e52127597287bbb4c8735ab0cf7a79004bf1ef1f4171401aeb891492b");
        let m = Mem::default();
        let mut db = Overlay::new(&m, &m);
        prague_pre_execution(&spec, &mut db, &m, n, parent).unwrap();
        let mc = db.account(MULTICALL3).unwrap();
        assert_eq!(
            mc.code_hash,
            b256!("d5c15df687b16f2ff992fc8d767b4216323184a2bbc6ee2f9c398c318e770891")
        );
        assert_eq!((mc.nonce, mc.balance.low()), (1, U256::ZERO));
        let h = db.account(HISTORY).unwrap();
        assert_eq!(
            h.code_hash,
            b256!("6e49e66782037c0555897870e29fa5e552daf4719552131a0abce779daec0a5d")
        );
        assert_eq!(h.nonce, 1);
        assert_eq!(
            db.slot(HISTORY, ring_slot(17_999)),
            U256::from_be_bytes(parent.0)
        );
    }

    /// Run `system_queue_call` to `to` on an Ethereum-rules Prague (or Amsterdam) block, with
    /// `code` at `to` (none: an account with no code).
    fn queue_call(code: Option<&str>, amsterdam: bool) -> Result<Bytes, ExecError> {
        let mut m = Mem::default();
        if let Some(c) = code {
            let c = Bytes::from(alloy_primitives::hex::decode(c).unwrap());
            let code_hash = keccak256(&c);
            m.codes.insert(code_hash, c);
            m.accounts.insert(
                WITHDRAWAL_REQUESTS,
                Account {
                    code_hash,
                    ..Account::default()
                },
            );
        }
        let spec = xone_chainspec::EthereumNetwork::Mainnet.spec().unwrap();
        let block = XdcBlock {
            number: 23_000_000,
            timestamp: if amsterdam {
                u64::MAX / 2
            } else {
                1_750_000_000
            },
            gas_limit: 60_000_000,
            ..XdcBlock::default()
        };
        let r = xone_evm::spec::rules_at(&spec, block.number, block.timestamp, U256::ZERO).unwrap();
        let overlay = Overlay::new(&m, &m);
        let mut evm = xone_evm::handler::build_evm_with_rules(overlay, &spec, r, &block, None);
        system_queue_call(&mut evm, WITHDRAWAL_REQUESTS, true)
    }

    /// GAS, PUSH0, MSTORE, PUSH1 32, PUSH0, RETURN: returns the gas it was given.
    const RETURN_GAS: &str = "5a5f5260205ff3";

    /// EELS `process_checked_system_transaction`): no code at a request system contract
    /// refuses the block; with code the call runs.
    #[test]
    fn a_request_contract_with_no_code_refuses_the_block() {
        let err = queue_call(None, false).unwrap_err().to_string();
        assert!(err.contains("has no code"), "{err}");
        assert!(queue_call(Some(RETURN_GAS), false).is_ok());
    }

    /// EELS `SYSTEM_TRANSACTION_GAS`): Prague and Osaka give a system call exactly 30M gas;
    /// only Amsterdam adds the EIP-8037 reservoir on top (not visible to GAS either).
    #[test]
    fn a_system_call_gets_30m_gas_before_amsterdam() {
        for amsterdam in [false, true] {
            let out = queue_call(Some(RETURN_GAS), amsterdam).unwrap();
            let gas = U256::from_be_slice(&out);
            assert!(gas < U256::from(30_000_000u64), "{gas}");
            assert!(gas > U256::from(29_999_000u64), "{gas}");
        }
    }

    fn hash_of(n: u64) -> B256 {
        alloy_primitives::keccak256(n.to_be_bytes())
    }

    /// geth `ProcessParentBlockHash` (`state_processor.go:610-636`): a first Prague block that is
    /// above the fork block back-fills the ring from `max(number - 8191, fork - 1)` to `number - 1`;
    /// a block without a known hash is skipped; the parent hash of the block itself comes last.
    #[test]
    fn a_late_install_backfills_from_the_fork_block_and_skips_unknown_hashes() {
        let spec = xone_chainspec::net2040();
        let f = fork(&spec);
        let n = f + 5;
        let mut m = Mem::default();
        for i in (f - 3)..n {
            if i != f + 2 {
                m.hashes.insert(i, hash_of(i));
            }
        }
        let mut db = Overlay::new(&m, &m);
        prague_pre_execution(&spec, &mut db, &m, n, hash_of(n - 1)).unwrap();
        let slot = |i: u64| db.slot(HISTORY, ring_slot(i));
        assert_eq!(slot(f - 2), U256::ZERO, "below fork - 1 is not back-filled");
        for i in [f - 1, f, f + 1, f + 3, f + 4] {
            assert_eq!(slot(i), U256::from_be_bytes(hash_of(i).0), "block {i}");
        }
        assert_eq!(slot(f + 2), U256::ZERO, "an unknown hash is skipped");
    }

    /// Far above the fork the window is the last 8191 blocks, so the ring wraps: every block of
    /// `number - 8191 ..= number - 1` is in its own slot, and nothing older is back-filled.
    #[test]
    fn a_late_install_far_above_the_fork_fills_the_whole_window_with_wraparound() {
        let spec = xone_chainspec::net2040();
        let n = fork(&spec) + 20_000;
        let mut m = Mem::default();
        for i in 0..n {
            m.hashes.insert(i, hash_of(i));
        }
        let mut db = Overlay::new(&m, &m);
        prague_pre_execution(&spec, &mut db, &m, n, hash_of(n - 1)).unwrap();
        for i in (n - 8191)..n {
            assert_eq!(
                db.slot(HISTORY, ring_slot(i)),
                U256::from_be_bytes(hash_of(i).0),
                "block {i}"
            );
        }
        // the ring has 8191 slots and all are used: a block 8191 back would share a slot with the
        // newest one, so no slot holds a block below the window
        assert_ne!(
            db.slot(HISTORY, ring_slot(n - 8192)),
            U256::from_be_bytes(hash_of(n - 8192).0)
        );
    }

    /// The request system contracts must hold code; STOP does.
    fn install_request_contracts(m: &mut Mem) {
        let stop = Bytes::from_static(&[0]);
        m.codes.insert(keccak256(&stop), stop.clone());
        for a in [
            WITHDRAWAL_REQUESTS,
            CONSOLIDATION_REQUESTS,
            BUILDER_DEPOSIT,
            BUILDER_EXIT,
        ] {
            m.accounts.insert(
                a,
                Account {
                    code_hash: keccak256(&stop),
                    ..Account::default()
                },
            );
        }
    }

    /// net2040 block 852529 (0xaeab0cd3...e657): no transactions, the first block of epoch 952. Its
    /// header commits to the list that holds the EIP-2935 parent-hash write at index 0 and nothing
    /// else: no EIP-4788 write (XDC runs none) and no reward (geth `Finalize` runs after the list is
    /// complete). `bal_852529` gives the block's inputs; `spec` decides the rules.
    fn bal_852529(
        spec: &ChainSpec,
        beacon: Option<B256>,
        coinbase: Address,
    ) -> (B256, serde_json::Value) {
        let mut m = Mem::default();
        m.accounts.insert(
            HISTORY,
            Account {
                nonce: 1,
                code_hash: alloy_primitives::keccak256(
                    alloy_primitives::hex::decode(HISTORY_CODE_HEX).unwrap(),
                ),
                ..Account::default()
            },
        );
        install_request_contracts(&mut m);
        let parent = Header {
            number: 852_528,
            ethereum_layout: true,
            ..Header::default()
        };
        let header = Header {
            number: 852_529,
            parent_hash: b256!("fad0e8c27c01bf3379ad27b7158b383fd05c50df63e42441e59698c2fb7fb80f"),
            timestamp: 0x6af9_a6d1,
            gas_limit: 0x1902_6d45,
            base_fee: Some(U256::from(0x91_84e7_2a00u64)),
            parent_beacon_root: beacon,
            coinbase,
            ethereum_layout: true,
            ..Header::default()
        };
        let body = Body::default();
        let (hash, _, json) = block_access_list(spec, &m, &header, &body, &parent, &m)
            .unwrap()
            .unwrap();
        (hash, json)
    }
    const BAL_852529: B256 =
        b256!("f7d4d9044bd301bcd193711765edd560c39e11558250d6002f72384cae32d9b5");

    type Keys = Vec<(Address, Option<B256>)>;
    /// A view that records what the executor asks it to warm.
    struct Rec {
        m: Mem,
        warmed: std::sync::Mutex<Vec<Keys>>,
    }
    impl StateRead for Rec {
        fn account(&self, a: Address) -> Option<xone_state::Account> {
            self.m.account(a)
        }
        fn storage(&self, a: Address, k: B256) -> U256 {
            self.m.storage(a, k)
        }
        fn root_with(&self, _: &xone_state::StateDiff) -> Result<B256, xone_state::Missing> {
            Ok(B256::ZERO)
        }
        fn warm(&self, keys: &[(Address, Option<B256>)]) {
            self.warmed.lock().unwrap().push(keys.to_vec());
        }
    }

    /// a block access list that the header commits to is the read-ahead of its block, once:
    /// the view is asked to warm exactly the keys of the list (not the guess of the transactions),
    /// the block gives the same list and hash, and a second run of the block is guessed again.
    /// A list that is not the header's, is not canonical RLP or has no commitment gives no hint.
    #[test]
    fn a_verified_access_list_warms_exactly_its_keys_and_changes_no_result() {
        let mut spec = xone_chainspec::net2040();
        spec.xdpos.v2 = None;
        let mut m = Mem::default();
        m.accounts.insert(
            HISTORY,
            Account {
                nonce: 1,
                code_hash: alloy_primitives::keccak256(
                    alloy_primitives::hex::decode(HISTORY_CODE_HEX).unwrap(),
                ),
                ..Account::default()
            },
        );
        let mut m = m;
        install_request_contracts(&mut m);
        let rec = Rec {
            m,
            warmed: Default::default(),
        };
        let parent = Header {
            number: 852_528,
            ethereum_layout: true,
            ..Header::default()
        };
        let mut header = Header {
            number: 852_529,
            parent_hash: b256!("fad0e8c27c01bf3379ad27b7158b383fd05c50df63e42441e59698c2fb7fb80f"),
            timestamp: 0x6af9_a6d1,
            gas_limit: 0x1902_6d45,
            base_fee: Some(U256::from(0x91_84e7_2a00u64)),
            ethereum_layout: true,
            ..Header::default()
        };
        let body = Body::default();
        let run = |h: &Header| {
            rec.warmed.lock().unwrap().clear();
            let out = block_access_list(&spec, &rec, h, &body, &parent, &rec.m)
                .unwrap()
                .unwrap();
            (out.0, out.1, rec.warmed.lock().unwrap().clone())
        };
        let (hash, raw, guessed) = run(&header);
        assert_eq!(guessed.len(), 1, "no list: the guess of the transactions");
        header.block_access_list_hash = Some(hash);
        // not offered yet, a wrong list, trailing bytes, no commitment: no hint
        assert!(run(&header).2 == guessed);
        let mut other = header.clone();
        other.block_access_list_hash = Some(B256::repeat_byte(1));
        assert!(!offer_hint(&other, &raw));
        let mut trailing = raw.to_vec();
        trailing.push(0);
        assert!(!offer_hint(&header, &trailing));
        let mut bare = header.clone();
        bare.block_access_list_hash = None;
        assert!(!offer_hint(&bare, &raw));
        assert_eq!(
            verified_hint(&other, &raw),
            Err(HintRefuse::Commitment),
            "a list for another header"
        );
        assert_eq!(verified_hint(&header, &[0x01]), Err(HintRefuse::Encoding));
        // the verified list
        assert!(offer_hint(&header, &raw));
        let want = Bal::decode(&raw).unwrap().hint(HINT_KEYS_MAX);
        let (hash2, raw2, warmed) = run(&header);
        assert_eq!((hash2, raw2), (hash, raw.clone()), "same list and hash");
        assert_eq!(warmed, vec![want.reads.clone()], "the keys of the list");
        assert!(want.reads.contains(&(HISTORY, None)), "{want:?}");
        assert!(
            want.reads.iter().any(|(a, k)| *a == HISTORY && k.is_some()),
            "the ring slot it writes: {want:?}"
        );
        assert_eq!(want.slots.len(), 1, "{want:?}");
        // once: the next run of the block is guessed again
        assert!(run(&header).2 == guessed);
    }

    /// An XDC block with the zero `parentBeaconRoot` placeholder lists no EIP-4788 write (main
    /// listed the timestamp slot of the beacon-roots contract at index 0).
    #[test]
    fn net2040_852529_lists_no_beacon_root() {
        let mut spec = xone_chainspec::net2040();
        // the header is built in the Ethereum layout (no seal); without V2 the block is no
        // checkpoint, so only the pre-execution phase is under test
        spec.xdpos.v2 = None;
        assert_eq!(
            bal_852529(&spec, Some(B256::ZERO), Address::ZERO).0,
            BAL_852529
        );
    }

    /// The block reward is paid after the list is complete and is not in it (main listed the
    /// rewarded account at index `n + 1`). An Ethash reward stands in for the XDPoS one: both are
    /// paid at the same point of `run_block`.
    #[test]
    fn the_block_reward_is_not_in_the_access_list() {
        let mut spec = xone_chainspec::net2040().with_ethereum_rules();
        spec.merge = ForkBlock::Never;
        let coinbase = Address::repeat_byte(0x50);
        let (_, json) = bal_852529(&spec, None, coinbase);
        let listed: Vec<&str> = json
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["address"].as_str())
            .collect();
        assert!(!listed.is_empty());
        assert!(
            !listed.contains(&coinbase.to_string().to_lowercase().as_str()),
            "{listed:?}"
        );
    }

    /// Chain 5551 never installs Multicall3, at any height.
    #[test]
    fn chain_5551_has_no_multicall3() {
        let spec = xone_chainspec::devnet();
        assert_eq!(spec.chain_id, 5551);
        assert!(!spec.installs_multicall3(fork(&spec) + 1));
        assert!(!spec.installs_multicall3(50_000));
    }
}

#[cfg(test)]
mod prefetch_tests {
    use super::*;
    use alloy_primitives::address;

    const AUTHOR: Address = address!("00000000000000000000000000000000000000a0");
    const ROUTER: Address = address!("00000000000000000000000000000000000000b0");
    const TOKEN: Address = address!("00000000000000000000000000000000000000c0");

    fn swap(from: u8, slot: u8) -> Tx {
        Tx {
            ty: 1,
            chain_id: Some(1),
            nonce: 0,
            gas_price: U256::from(1),
            priority_fee: None,
            gas: 21_000,
            to: Some(ROUTER),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![tx::AccessItem {
                address: TOKEN,
                keys: vec![B256::with_last_byte(slot)],
            }],
            from: Address::with_last_byte(from),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        }
    }

    #[test]
    fn repeated_keys_are_read_once_and_do_not_spend_the_budget() {
        // 100 swaps by 10 senders over 2 token slots: 1 author + router + token + 10 senders +
        // 2 slots = 15 distinct reads, where the old loop spent 401
        let txs: Vec<Tx> = (0..100u8).map(|i| swap(i % 10, i % 2)).collect();
        let keys = prefetch_keys(AUTHOR, &txs, PREFETCH_MAX);
        assert_eq!(keys.len(), 15);
        assert_eq!(keys[0], (AUTHOR, None));
        assert_eq!(
            &keys[1..5],
            &[
                (Address::with_last_byte(0), None),
                (ROUTER, None),
                (TOKEN, None),
                (TOKEN, Some(B256::with_last_byte(0))),
            ]
        );
        // a sender seen only late is still read, which a budget spent on repeats would miss
        let mut late = txs.clone();
        late.push(swap(200, 0));
        let keys = prefetch_keys(AUTHOR, &late, 16);
        assert!(keys.contains(&(Address::with_last_byte(200), None)));
    }

    /// `warm_keys` reads exactly the keys of `pending_keys`, never the author.
    #[test]
    fn pending_warming_touches_the_expected_keys() {
        use std::cell::RefCell;
        struct Rec(RefCell<Vec<(Address, Option<B256>)>>);
        impl StateRead for Rec {
            fn account(&self, a: Address) -> Option<xone_state::Account> {
                self.0.borrow_mut().push((a, None));
                None
            }
            fn storage(&self, a: Address, s: B256) -> U256 {
                self.0.borrow_mut().push((a, Some(s)));
                U256::ZERO
            }
        }
        let txs = vec![swap(1, 5), swap(2, 5)];
        let keys = pending_keys(&txs, PREFETCH_MAX);
        assert_eq!(keys.len(), 5); // 2 senders, router, token, one token slot
        let rec = Rec(RefCell::new(vec![]));
        warm_keys(&rec, &keys);
        let seen = rec.0.into_inner();
        assert_eq!(seen, keys);
        assert!(seen.contains(&(TOKEN, Some(B256::with_last_byte(5)))));
        assert!(!seen.contains(&(Address::ZERO, None)));
        assert_eq!(pending_keys(&txs, 2).len(), 2);
        assert!(pending_keys(&txs, 0).is_empty());
    }

    #[test]
    fn the_budget_still_bounds_the_reads() {
        let txs: Vec<Tx> = (0..=255u8).map(|i| swap(i, i)).collect();
        assert_eq!(prefetch_keys(AUTHOR, &txs, 7).len(), 7);
        assert_eq!(prefetch_keys(AUTHOR, &txs, 0).len(), 0);
        assert!(prefetch_keys(AUTHOR, &txs, PREFETCH_MAX).len() <= PREFETCH_MAX);
    }
}

/// Hacken F-2026-20641: the fee owner of a block is read once, from the state before the first
/// transaction (geth-XDC v1.17.10-xdc.23 `core/state_processor.go:182`, `getCoinbaseOwner`, passed to every
/// `applyTransactionWithEVM`; the fee code is `core/state_transition.go:900-912`). A transaction of the
/// block that changes the owner in the validator contract does not move the fee of the transactions after it.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
mod fee_owner_tests {
    use super::*;
    use xone_consensus::chain::{HeaderView, SignTx};
    use xone_state::{system_contracts::mapping_slot, Account};

    #[derive(Default)]
    struct Mem {
        accounts: BTreeMap<Address, Account>,
        slots: BTreeMap<(Address, B256), U256>,
        codes: BTreeMap<B256, Bytes>,
    }

    impl StateRead for Mem {
        fn account(&self, a: Address) -> Option<xone_state::Account> {
            self.accounts.get(&a).cloned()
        }
        fn storage(&self, a: Address, k: B256) -> U256 {
            self.slots.get(&(a, k)).copied().unwrap_or(U256::ZERO)
        }
        fn root_with(&self, _: &StateDiff) -> Result<B256, Missing> {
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
        fn hash_of(&self, _: u64) -> Option<B256> {
            None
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

    fn funded() -> Account {
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(18))),
            ..Account::default()
        }
    }

    fn tx(from: Address, to: Address, gas: u64, price: u128) -> Bytes {
        Tx {
            ty: 2,
            chain_id: Some(51),
            nonce: 0,
            gas_price: U256::from(price),
            priority_fee: Some(U256::from(price)),
            gas,
            to: Some(to),
            value: U256::from(1u64),
            data: Bytes::new(),
            access_list: vec![],
            from,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        }
        .unsigned_raw()
    }

    /// An EIP-155 legacy transaction for Apothem with an empty signature (the sender is known) and
    /// a 33-byte value, which no 256-bit integer holds.
    fn wide_value_raw(to: Address) -> Bytes {
        use alloy_rlp::Encodable;
        let mut p = vec![];
        0u64.encode(&mut p);
        U256::from(1).encode(&mut p);
        21_000u64.encode(&mut p);
        to.encode(&mut p);
        let mut value = vec![1u8];
        value.extend_from_slice(&[0u8; 32]);
        value[..].encode(&mut p);
        Bytes::new().encode(&mut p);
        (51u64 * 2 + 35).encode(&mut p);
        0u8.encode(&mut p);
        0u8.encode(&mut p);
        let mut out = vec![];
        alloy_rlp::Header {
            list: true,
            payload_length: p.len(),
        }
        .encode(&mut out);
        out.extend(p);
        Bytes::from(out)
    }

    fn run_wide_value(
        spec: &ChainSpec,
        to: Address,
        sender: Address,
    ) -> Result<BlockOutcome, ExecError> {
        let mut mem = Mem::default();
        mem.accounts.insert(sender, funded());
        let body = Body {
            transactions: vec![wide_value_raw(to)],
            uncles: vec![],
            withdrawals: None,
        };
        let parent = Header {
            number: 84_999_999,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 85_000_000,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_002,
            base_fee: Some(U256::from(625_000_000_000u64)),
            parent_hash: parent.hash(),
            extra_data: xone_primitives::ExtraFieldsV2 {
                round: 5,
                quorum_cert: xone_primitives::QuorumCert {
                    proposed_block_info: xone_primitives::BlockInfo {
                        hash: parent.hash(),
                        round: 4,
                        number: 84_999_999,
                    },
                    signatures: vec![],
                    gap_number: 84_999_000,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        execute_simulated(
            spec,
            &mem,
            &header,
            Address::repeat_byte(0xcb),
            &body,
            &[sender],
            &parent,
            &mem,
            SimFlags::default(),
        )
    }

    /// A transaction to 0x89 with a value wider than 256 bits on the sign route applies as a sign
    /// transaction (geth decodes the value as a `big.Int` and never reads it there): gas 0, the
    /// minimal log, the sender's nonce up by one.
    #[test]
    fn a_sign_tx_with_a_value_wider_than_256_bits_applies() {
        let spec = xone_chainspec::Network::Apothem.spec();
        let sender = Address::repeat_byte(0x10);
        let out = run_wide_value(&spec, xone_evm::route::BLOCK_SIGNERS, sender)
            .expect("a wide sign transaction applies");
        let r = &out.receipts[0];
        assert!(r.success);
        assert_eq!((r.gas_used, out.gas_used), (0, 0));
        assert_eq!(r.logs.len(), 1);
        assert_eq!(r.logs[0].address, xone_evm::route::BLOCK_SIGNERS);
        let nonce = out
            .diff
            .accounts
            .get(&sender)
            .and_then(|a| a.as_ref())
            .map(|a| a.nonce);
        assert_eq!(nonce, Some(1));
    }

    /// The same transaction where 0x89 takes the EVM route (before `TIPSigning`), or to 0x90 (always
    /// the EVM), refuses the block: geth checks the value width before `buyGas` there. A guard test:
    /// the old code refused these blocks too (as an RLP overflow), so it pins the refusal only.
    #[test]
    fn a_wide_value_on_the_evm_route_refuses_the_block() {
        let mut spec = xone_chainspec::Network::Apothem.spec();
        spec.tip_signing = xone_chainspec::ForkBlock::Never;
        spec.effective.tip_signing = xone_chainspec::ForkBlock::Never;
        let sender = Address::repeat_byte(0x10);
        for (spec, to) in [
            (&spec, xone_evm::route::BLOCK_SIGNERS),
            (
                &xone_chainspec::Network::Apothem.spec(),
                xone_evm::route::RANDOMIZE,
            ),
        ] {
            match run_wide_value(spec, to, sender) {
                Err(ExecError::Tx {
                    index: 0,
                    error: TxError::Rlp(msg),
                }) => assert!(msg.contains("wider than 256 bits"), "{to}: {msg}"),
                other => panic!("{to}: {other:?}"),
            }
        }
    }

    /// One call from an unfunded sender to a registered TRC21 token (capacity 1 XDC) with fee cap
    /// `cap` and tip `tip`, in block 85,000,000 of `spec` (V2, base fee of its tier).
    fn token_call(
        spec: &ChainSpec,
        cap: u128,
        tip: u128,
    ) -> (Result<BlockOutcome, ExecError>, Address, Address) {
        use xone_state::system_contracts::{dyn_array_slot, trc21_issuer};
        let (author, sender, token) = (
            Address::repeat_byte(0xcb),
            Address::repeat_byte(0x10),
            Address::repeat_byte(0x42),
        );
        let issuer = trc21_issuer::issuer(spec);
        let capacity = U256::from(10u128.pow(18));
        let mut mem = Mem::default();
        mem.accounts.insert(
            issuer,
            Account {
                balance: WideBalance::from(capacity),
                ..Account::default()
            },
        );
        mem.slots
            .insert((issuer, B256::from(U256::from(1))), U256::from(1));
        mem.slots.insert(
            (issuer, B256::from(dyn_array_slot(U256::from(1), 0, 1))),
            U256::from_be_bytes(token.into_word().0),
        );
        mem.slots
            .insert((issuer, trc21_issuer::capacity_slot(token)), capacity);
        let parent = Header {
            number: 84_999_999,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 85_000_000,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_002,
            base_fee: basefee::base_fee_for_block(spec, 85_000_000).map(U256::from),
            parent_hash: parent.hash(),
            extra_data: xone_primitives::ExtraFieldsV2 {
                round: 5,
                quorum_cert: xone_primitives::QuorumCert {
                    proposed_block_info: xone_primitives::BlockInfo {
                        hash: parent.hash(),
                        round: 4,
                        number: 84_999_999,
                    },
                    signatures: vec![],
                    gap_number: 84_999_000,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        let raw = Tx {
            ty: 2,
            chain_id: Some(51),
            nonce: 0,
            gas_price: U256::from(cap),
            priority_fee: Some(U256::from(tip)),
            gas: 21_000,
            to: Some(token),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            from: sender,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        }
        .unsigned_raw();
        let body = Body {
            transactions: vec![raw],
            uncles: vec![],
            withdrawals: None,
        };
        let out = execute_simulated(
            spec,
            &mem,
            &header,
            author,
            &body,
            &[sender],
            &parent,
            &mem,
            SimFlags::default(),
        );
        (out, issuer, token)
    }

    /// geth `preCheck` tests the fee cap and tip of a call to a TRC21 token before the token price
    /// replaces `msg.GasPrice`: a fee cap below the base fee (`ErrFeeCapTooLow`) or a tip above the
    /// fee cap (`ErrTipAboveFeeCap`) refuses the block. The token price must not hide them.
    #[test]
    fn a_trc21_token_call_keeps_its_own_fee_cap_checks() {
        let spec = xone_chainspec::Network::Apothem.spec();
        let base_fee = 625_000_000_000u128;
        // control: an unfunded sender at the base fee executes, the capacity pays
        let out = token_call(&spec, base_fee, 0)
            .0
            .expect("a token call at the base fee executes");
        assert!(out.receipts[0].success);
        for (cap, tip, want) in [
            (base_fee - 1, 0, "basefee"),
            (base_fee, base_fee + 1, "priority fee"),
        ] {
            match token_call(&spec, cap, tip).0 {
                Err(e @ ExecError::Execution { index: 0, .. }) => {
                    assert!(e.to_string().contains(want), "cap {cap} tip {tip}: {e}");
                }
                other => panic!("cap {cap} tip {tip}: {other:?}"),
            }
        }
    }

    /// geth never compares the token price (`msg.GasPrice` of a TRC21 token call) with the base
    /// fee. On a chain where `Eip1559Block` is active but neither `Gas50x` nor `Gas2500x` is, the
    /// token price (0.25 gwei after `TIPTRC21Fee`) is below the base fee (12.5 gwei); a call whose
    /// own fee cap is the base fee executes, and the capacity pays at the token price.
    #[test]
    fn a_token_price_below_the_base_fee_does_not_refuse_the_call() {
        let mut spec = xone_chainspec::Network::Apothem.spec();
        spec.gas2500x = xone_chainspec::ForkBlock::Never;
        spec.gas50x = xone_chainspec::ForkBlock::Never;
        spec.effective.gas50x = xone_chainspec::ForkBlock::Never;
        let base_fee = u128::from(basefee::base_fee_for_block(&spec, 85_000_000).unwrap());
        let price = fees::trc21_gas_price(&spec, 85_000_000);
        assert!(price < base_fee, "token price {price} base fee {base_fee}");
        let (out, issuer, token) = token_call(&spec, base_fee, 0);
        let out = out.expect("the own fee cap covers the base fee");
        assert!(out.receipts[0].success);
        assert_eq!(
            out.diff
                .storage
                .get(&(
                    issuer,
                    xone_state::system_contracts::trc21_issuer::capacity_slot(token)
                ))
                .copied(),
            Some(U256::from(10u128.pow(18)) - U256::from(out.gas_used) * U256::from(price)),
            "the capacity pays gas used * token price"
        );
    }

    /// canonical sets the sender of mainnet block 9,073,579 to 29,410 XDC before its
    /// transaction (`applyHistoricalBalanceBypass`); an unfunded sender then pays its value.
    #[test]
    fn the_historical_balance_patch_funds_its_sender() {
        let spec = xone_chainspec::Network::Mainnet.spec();
        let sender = alloy_primitives::address!("5248bfb72fd4f234e062d3e9bb76f08643004fcd");
        let to = Address::repeat_byte(0xdd);
        let xdc = U256::from(10u64).pow(U256::from(18));
        let mem = Mem::default();
        let raw = Tx {
            ty: 0,
            chain_id: Some(50),
            nonce: 0,
            gas_price: U256::from(1u64),
            priority_fee: None,
            gas: 21_000,
            to: Some(to),
            value: xdc,
            data: Bytes::new(),
            access_list: vec![],
            from: sender,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        }
        .unsigned_raw();
        let body = Body {
            transactions: vec![raw],
            uncles: vec![],
            withdrawals: None,
        };
        let run = |number: u64| {
            let parent = Header {
                number: number - 1,
                gas_limit: 50_000_000,
                timestamp: 1_500_000_000,
                ..Header::default()
            };
            let header = Header {
                number,
                gas_limit: 50_000_000,
                timestamp: 1_500_000_002,
                parent_hash: parent.hash(),
                ..Header::default()
            };
            execute_simulated(
                &spec,
                &mem,
                &header,
                Address::repeat_byte(0xcb),
                &body,
                &[sender],
                &parent,
                &mem,
                SimFlags::default(),
            )
        };
        let out = run(9_073_579).expect("the patched sender pays its value");
        assert!(out.receipts[0].success);
        let bal = out
            .diff
            .accounts
            .get(&sender)
            .and_then(|a| a.as_ref())
            .map(|a| a.balance.clone());
        assert_eq!(
            bal,
            Some(WideBalance::from(
                U256::from(29_410u64) * xdc - xdc - U256::from(21_000u64)
            ))
        );
        // the block after has no patch: the same unfunded sender cannot pay
        assert!(run(9_073_580).is_err());
    }

    /// Block 85,000,000 of Apothem (625 gwei tier, after `TIPTRC21Fee`). The author's owner in the
    /// validator contract is `old`. Transaction 0 calls the contract, whose code (set here) writes `new` as the
    /// owner; transaction 1 is a transfer. Every fee of the block goes to `old`, none to `new`.
    #[test]
    fn audit_f20641_the_fee_owner_is_the_one_of_the_start_of_the_block() {
        let (fees, old, new, author) = owner_change_block(xone_chainspec::ForkBlock::Never);
        let fee = fees[0] + fees[1];
        assert_eq!(
            old,
            Some(WideBalance::from(fee)),
            "the old owner gets both fees"
        );
        assert!(new.is_none(), "the new owner gets nothing in this block");
        assert!(
            author.is_none(),
            "the author is not credited after TIPTRC21Fee"
        );
    }

    /// Canonical XDPoSChain v3 (`ApplyTransactionWithEVM` reads `GetOwner(coinbase)` per
    /// transaction): with `coinbaseOwnerPerTxBlock` active the fee of transaction 1 goes to the owner
    /// transaction 0 wrote.
    #[test]
    fn coinbase_owner_per_tx_credits_the_owner_of_the_live_state() {
        let (fees, old, new, author) = owner_change_block(xone_chainspec::ForkBlock::At(0));
        assert_eq!(
            old,
            Some(WideBalance::from(fees[0])),
            "tx 0 pays the old owner"
        );
        assert_eq!(
            new,
            Some(WideBalance::from(fees[1])),
            "tx 1 pays the new owner"
        );
        assert!(author.is_none());
    }

    /// The fee of each transaction and the balances of the old owner, the new owner and the author
    /// after the block of [`audit_f20641_the_fee_owner_is_the_one_of_the_start_of_the_block`].
    #[allow(clippy::type_complexity)]
    fn owner_change_block(
        per_tx: xone_chainspec::ForkBlock,
    ) -> (
        Vec<U256>,
        Option<WideBalance>,
        Option<WideBalance>,
        Option<WideBalance>,
    ) {
        let mut spec = xone_chainspec::Network::Apothem.spec();
        spec.coinbase_owner_per_tx = per_tx;
        let (author, old, new) = (
            Address::repeat_byte(0xcb),
            Address::repeat_byte(0xa1),
            Address::repeat_byte(0xb2),
        );
        let slot = mapping_slot(author.into_word(), 1);
        let mut code = vec![0x7f];
        code.extend_from_slice(new.into_word().as_slice());
        code.push(0x7f);
        code.extend_from_slice(&slot.to_be_bytes::<32>());
        code.extend_from_slice(&[0x55, 0x00]); // PUSH32 new, PUSH32 slot, SSTORE, STOP
        let code_hash = keccak256(&code);
        let mut mem = Mem::default();
        let (s0, s1) = (Address::repeat_byte(0x10), Address::repeat_byte(0x11));
        mem.accounts.insert(s0, funded());
        mem.accounts.insert(s1, funded());
        mem.accounts.insert(
            validator_0x88::ADDRESS,
            Account {
                nonce: 1,
                code_hash,
                ..Account::default()
            },
        );
        mem.codes.insert(code_hash, Bytes::from(code));
        mem.slots.insert(
            (
                validator_0x88::ADDRESS,
                B256::from(slot.to_be_bytes::<32>()),
            ),
            U256::from_be_bytes(old.into_word().0),
        );
        assert_eq!(validator_0x88::candidate_owner(&mem, author), Some(old));
        let price = 700_000_000_000u128;
        let body = Body {
            transactions: vec![
                tx(s0, validator_0x88::ADDRESS, 100_000, price),
                tx(s1, Address::repeat_byte(0xdd), 21_000, price),
            ],
            uncles: vec![],
            withdrawals: None,
        };
        let parent = Header {
            number: 84_999_999,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 85_000_000,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_002,
            base_fee: Some(U256::from(625_000_000_000u64)),
            parent_hash: parent.hash(),
            extra_data: xone_primitives::ExtraFieldsV2 {
                round: 5,
                quorum_cert: xone_primitives::QuorumCert {
                    proposed_block_info: xone_primitives::BlockInfo {
                        hash: parent.hash(),
                        round: 4,
                        number: 84_999_999,
                    },
                    signatures: vec![],
                    gap_number: 84_999_000,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        let out = execute_simulated(
            &spec,
            &mem,
            &header,
            author,
            &body,
            &[s0, s1],
            &parent,
            &mem,
            SimFlags::default(),
        )
        .expect("block executes");
        assert!(out.receipts.iter().all(|r| r.success), "{:?}", out.receipts);
        // the owner did change inside the block
        let w = out
            .diff
            .storage
            .get(&(
                validator_0x88::ADDRESS,
                B256::from(slot.to_be_bytes::<32>()),
            ))
            .copied();
        assert_eq!(w, Some(U256::from_be_bytes(new.into_word().0)));
        let bal = |a: Address| {
            out.diff
                .accounts
                .get(&a)
                .and_then(|x| x.as_ref())
                .map(|x| x.balance.clone())
        };
        let fees = out
            .receipts
            .iter()
            .map(|r| U256::from(r.gas_used) * U256::from(price))
            .collect();
        (fees, bal(old), bal(new), bal(author))
    }

    /// Hacken F-2026-19643: a block with a listed sender or recipient is refused by the importer, at the
    /// index of the transaction, after the denylist block (geth `core/state_processor.go:223-226`).
    #[test]
    fn audit_f19643_a_block_with_a_listed_sender_or_recipient_is_refused() {
        let spec = xone_chainspec::Network::Apothem.spec();
        let listed = xone_chainspec::DENYLIST[0];
        let (author, plain, other) = (
            Address::repeat_byte(0xcb),
            Address::repeat_byte(0x10),
            Address::repeat_byte(0x11),
        );
        let mut mem = Mem::default();
        for a in [plain, other, listed] {
            mem.accounts.insert(a, funded());
        }
        let parent = Header {
            number: 84_999_999,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 85_000_000,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_002,
            base_fee: Some(U256::from(625_000_000_000u64)),
            parent_hash: parent.hash(),
            extra_data: xone_primitives::ExtraFieldsV2 {
                round: 5,
                quorum_cert: xone_primitives::QuorumCert {
                    proposed_block_info: xone_primitives::BlockInfo {
                        hash: parent.hash(),
                        round: 4,
                        number: 84_999_999,
                    },
                    signatures: vec![],
                    gap_number: 84_999_000,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        let price = 700_000_000_000u128;
        let run = |txs: Vec<(Address, Address)>| {
            let senders: Vec<Address> = txs.iter().map(|t| t.0).collect();
            let body = Body {
                transactions: txs.iter().map(|t| tx(t.0, t.1, 21_000, price)).collect(),
                uncles: vec![],
                withdrawals: None,
            };
            execute_simulated(
                &spec,
                &mem,
                &header,
                author,
                &body,
                &senders,
                &parent,
                &mem,
                SimFlags::default(),
            )
        };
        run(vec![(plain, other)]).expect("a block of listed-free transactions runs");
        match run(vec![(plain, other), (listed, other)]) {
            Err(ExecError::Denylisted {
                index: 1,
                address,
                side: DenySide::Sender,
            }) => {
                assert_eq!(address, listed);
            }
            other => panic!("listed sender: {other:?}"),
        }
        match run(vec![(plain, listed)]) {
            Err(ExecError::Denylisted {
                index: 0,
                address,
                side: DenySide::Recipient,
            }) => {
                assert_eq!(address, listed);
            }
            other => panic!("listed recipient: {other:?}"),
        }
    }

    /// A transaction with no value from `from` to `to` with the given fee cap and tip (type 2), or
    /// gas price (legacy, `tip` `None`), each at its full 256-bit width.
    fn wide_tx(from: Address, to: Address, cap: U256, tip: Option<U256>) -> Bytes {
        Tx {
            ty: if tip.is_some() { 2 } else { 0 },
            chain_id: Some(51),
            nonce: 0,
            gas_price: cap,
            priority_fee: tip,
            gas: 100_000,
            to: Some(to),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            from,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        }
        .unsigned_raw()
    }

    /// geth-XDC `buyGas` (`core/state_transition.go`): for a call to a registered TRC21 token only
    /// the token capacity must cover `gas * token price`; the fee cap of the transaction is never
    /// compared with the sender balance, so a fee field wider than 128 bits from an unfunded sender
    /// executes, and the capacity pays `gas used * token price`. The same transaction to an
    /// ordinary address is refused (no balance covers gas * fee cap).
    #[test]
    fn a_wide_fee_to_a_trc21_token_executes_and_the_capacity_pays() {
        use xone_state::system_contracts::{dyn_array_slot, trc21_issuer};
        let spec = xone_chainspec::Network::Apothem.spec();
        let (author, sender, token) = (
            Address::repeat_byte(0xcb),
            Address::repeat_byte(0x10),
            Address::repeat_byte(0x42),
        );
        let issuer = trc21_issuer::issuer(&spec);
        let capacity = U256::from(10u128.pow(18));
        let mut mem = Mem::default();
        // the issuer holds the XDC deposit behind the capacity, and pays the fee out of it
        mem.accounts.insert(
            issuer,
            Account {
                balance: WideBalance::from(capacity),
                ..Account::default()
            },
        );
        mem.slots
            .insert((issuer, B256::from(U256::from(1))), U256::from(1));
        mem.slots.insert(
            (issuer, B256::from(dyn_array_slot(U256::from(1), 0, 1))),
            U256::from_be_bytes(token.into_word().0),
        );
        mem.slots
            .insert((issuer, trc21_issuer::capacity_slot(token)), capacity);
        assert_eq!(
            trc21_issuer::capacities(&mem, issuer).get(&token),
            Some(&capacity)
        );
        let parent = Header {
            number: 84_999_999,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 85_000_000,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_002,
            base_fee: Some(U256::from(625_000_000_000u64)),
            parent_hash: parent.hash(),
            extra_data: xone_primitives::ExtraFieldsV2 {
                round: 5,
                quorum_cert: xone_primitives::QuorumCert {
                    proposed_block_info: xone_primitives::BlockInfo {
                        hash: parent.hash(),
                        round: 4,
                        number: 84_999_999,
                    },
                    signatures: vec![],
                    gap_number: 84_999_000,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        let run = |raw: Bytes| {
            let body = Body {
                transactions: vec![raw],
                uncles: vec![],
                withdrawals: None,
            };
            execute_simulated(
                &spec,
                &mem,
                &header,
                author,
                &body,
                &[sender],
                &parent,
                &mem,
                SimFlags::default(),
            )
        };
        let price = U256::from(fees::trc21_gas_price(&spec, header.number));
        let wide = [U256::from(1) << 128, U256::from(1) << 130, U256::MAX];
        for v in wide {
            for tip in [Some(U256::ZERO), Some(v), None] {
                let out = run(wide_tx(sender, token, v, tip))
                    .unwrap_or_else(|e| panic!("fee {v:#x} tip {tip:?}: {e:?}"));
                assert!(out.receipts[0].success, "fee {v:#x} tip {tip:?}");
                assert_eq!(out.gas_used, 21_000, "fee {v:#x} tip {tip:?}");
                assert_eq!(
                    out.diff
                        .storage
                        .get(&(issuer, trc21_issuer::capacity_slot(token)))
                        .copied(),
                    Some(capacity - U256::from(21_000u64) * price),
                    "fee {v:#x} tip {tip:?}: the capacity pays gas used * token price"
                );
                let s = out.diff.accounts.get(&sender).and_then(|a| a.as_ref());
                assert_eq!(s.map(|a| a.nonce), Some(1));
                assert_eq!(
                    s.map(|a| a.balance.clone()),
                    Some(WideBalance::from(U256::ZERO)),
                    "the sender pays nothing"
                );
                // the same fee to an ordinary address decodes, then is refused: no balance covers it
                match run(wide_tx(sender, Address::repeat_byte(0xdd), v, tip)) {
                    Err(e @ ExecError::Execution { index: 0, .. }) => {
                        // geth: insufficient funds for gas * price; revm checks gas * fee cap in
                        // u128 first and names the overflow. Either way the transaction is refused.
                        let e = e.to_string();
                        assert!(
                            e.contains("fund") || e.contains("overflow payment"),
                            "fee {v:#x} tip {tip:?}: {e}"
                        );
                    }
                    other => panic!("fee {v:#x} tip {tip:?} to a plain address: {other:?}"),
                }
            }
        }
        // geth `preCheck` `ErrTipAboveFeeCap` at full width, to the token and to a plain address:
        // a tip of 2^130 over a fee cap of 2^128 is refused (both saturate to the same `u128`);
        // equal wide values to the token run
        let (two128, two130) = (U256::from(1) << 128, U256::from(1) << 130);
        for to in [token, Address::repeat_byte(0xdd)] {
            match run(wide_tx(sender, to, two128, Some(two130))) {
                Err(ExecError::Execution { index: 0, reason }) => {
                    assert!(
                        reason.contains("max priority fee per gas higher"),
                        "{reason}"
                    );
                }
                other => panic!("tip above cap to {to}: {other:?}"),
            }
        }
        for v in [two130, U256::MAX] {
            let out = run(wide_tx(sender, token, v, Some(v))).expect("equal wide fee cap and tip");
            assert!(out.receipts[0].success);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod checkpoint_validators_tests {
    use super::*;

    /// A state with no 0x90 entries: every masternode's randomize value is 0.
    struct Empty;
    impl StateRead for Empty {
        fn account(&self, _: Address) -> Option<xone_state::Account> {
            None
        }
        fn storage(&self, _: Address, _: B256) -> U256 {
            U256::ZERO
        }
        fn root_with(&self, _: &xone_state::StateDiff) -> Result<B256, xone_state::Missing> {
            Ok(B256::ZERO)
        }
    }

    fn checkpoint(number: u64, validators: Vec<u8>) -> Header {
        let mut extra = vec![0u8; 32];
        for i in 1..=3u8 {
            extra.extend_from_slice(Address::repeat_byte(i).as_slice());
        }
        extra.extend_from_slice(&[0u8; 65]);
        Header {
            number,
            extra_data: extra.into(),
            validators: validators.into(),
            ..Default::default()
        }
    }

    /// geth #1988: a V1 checkpoint whose M2 list is not the 0x90 one is refused; Apothem, the
    /// ignore-listed checkpoints and non-checkpoint blocks are not checked.
    #[test]
    fn m2_list_must_come_from_0x90() {
        let spec = xone_chainspec::mainnet();
        let good = xone_consensus::v1::m2::validators(&vec![(vec![], B256::ZERO); 3]);
        let mut bad = good.clone();
        bad[3] ^= 1;
        verify_checkpoint_validators(&spec, &Empty, &checkpoint(1800, good.clone())).unwrap();
        assert!(matches!(
            verify_checkpoint_validators(&spec, &Empty, &checkpoint(1800, bad.clone())),
            Err(ExecError::Header(HeaderError::InvalidCheckpointValidators))
        ));
        assert!(verify_checkpoint_validators(&spec, &Empty, &checkpoint(1800, vec![])).is_err());
        verify_checkpoint_validators(&spec, &Empty, &checkpoint(1801, bad.clone())).unwrap();
        verify_checkpoint_validators(&spec, &Empty, &checkpoint(27_307_800, bad.clone())).unwrap();
        let mut apothem = spec.clone();
        apothem.chain_id = 51;
        verify_checkpoint_validators(&apothem, &Empty, &checkpoint(1800, bad)).unwrap();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod minted_record_first_checkpoint_tests {
    use super::*;
    use std::collections::BTreeMap;
    use xone_consensus::chain::{HeaderView, SignTx};
    use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
    use xone_state::system_contracts::minted_record_0x9a as minted;

    fn blk_hash(n: u64) -> B256 {
        keccak256(n.to_be_bytes())
    }

    /// A chain of headers 0..=parent of the checkpoint, with V2 from genesis and no earlier
    /// countable epoch switch. Burns are a fixed amount per block so the MintedRecord total is
    /// determined.
    struct Chain {
        headers: BTreeMap<B256, HeaderView>,
        burn: U256,
    }

    impl Chain {
        fn new(last: u64, burn: U256) -> Self {
            let mut headers = BTreeMap::new();
            for n in 0..=last {
                let hash = blk_hash(n);
                // Block 0 is the V2 switch (an epoch switch). Block 1 is the first V2 block
                // (switch + 1), which the walk does not count. Nothing else is a switch.
                let epoch_switch = n == 0 || n == 1;
                headers.insert(
                    hash,
                    HeaderView {
                        number: n,
                        hash,
                        parent_hash: if n == 0 { B256::ZERO } else { blk_hash(n - 1) },
                        miner: Address::repeat_byte(1),
                        epoch_switch,
                    },
                );
            }
            Self { headers, burn }
        }
    }

    impl StateRead for Chain {
        fn account(&self, _: Address) -> Option<xone_state::Account> {
            None
        }
        fn storage(&self, _: Address, _: B256) -> U256 {
            U256::ZERO
        }
        fn root_with(&self, _: &xone_state::StateDiff) -> Result<B256, xone_state::Missing> {
            Ok(B256::ZERO)
        }
    }

    impl BlockReader for Chain {
        fn header(&self, hash: B256, _: u64) -> Option<HeaderView> {
            self.headers.get(&hash).copied()
        }
        fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
            Some(Vec::new())
        }
    }

    impl Env for Chain {
        fn hash_of(&self, n: u64) -> Option<B256> {
            Some(blk_hash(n))
        }
        fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
            Some(vec![Address::repeat_byte(1)])
        }
        fn wide_balances(&self) -> Vec<(Address, xone_primitives::WideBalance)> {
            vec![]
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
            Some(Vec::new())
        }
        fn burn(&self, _: u64) -> Option<U256> {
            Some(self.burn)
        }
    }

    fn v2_switch_header(number: u64, round: u64, parent: &Header) -> Header {
        Header {
            number,
            parent_hash: parent.hash(),
            extra_data: ExtraFieldsV2 {
                round,
                quorum_cert: QuorumCert {
                    proposed_block_info: BlockInfo {
                        hash: parent.hash(),
                        round: round.saturating_sub(1),
                        // QC for the V2 switch block makes this header an epoch switch.
                        number: 0,
                    },
                    signatures: vec![],
                    gap_number: 0,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        }
    }

    /// A V2 network that switches at genesis, with the first epoch and the reward period at the
    /// same height and the tiered-reward fork already active, must still write the MintedRecord
    /// account at that first epoch switch (canonical HookReward skips only switch-block + 1).
    #[test]
    fn a_v2_tiered_epoch_at_the_first_checkpoint_writes_the_minted_record() {
        let period = 900u64;
        let mut spec = xone_chainspec::apothem();
        let v2 = spec.xdpos.v2.as_mut().unwrap();
        v2.switch_block = 0;
        v2.switch_epoch = 0;
        spec.xdpos.epoch = period;
        spec.xdpos.reward_checkpoint = period;
        spec.tip_fixed_reward = ForkBlock::At(0);
        spec.tip_proportional_reward = ForkBlock::Never;
        assert!(
            !spec.xdpos.foundation_wallet.is_zero(),
            "apothem has a foundation wallet"
        );

        let burn = U256::from(3u64);
        let parent_number = period - 1;
        let env = Chain::new(parent_number, burn);
        let parent = Header {
            number: parent_number,
            parent_hash: blk_hash(parent_number - 1),
            ..Header::default()
        };
        // locate walks from header.parent_hash = blk_hash(parent), not parent.hash().
        let mut header = v2_switch_header(period, period, &parent);
        header.parent_hash = blk_hash(parent_number);

        let mut db = Overlay::new(&env, &env);
        let rec = pay_checkpoint_reward(&spec, &parent, &env, &env, &header, &mut db, true)
            .expect("checkpoint reward");
        assert!(
            rec.is_some(),
            "a due V2 tiered epoch must not skip the hook"
        );
        let account = db
            .account(minted::ADDRESS)
            .expect("MintedRecord account must exist");
        assert_eq!(account.nonce, 1);
        let epoch = 1u64; // switch_epoch 0 + round/epoch (900/900)
        assert_eq!(
            db.slot(minted::ADDRESS, minted::onset_epoch()),
            U256::from(epoch)
        );
        assert_eq!(
            db.slot(minted::ADDRESS, minted::onset_block()),
            U256::from(period)
        );
        assert_eq!(
            db.slot(minted::ADDRESS, minted::post_minted(epoch)),
            U256::ZERO
        );
        assert_eq!(
            db.slot(minted::ADDRESS, minted::post_reward_block(epoch)),
            U256::from(period)
        );
        assert_eq!(
            db.slot(minted::ADDRESS, minted::post_burned(epoch)),
            burn * U256::from(period) // blocks 0..=899
        );
    }

    /// The V1 `number <= period` skip is unchanged: a V1 checkpoint at the first period still
    /// writes nothing to the MintedRecord account.
    #[test]
    fn a_v1_checkpoint_at_the_first_period_does_not_write_the_minted_record() {
        let period = 900u64;
        let spec = xone_chainspec::apothem();
        // Apothem's V2 switch is far above 900, so block 900 is a V1 checkpoint.
        assert!(spec.xdpos.v2.as_ref().unwrap().switch_block > period);
        let env = Chain::new(period - 1, U256::from(3u64));
        let parent = Header {
            number: period - 1,
            parent_hash: blk_hash(period - 2),
            ..Header::default()
        };
        let header = Header {
            number: period,
            parent_hash: blk_hash(period - 1),
            extra_data: {
                // V1 checkpoint extra: 32 vanity + 3 masternodes + 65 seal
                let mut extra = vec![0u8; 32];
                for i in 1..=3u8 {
                    extra.extend_from_slice(Address::repeat_byte(i).as_slice());
                }
                extra.extend_from_slice(&[0u8; 65]);
                extra.into()
            },
            ..Header::default()
        };
        let mut db = Overlay::new(&env, &env);
        let rec = pay_checkpoint_reward(&spec, &parent, &env, &env, &header, &mut db, true)
            .expect("V1 first checkpoint is a no-op, not an error");
        assert!(rec.is_none());
        assert!(db.account(minted::ADDRESS).is_none());
    }
}
