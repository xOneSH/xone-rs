//! What the handlers need from the node. The node wires these over `xone-sync::Chain` (the
//! [`ChainApi`]), the executor and state of a block ([`StateApi`]), the pool of `xone-builder`
//! ([`PoolApi`]), the peer set ([`NetApi`]) and the XDPoS engine ([`ConsensusApi`]). Every method
//! is synchronous: the server runs handlers on a blocking pool with a deadline (ADR-007 section 4).
//! A backend error is an [`RpcError`]; a read below the retained history is
//! [`xone_sync::bootstrap::retention::Missing`] converted with `?`.

use crate::types::RpcError;
use alloy_primitives::{Address, Bytes, B256, U256};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    path::PathBuf,
    rc::Rc,
    sync::{atomic::AtomicBool, Arc},
    time::Instant,
};
use xone_chainspec::ChainSpec;
use xone_consensus::v1::snapshot::Snapshot;
use xone_executor::live::{LiveHooks, LiveTxOutcome};
use xone_primitives::Header;
use xone_state::{Account, StateRead};
use xone_sync::bootstrap::retention::{Class, Missing};

impl dyn StateApi {
    /// [`StateApi::state`] returning the value `f` computes.
    pub fn query<R>(&self, block: B256, f: impl FnOnce(&dyn StateRead) -> R) -> Result<R, Missing> {
        let (mut f, mut out) = (Some(f), None);
        self.state(block, &mut |s| out = f.take().map(|f| f(s)))?;
        // an implementation that never ran `f` answers nothing rather than a default
        out.ok_or(Missing::UnsupportedHistory {
            class: Class::State,
            block: 0,
            floor: 0,
            pivot: 0,
        })
    }

    /// [`StateApi::pending_state`] returning the value `f` computes.
    pub fn query_pending<R>(&self, f: impl FnOnce(&dyn StateRead) -> R) -> Result<R, Missing> {
        let (mut f, mut out) = (Some(f), None);
        self.pending_state(&mut |s| out = f.take().map(|f| f(s)))?;
        out.ok_or(Missing::UnsupportedHistory {
            class: Class::State,
            block: 0,
            floor: 0,
            pivot: 0,
        })
    }
}

/// A canonical or side block with its consensus encoding.
#[derive(Debug, Clone)]
pub struct BlockView {
    pub hash: B256,
    pub header: Header,
    /// Transactions as the body carries them (legacy RLP list, or type byte and payload).
    pub txs: Vec<Bytes>,
    pub uncles: Vec<Header>,
    /// The block RLP. `debug_getRawBlock` returns it and `size` is its length (geth `Block.Size`).
    pub raw: Bytes,
    /// The total difficulty after the block; `None` when the node does not know the exact value.
    /// Only GraphQL serves it: geth-XDC leaves the key out of block objects.
    pub td: Option<U256>,
    /// Consensus-encoded withdrawals (Shanghai+). `None` when the header has no withdrawals root.
    pub withdrawals: Option<Vec<alloy_primitives::Bytes>>,
}

/// A request-scoped snapshot of the canonical chain. Every hash in `hashes` was
/// read together with `head` and `generation`; a later generation or a number whose
/// canonical hash no longer matches is a different branch.
#[derive(Clone, Debug)]
pub struct ChainView {
    pub head: (u64, B256),
    pub finalized: Option<u64>,
    /// Engine-API `safe` tag after `forkchoiceUpdated`. `None` until then.
    pub safe: Option<u64>,
    pub generation: u64,
    pub hashes: Vec<(u64, B256)>,
}

/// `admin_chainStatus`: retained history, the head, and missing ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStatus {
    pub first_retained: u64,
    pub latest: u64,
    /// Snap or snapshot pivot; 0 when the node followed from genesis.
    pub pivot: u64,
    /// Inclusive missing ranges, oldest first. Empty when history is continuous from genesis.
    pub gaps: Vec<(u64, u64)>,
}

pub trait ChainApi: Send + Sync {
    /// The accounts whose record block `hash` wrote (its state diff), for
    /// `xdc_getBalanceChanges`. Empty outside the retained window: the caller checks the
    /// parent state first. `None`: not served by this backend.
    fn touched_accounts(&self, _hash: B256) -> Option<Vec<Address>> {
        None
    }
    /// The state diff block `hash` committed (accounts after it, `None` deleted, and the storage
    /// slots it wrote), for `xdc_getBlockExecutionOutcomes`. `None`: not served here or
    /// outside the retained window.
    fn block_diff(&self, _hash: B256) -> Option<xone_state::StateDiff> {
        None
    }
    /// The EIP-8037 gas counters `(execution, state)` after the last transaction of block `hash`,
    /// when this node executed it recently. `None`: not kept, or a block before Amsterdam.
    fn block_gas_dims(&self, _hash: B256) -> Option<(u64, u64)> {
        None
    }
    fn spec(&self) -> &ChainSpec;
    fn head(&self) -> (u64, B256);
    /// `admin_chainStatus`.
    fn chain_status(&self) -> ChainStatus {
        let (latest, _) = self.head();
        ChainStatus {
            first_retained: 0,
            latest,
            pivot: 0,
            gaps: Vec::new(),
        }
    }
    fn hash_by_number(&self, number: u64) -> Option<B256>;
    fn block(&self, hash: B256) -> Option<BlockView>;
    /// Unsealed next block: canonical head plus executable pool transactions, no seal or commit.
    /// `None` when this backend does not serve a pending view.
    fn pending_block(&self) -> Result<Option<BlockView>, RpcError> {
        Ok(None)
    }
    fn header(&self, hash: B256) -> Option<Header>;
    /// Header of `hash` on the canonical chain or on a stored side branch (Engine API checks).
    fn engine_header(&self, hash: B256) -> Option<Header> {
        self.header(hash)
    }
    /// `Receipt.MarshalBinary` of every receipt of the block.
    fn receipts(&self, hash: B256) -> Option<Vec<Bytes>>;
    /// The canonical block and index of a transaction.
    fn tx_location(&self, tx: B256) -> Option<(B256, u64)>;
    /// Stored Parity flat traces of `block` (every transaction when `index` is `None`), if the
    /// optional trace store has them. Default: none (live tracing).
    fn stored_flat_traces(
        &self,
        _block: B256,
        _index: Option<usize>,
    ) -> Option<Vec<serde_json::Value>> {
        None
    }
    /// Blocks that touch `who`, from the optional `--ots.index`: below `start`
    /// descending when `before`, else above `start` ascending; at most `max`. `None` when the
    /// index is off or does not cover every block up to `head`; the caller then scans.
    fn ots_index_blocks(
        &self,
        _who: Address,
        _start: u64,
        _before: bool,
        _max: usize,
        _head: u64,
    ) -> Option<Vec<u64>> {
        None
    }
    /// The blocks in `[from, to]` that can hold a trace from or to any of `who`, from
    /// `--ots.index.frames`, so `trace_filter` traces only those. `None` when the index
    /// is off, holds no call frames or does not cover every block up to `head`.
    fn trace_index_blocks(
        &self,
        _who: &[Address],
        _from: u64,
        _to: u64,
        _head: u64,
    ) -> Option<std::collections::BTreeSet<u64>> {
        None
    }
    /// Positions of the transactions of `block` in which `who` is a call-frame `from` or `to`,
    /// from `--ots.index.frames`. Default: none.
    fn ots_index_frame_txs(&self, _who: Address, _block: u64) -> Result<Vec<usize>, RpcError> {
        Ok(Vec::new())
    }
    /// `Ok` when `class` of `block` is held (`Retention::is_within`).
    fn history(&self, class: Class, block: u64) -> Result<(), Missing>;
    /// First block in `[from, to]` (or `[from, to]` descending when `from > to`) whose
    /// header is present and whose state is retained (`debug_getAccessibleState`).
    fn accessible_state(&self, from: u64, to: u64) -> Result<u64, RpcError> {
        let (head, _) = self.head();
        if from > head && to > head {
            return Err(RpcError::server("no headers in given range"));
        }
        let start = from.min(head);
        let end = to.min(head);
        let mut n = start;
        let mut saw_header = false;
        loop {
            if self.hash_by_number(n).is_some() {
                saw_header = true;
                match self.history(Class::State, n) {
                    Ok(()) => return Ok(n),
                    Err(Missing::UnsupportedHistory { floor, .. }) => {
                        if start <= end && floor > n && floor <= end {
                            n = floor;
                            continue;
                        }
                    }
                    Err(e) => return Err(RpcError::server(e.to_string())),
                }
            }
            if n == end {
                break;
            }
            if start <= end {
                n += 1;
            } else {
                n -= 1;
            }
        }
        if !saw_header {
            return Err(RpcError::server("no headers in given range"));
        }
        Err(RpcError::server("no accessible state in given range"))
    }
    /// The `earliest` tag: the first block whose body and receipts are kept, 0 with full
    /// history. geth `HistoryPruningCutoff`.
    fn earliest(&self) -> u64 {
        let floor = |class| match self.history(class, 0) {
            Err(Missing::UnsupportedHistory { floor, .. }) => floor,
            _ => 0,
        };
        floor(Class::Body).max(floor(Class::Receipt))
    }
    /// Log-query floor. Defaults to the receipt history window.
    fn history_logs(&self, block: u64) -> Result<(), Missing> {
        self.history(Class::Receipt, block)
    }
    /// Log query over `from..=to` with an address filter. Defaults to
    /// [`Self::history_logs`] at `from` (no selective retention).
    fn history_logs_filtered(
        &self,
        from: u64,
        _to: u64,
        _addrs: &[Address],
    ) -> Result<(), Missing> {
        self.history_logs(from)
    }
    /// Receipts that `--history.retain-logs` kept for pruned block `hash`; `None` when the
    /// block was kept in the old format or nothing is kept.
    fn selective_receipts(&self, hash: B256) -> Option<Vec<xone_sync::store::SelectiveReceipt>> {
        let _ = hash;
        None
    }
    /// `(start, current, highest)` while syncing, `None` when in sync.
    fn syncing(&self) -> Option<(u64, u64, u64)>;
    /// The validator key of this node, when it mines (`eth_coinbase`, `eth_mining`; xOneGo 8733eb54).
    fn mining_as(&self) -> Option<Address>;
    /// The number of the highest QC-committed V2 block (the `finalized` tag), `None` before V2.
    /// After `engine_forkchoiceUpdated`, the Engine-API finalized hash if one was set.
    fn finalized(&self) -> Option<u64>;
    /// The Engine-API `safe` block after `forkchoiceUpdated`. `None` until then.
    fn safe(&self) -> Option<u64> {
        None
    }
    /// Record the canonical `safe` and `finalized` numbers from a valid `forkchoiceUpdated`.
    /// A `None` argument leaves that tag unchanged. XDPoS nodes that never see Engine API
    /// calls keep the existing tags.
    fn set_engine_forkchoice(&self, _safe: Option<u64>, _finalized: Option<u64>) {}
    /// Execute and store an Engine API payload without setting the head.
    fn engine_new_payload(&self, _p: EngineNewPayload) -> Result<EngineStatus, RpcError> {
        Err(RpcError::server(
            "Engine API newPayload is not served by this backend",
        ))
    }
    /// Set the canonical head and optional payload attributes.
    fn engine_forkchoice(
        &self,
        _head: B256,
        _safe: B256,
        _finalized: B256,
        _attrs: Option<EngineAttrs>,
    ) -> Result<(EngineStatus, Option<[u8; 8]>), RpcError> {
        Err(RpcError::server(
            "Engine API forkchoiceUpdated is not served by this backend",
        ))
    }
    /// Adopt the consensus client's custody columns from `engine_forkchoiceUpdatedV4` (EIP-8070).
    fn engine_set_custody(&self, _mask: [u8; 16]) {}
    fn engine_get_payload(&self, _id: [u8; 8]) -> Result<EngineBuilt, RpcError> {
        Err(RpcError::server(
            "Engine API getPayload is not served by this backend",
        ))
    }
    /// `(transactions, withdrawals)` of a stored block, including a non-canonical payload.
    fn engine_payload_body(&self, _hash: B256) -> Option<(Vec<Bytes>, Option<Vec<Bytes>>)> {
        None
    }
    fn engine_request_backfill(&self, _hash: B256) {}
    fn engine_has_block(&self, hash: B256) -> bool {
        self.header(hash).is_some()
    }
    fn engine_canonical(&self, hash: B256) -> bool {
        self.header(hash)
            .is_some_and(|h| self.hash_by_number(h.number) == Some(hash))
    }
    /// Store generation at the last published commit, prune, or unwind. A range
    /// response that observes a different generation mid-read is not one branch.
    fn generation(&self) -> u64 {
        0
    }
    /// Candidate blocks and the index coverage for a log query. `None` means
    /// there is no usable coverage: the caller must scan and must not treat this as
    /// "no matches".
    fn log_index_hint(
        &self,
        _from: u64,
        _to: u64,
        _addrs: &[Address],
        _topics: &[Vec<B256>],
    ) -> Option<(Vec<u64>, (u64, u64))> {
        None
    }
    /// Head, finalized tag, store generation, and optionally the canonical hashes of
    /// `range` (inclusive), taken as one view so a reorg cannot mix branches mid-request.
    fn chain_view(&self, range: Option<(u64, u64)>) -> ChainView {
        let head = self.head();
        let to = range.map(|(f, t)| (f, t.min(head.0)));
        let hashes = match to {
            Some((f, t)) if f <= t => (f..=t)
                .filter_map(|n| self.hash_by_number(n).map(|h| (n, h)))
                .collect(),
            _ => Vec::new(),
        };
        ChainView {
            head,
            finalized: self.finalized(),
            safe: self.safe(),
            generation: self.generation(),
            hashes,
        }
    }
    /// Memory-only invalid-block record, newest first (`debug_getBadBlocks`).
    fn bad_blocks(&self) -> Vec<(B256, u64, String)> {
        Vec::new()
    }
    /// Rewind the canonical head (`debug_setHead`). Must refuse a target below the committed
    /// floor and must not run while this node produces blocks.
    fn set_head(&self, _number: u64) -> Result<(), RpcError> {
        Err(RpcError::server(
            "debug_setHead is not served by this backend",
        ))
    }
    /// MDBX (or equivalent) table stats as text (`debug_chaindbProperty`).
    fn chaindb_property(&self, _key: &str) -> Result<String, RpcError> {
        Err(RpcError::server(
            "debug_chaindbProperty is not served by this backend",
        ))
    }
    /// Number of frozen header records (`debug_dbAncients`).
    fn ancients(&self) -> Result<u64, RpcError> {
        Ok(0)
    }
    /// Raw frozen segment bytes for `kind` at `number` (`debug_dbAncient`).
    /// `None` if the record is missing; backends error on an unsealed generation.
    fn ancient(
        &self,
        _kind: &str,
        _number: u64,
    ) -> Result<Option<alloy_primitives::Bytes>, RpcError> {
        Err(RpcError::server(
            "debug_dbAncient is not served by this backend",
        ))
    }
    /// Raw MDBX value for a composite `table/hex` key (`debug_dbGet`).
    fn db_get(
        &self,
        _table: &str,
        _key: &[u8],
    ) -> Result<Option<alloy_primitives::Bytes>, RpcError> {
        Err(RpcError::server(
            "debug_dbGet is not served by this backend",
        ))
    }
    /// Current durable state-checkpoint spacing, in blocks.
    fn trie_flush_interval(&self) -> u64 {
        0
    }
    /// Updates the spacing; backends refuse `0`.
    fn set_trie_flush_interval(&self, _n: u64) -> Result<u64, RpcError> {
        Err(RpcError::server(
            "debug_setTrieFlushInterval is not served by this backend",
        ))
    }
    /// One page of the flat state after `block`, hashed-key order (`debug_accountRange`,
    /// `debug_dumpBlock`). `max` is capped by the caller; `cancel` is checked between rows.
    #[allow(
        clippy::too_many_arguments,
        reason = "a page request carries the start key, the size, three output flags and the cancel flag"
    )]
    fn account_page(
        &self,
        _block: B256,
        _start: B256,
        _max: usize,
        _no_code: bool,
        _no_storage: bool,
        _incompletes: bool,
        _cancel: &AtomicBool,
    ) -> Result<AccountPage, RpcError> {
        Err(RpcError::server(
            "debug_accountRange is not served by this backend",
        ))
    }
    /// Storage of `address` after `block` (post-block state; mid-tx is a later slice), hashed
    /// slot order (`debug_storageRangeAt`). `cancel` is checked between rows.
    fn storage_page(
        &self,
        _block: B256,
        _tx_index: u64,
        _address: Address,
        _start: B256,
        _max: usize,
        _cancel: &AtomicBool,
    ) -> Result<StoragePage, RpcError> {
        Err(RpcError::server(
            "debug_storageRangeAt is not served by this backend",
        ))
    }
    /// Counts and bytes of the flat state after `block` (`debug_stateSize`). `cancel` is checked
    /// between rows.
    fn state_size(
        &self,
        _block: B256,
        _cancel: &AtomicBool,
    ) -> Result<xone_sync::store::StateSize, RpcError> {
        Err(RpcError::server(
            "debug_stateSize is not served by this backend",
        ))
    }
    /// Addresses written by the state diffs of blocks `from..=to` (`debug_getModifiedAccounts*`).
    /// The caller caps the span; `cancel` is checked between blocks.
    fn modified_accounts(
        &self,
        _from: u64,
        _to: u64,
        _cancel: &AtomicBool,
    ) -> Result<Vec<Address>, RpcError> {
        Err(RpcError::server(
            "debug_getModifiedAccounts is not served by this backend",
        ))
    }
}

/// One account in a debug state page, keyed by `keccak(address)`.
#[derive(Debug, Clone)]
pub struct DebugAccount {
    pub hashed: B256,
    pub address: Option<Address>,
    pub account: Account,
    pub code: Option<Bytes>,
    /// `(hashed_slot, preimage, value)`; empty when the caller asked for no storage.
    pub storage: Vec<(B256, Option<B256>, U256)>,
}

/// A capped page of accounts in hashed-key order.
#[derive(Debug, Clone)]
pub struct AccountPage {
    pub root: B256,
    pub accounts: Vec<DebugAccount>,
    pub next: Option<B256>,
}

/// A capped page of one account's storage in hashed-slot order.
#[derive(Debug, Clone)]
pub struct StoragePage {
    pub storage: Vec<(B256, Option<B256>, U256)>,
    pub next: Option<B256>,
}

/// `eth_call` and `eth_estimateGas` input (geth `TransactionArgs`).
#[derive(Debug, Clone, Default)]
pub struct CallRequest {
    pub from: Option<Address>,
    pub to: Option<Address>,
    pub gas: Option<u64>,
    pub gas_price: Option<U256>,
    pub max_fee: Option<U256>,
    pub max_priority_fee: Option<U256>,
    pub value: Option<U256>,
    pub data: Bytes,
    pub nonce: Option<u64>,
    /// `None`: not given (a legacy-style call); `Some`: the EIP-2930 list, possibly empty.
    pub access_list: Option<Vec<AccessTuple>>,
    /// Given by the caller and equal to the node's.
    pub chain_id: Option<u64>,
    /// EIP-4844 fields of the call, accepted only under `ethereum_rules`.
    pub blob_fee_cap: Option<U256>,
    pub blob_hashes: Vec<B256>,
    /// EIP-7702 authorization list, accepted only under `ethereum_rules`.
    pub authorizations: Vec<xone_executor::tx::Auth>,
    /// `stateOverride` / `blockOverrides` (geth `internal/ethapi/override`), for this call only.
    pub overrides: xone_executor::call::Overrides,
    /// `mode` and `pqAlg` given, the call is priced as a type `0x50` (`pq_json::call_fields`).
    pub pq: Option<xone_executor::call::PqCall>,
}

/// One EIP-2930 access-list entry (geth `types.AccessTuple`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessTuple {
    pub address: Address,
    pub storage_keys: Vec<B256>,
}

#[derive(Debug, Clone)]
pub struct CallOutput {
    pub output: Bytes,
    pub gas_used: u64,
    /// The revert or VM error text, when the call failed.
    pub error: Option<String>,
}

/// The answer of `eth_createAccessList` (geth `accessListResult`).
#[derive(Debug, Clone, Default)]
pub struct AccessListOut {
    pub access_list: Vec<AccessTuple>,
    pub gas_used: u64,
    /// The VM error of the last run (`execution reverted`, `out of gas`, ...).
    pub error: Option<String>,
}

/// A tracer and its config (geth `tracers/native`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tracer {
    Call {
        only_top_call: bool,
        with_log: bool,
    },
    Prestate(xone_executor::trace::PrestateConfig),
    /// The struct (opcode) logger, geth's default (`logger.Config`); `limit` caps the encoded
    /// size of the steps, 0 is no cap.
    Struct {
        enable_memory: bool,
        disable_stack: bool,
        disable_storage: bool,
        enable_return_data: bool,
        limit: usize,
    },
    /// `opcodeSummaryTracer`: per-opcode step counts and gas.
    Opcodes,
    /// `consoleTracer`: decoded Solidity console messages.
    Console,
    /// geth `keccak256PreimageTracer`: hash to KECCAK256 input.
    Keccak,
    /// geth `erc7562Tracer`: the ERC-4337 validation tracer.
    Erc7562(xone_executor::erc7562::Erc7562Config),
}

/// One frame of the `callTracer` output (geth `tracers/native/call.go`).
#[derive(Debug, Clone, Default)]
pub struct CallFrame {
    pub kind: String,
    pub from: Address,
    pub to: Option<Address>,
    pub value: Option<U256>,
    pub gas: u64,
    pub gas_used: u64,
    pub input: Bytes,
    pub output: Option<Bytes>,
    pub error: Option<String>,
    pub revert_reason: Option<String>,
    pub calls: Vec<CallFrame>,
    /// The logs this frame emitted itself, in emission order (`withLog`). A reverted frame and its
    /// reverted descendants carry none, as in geth `callTracer.OnExit` / `clearFailedLogs`.
    pub logs: Vec<CallLog>,
}

/// One `callTracer` log (geth `tracers/native/call.go` `callLog`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallLog {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
    /// The number of child calls made by the frame before the log was emitted.
    pub position: u64,
    /// The receipt log index.
    pub index: u64,
}

/// One account of the `prestateTracer` output (geth `tracers/native/prestate.go`).
#[derive(Debug, Clone, Default)]
pub struct PreAccount {
    pub code_hash: Option<B256>,
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code: Option<Bytes>,
    pub storage: BTreeMap<B256, B256>,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum TraceOut {
    Call(CallFrame),
    /// The struct logger's result, the steps not yet capped by `limit`.
    Struct(xone_executor::trace::StructResult),
    Opcodes(xone_executor::trace::OpcodeSummary),
    Console(xone_executor::console::ConsoleTrace),
    Keccak(BTreeMap<B256, Bytes>),
    Erc7562(xone_executor::erc7562::Erc7562Frame),
    Prestate {
        pre: BTreeMap<Address, PreAccount>,
        /// `diffMode` only.
        post: Option<BTreeMap<Address, PreAccount>>,
    },
}

/// State at a block, and what needs the executor.
/// Payload attributes of `testing_buildBlockV1` / `testing_commitBlockV1`.
#[derive(Debug, Clone)]
pub struct TestingAttrs {
    pub parent_beacon_root: B256,
    pub prev_randao: B256,
    pub slot_number: Option<u64>,
    pub fee_recipient: Address,
    pub gas_limit: u64,
    pub timestamp: u64,
}

/// Result of `testing_buildBlockV1` (not imported).
#[derive(Debug, Clone)]
pub struct TestingBuilt {
    pub header: xone_primitives::Header,
    pub txs: Vec<Bytes>,
    pub bal: Bytes,
    pub block_value: U256,
}

/// Status of an Engine API `newPayload` / `forkchoiceUpdated`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineStatus {
    Valid {
        latest_valid: B256,
    },
    Invalid {
        latest_valid: Option<B256>,
        error: String,
    },
    Syncing,
    Accepted,
}

/// A parsed execution payload plus the sidecar arguments of `newPayloadV3`/`V4`.
#[derive(Debug, Clone)]
pub struct EngineNewPayload {
    pub header: xone_primitives::Header,
    pub claimed_hash: B256,
    pub transactions: Vec<Bytes>,
    pub withdrawals: Option<Vec<Bytes>>,
    pub versioned_hashes: Option<Vec<B256>>,
    pub execution_requests: Option<Vec<Bytes>>,
    /// `blockAccessList` of `newPayloadV5` (EIP-7928 RLP): its keccak is the header commitment.
    pub block_access_list: Option<Bytes>,
    /// `inclusionList` of `newPayloadV6` (EIP-7805): consensus-encoded transactions, any of which
    /// may be malformed.
    pub inclusion_list: Option<Vec<Bytes>>,
}

/// `payloadAttributes` of `forkchoiceUpdated`.
#[derive(Debug, Clone)]
pub struct EngineAttrs {
    pub timestamp: u64,
    pub prev_randao: B256,
    pub suggested_fee_recipient: Address,
    pub withdrawals: Option<Vec<Bytes>>,
    pub parent_beacon_root: Option<B256>,
    /// `PayloadAttributesV4` (Amsterdam): the slot of the block and the gas limit to move toward.
    pub slot_number: Option<u64>,
    pub target_gas_limit: Option<u64>,
    /// `PayloadAttributesV5` (Bogota, EIP-7805): the transactions the block should include.
    pub inclusion_list: Option<Vec<Bytes>>,
}

/// What [`StateApi::validate_block`] checks besides the block itself.
#[derive(Debug, Clone)]
pub struct BlockCheckArgs {
    /// `registered_gas_limit`: the gas limit must move toward it from the parent's.
    pub registered_gas_limit: u64,
    /// Blocks the parent may be below the head (Reth's validation window).
    pub window: u64,
    /// The proposer's fee recipient, whose balances are reported.
    pub fee_recipient: Address,
}

/// The outcome of a read-only block run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockChecked {
    /// Balance of the fee recipient on the parent state and after the block.
    pub recipient_before: U256,
    pub recipient_after: U256,
    /// Receipt status of each transaction, in block order.
    pub statuses: Vec<bool>,
    /// Accounts in the block's post-state changes (reads are not exposed).
    pub changed: Vec<Address>,
}

/// A block built for `getPayload`.
#[derive(Debug, Clone)]
pub struct EngineBuilt {
    pub header: xone_primitives::Header,
    pub transactions: Vec<Bytes>,
    pub withdrawals: Option<Vec<Bytes>>,
    pub block_value: U256,
    pub requests: Vec<Bytes>,
    pub blobs_bundle: BlobsBundle,
    /// From Amsterdam: the RLP block access list the build produced (`ExecutionPayloadV4`).
    pub block_access_list: Option<Bytes>,
}

/// `blobsBundle` of `getPayloadV3`+: the sidecars of the payload's blob transactions in order.
#[derive(Debug, Clone, Default)]
pub struct BlobsBundle {
    pub commitments: Vec<Bytes>,
    pub proofs: Vec<Bytes>,
    pub blobs: Vec<Bytes>,
}

pub trait StateApi: Send + Sync {
    /// Runs `f` on the post-state of `block`, pinned for the whole call; `Missing` below the
    /// retained window. A caller reads through `f` so a retention move cannot turn into a default.
    fn state(&self, block: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing>;
    /// Head state after applying executable pool transactions; read-only, no seal or commit.
    fn pending_state(&self, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        let _ = f;
        Err(Missing::UnsupportedHistory {
            class: Class::State,
            block: 0,
            floor: 0,
            pivot: 0,
        })
    }
    /// EIP-1186 account and storage proofs of `address`/`slots` at the post-state of `block`.
    fn get_proof(
        &self,
        block: B256,
        address: Address,
        slots: &[B256],
        cancel: &AtomicBool,
    ) -> Result<xone_state::trie::AccountProof, RpcError> {
        let _ = (block, address, slots, cancel);
        Err(RpcError::server(
            "eth_getProof is not served by this backend",
        ))
    }
    /// EIP-1186 proofs of several accounts at the post-state of `block`, in one state-trie walk.
    fn get_multi_proof(
        &self,
        block: B256,
        targets: &[(Address, Vec<B256>)],
        cancel: &AtomicBool,
    ) -> Result<Vec<(Address, xone_state::trie::AccountProof)>, RpcError> {
        let _ = (block, targets, cancel);
        Err(RpcError::server(
            "eth_getMultiProof is not served by this backend",
        ))
    }
    fn code(&self, code_hash: B256) -> Option<Bytes>;
    /// The retained keccak preimage of `hash`, if this node still holds it (`debug_preimage`).
    fn preimage(&self, hash: B256) -> Option<Bytes> {
        let _ = hash;
        None
    }
    /// Runs `req` on the post-state of `block` with the header of `block` as environment.
    fn call(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<CallOutput, RpcError>;
    fn estimate_gas(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<u64, RpcError>;
    /// `estimate_gas` searched down to the lowest working limit, with no error ratio (GraphQL).
    fn estimate_gas_exact(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<u64, RpcError> {
        self.estimate_gas(block, req, cancel)
    }
    /// `eth_call` on the post-state of `block` with every read recorded (`proof_call`).
    fn call_witness(
        &self,
        _block: B256,
        _req: &CallRequest,
        _cancel: &AtomicBool,
    ) -> Result<
        (
            xone_executor::call::CallResult,
            xone_executor::witness::CallReads,
        ),
        RpcError,
    > {
        Err(RpcError::server("proof_call is not served by this backend"))
    }
    /// Re-executes transaction `index` of `block` on the state of its parent (every transaction
    /// when `index` is `None`) and returns one trace per transaction.
    fn trace(
        &self,
        block: B256,
        index: Option<usize>,
        tracer: &Tracer,
        cancel: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError>;
    /// `overlay_getLogs`: re-executes `block` on the state of its parent with `overrides`
    /// applied first, and returns the logs of each transaction. Writes nothing.
    fn overlay_logs(
        &self,
        _block: B256,
        _overrides: BTreeMap<Address, xone_executor::call::AccountOverride>,
        _cancel: &AtomicBool,
    ) -> Result<Vec<Vec<alloy_primitives::Log>>, RpcError> {
        Err(RpcError::server(
            "overlay_getLogs is not served by this backend",
        ))
    }
    /// Like [`Self::trace`], reconstructing missing parent state from a retained ancestor
    /// at most `reexec` blocks back. The default ignores `reexec` and calls [`Self::trace`].
    fn trace_reexec(
        &self,
        block: B256,
        index: Option<usize>,
        tracer: &Tracer,
        reexec: u64,
        cancel: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        let _ = reexec;
        self.trace(block, index, tracer, cancel)
    }
    fn trace_each_reexec(
        &self,
        block: B256,
        index: Option<usize>,
        tracer: &Tracer,
        reexec: u64,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(TraceOut) -> Result<(), RpcError>,
    ) -> Result<(), RpcError> {
        for o in self.trace_reexec(block, index, tracer, reexec, cancel)? {
            sink(o)?;
        }
        Ok(())
    }
    /// geth `eth_createAccessList`: the access list `req` settles on at `block`, with the gas
    /// and the VM error of its last run. A backend without an executor refuses.
    /// Re-execute `block` and return its access list (hash, raw RLP, JSON) when Amsterdam
    /// is active. `None` for a pre-fork block. The hash must match the header commitment.
    fn block_access_list(
        &self,
        block: B256,
        cancel: &AtomicBool,
    ) -> Result<Option<(B256, Bytes, serde_json::Value)>, RpcError> {
        let _ = (block, cancel);
        Err(RpcError::server(
            "eth_getBlockAccessList is not served by this backend",
        ))
    }
    /// The raw RLP of [`Self::block_access_list`]. A backend that keeps recent lists answers from
    /// them; the default re-executes.
    fn raw_block_access_list(
        &self,
        block: B256,
        cancel: &AtomicBool,
    ) -> Result<Option<Bytes>, RpcError> {
        Ok(self
            .block_access_list(block, cancel)?
            .map(|(_, raw, _)| raw))
    }
    /// `eth_call` / `eth_estimateGas` at the pending view.
    fn call_pending(&self, req: &CallRequest, cancel: &AtomicBool) -> Result<CallOutput, RpcError> {
        let _ = (req, cancel);
        Err(RpcError::server(
            "pending state is not served by this backend",
        ))
    }
    fn estimate_gas_pending(
        &self,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<u64, RpcError> {
        let _ = (req, cancel);
        Err(RpcError::server(
            "pending state is not served by this backend",
        ))
    }
    fn create_access_list_pending(
        &self,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<AccessListOut, RpcError> {
        let _ = (req, cancel);
        Err(RpcError::server(
            "pending state is not served by this backend",
        ))
    }
    fn create_access_list(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<AccessListOut, RpcError> {
        let _ = (block, req, cancel);
        Err(RpcError::server(
            "eth_createAccessList is not served by this backend",
        ))
    }
    /// `eth_simulateV1`: run the blocks on a throw-away
    /// overlay of the post-state of `block`. Must not write the stored state.
    fn simulate(
        &self,
        _block: B256,
        _blocks: Vec<xone_executor::simulate::SimBlock>,
        _cancel: &AtomicBool,
    ) -> Result<Vec<xone_executor::simulate::SimBlockOut>, RpcError> {
        Err(RpcError::server(
            "eth_simulateV1 is not served by this backend",
        ))
    }
    /// `eth_simulateV1`: assemble full Ethereum-shaped simulated blocks.
    fn simulate_full(
        &self,
        _block: B256,
        _blocks: Vec<xone_executor::simulate::SimFullBlock>,
        _gas_cap: u64,
        _validation: bool,
        _cancel: &AtomicBool,
    ) -> Result<Vec<xone_executor::simulate::SimFullOut>, RpcError> {
        Err(RpcError::server(
            "eth_simulateV1 is not served by this backend",
        ))
    }
    /// The number and the transaction hashes of the RLP block `raw` (geth `types.Block` decoding).
    fn decode_block(&self, raw: &[u8]) -> Result<(u64, Vec<B256>), RpcError> {
        let _ = raw;
        Err(RpcError::server(
            "debug_traceBlock is not served by this backend",
        ))
    }
    /// [`Self::trace`] for the RLP block `raw`, which need not be in the chain: it re-executes on
    /// the state of its parent; one trace per transaction.
    fn trace_raw(
        &self,
        raw: &[u8],
        tracer: &Tracer,
        cancel: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        let _ = (raw, tracer, cancel);
        Err(RpcError::server(
            "debug_traceBlock is not served by this backend",
        ))
    }
    /// Like [`Self::trace_raw`], streaming each transaction's trace to `sink`.
    fn trace_raw_each(
        &self,
        raw: &[u8],
        tracer: &Tracer,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(TraceOut) -> Result<(), RpcError>,
    ) -> Result<(), RpcError> {
        for o in self.trace_raw(raw, tracer, cancel)? {
            sink(o)?;
        }
        Ok(())
    }
    /// RLP of a block previously rejected and dumped (`debug_traceBadBlock`).
    fn bad_block_rlp(&self, _hash: B256) -> Result<Option<Bytes>, RpcError> {
        Ok(None)
    }
    /// Write a standard (struct-logger) trace to a file under the datadir; returns the path.
    fn write_trace_file(&self, _stem: &str, _body: &str) -> Result<String, RpcError> {
        Err(RpcError::server(
            "debug_standardTraceBlockToFile is not served by this backend",
        ))
    }
    /// Directory under the datadir for `debug_standardTrace*ToFile`. `None` (the default)
    /// keeps the in-memory fallback that finishes through [`Self::write_trace_file`].
    fn traces_directory(&self) -> Option<PathBuf> {
        None
    }
    /// geth `debug_executionWitness`: `block` re-executes on its parent state; the answer
    /// holds the parent-state trie nodes, codes, key preimages and ancestor headers it read.
    fn execution_witness(
        &self,
        _block: B256,
        _cancel: &AtomicBool,
    ) -> Result<crate::exec_witness::ExecutionWitness, RpcError> {
        Err(RpcError::server(
            "debug_executionWitness is not served by this backend",
        ))
    }
    /// Relay block validation (`flashbots_validateBuilderSubmissionV*`): execute `header`
    /// and `body` on the parent's state without storing anything, after Reth's parent, window and
    /// gas-limit checks. `Err` carries Reth's text: -32602 for an invalid block, -32603 for a missing
    /// parent or a parent more than `window` blocks below the head.
    fn validate_block(
        &self,
        header: &xone_primitives::Header,
        body: &xone_consensus::verify::Body,
        check: &BlockCheckArgs,
        cancel: &AtomicBool,
    ) -> Result<BlockChecked, RpcError> {
        let _ = (header, body, check, cancel);
        Err(RpcError::internal(
            "relay block validation is not served by this backend",
        ))
    }
    /// The witness of a block built for `getPayload` and not stored (geth
    /// `forkchoiceUpdatedWithWitness*`): the block runs on its parent state as
    /// [`Self::execution_witness`] does.
    fn payload_witness(
        &self,
        built: &EngineBuilt,
        cancel: &AtomicBool,
    ) -> Result<crate::exec_witness::ExecutionWitness, RpcError> {
        let _ = (built, cancel);
        Err(RpcError::server(
            "the witness of a built payload is not served by this backend",
        ))
    }
    /// The EIP-7685 requests of `block`, by re-executing it on its parent state (requests are not
    /// stored). `None` when the execution produced none (before Prague).
    fn block_requests(
        &self,
        _block: B256,
        _cancel: &AtomicBool,
    ) -> Result<Option<Vec<Bytes>>, RpcError> {
        Err(RpcError::server(
            "debug_getRawExecutionRequests is not served by this backend",
        ))
    }
    /// Post-transaction state roots of `block` (geth `debug_intermediateRoots`).
    fn intermediate_roots(
        &self,
        _block: B256,
        _cancel: &AtomicBool,
    ) -> Result<Vec<B256>, RpcError> {
        Err(RpcError::server(
            "debug_intermediateRoots is not served by this backend",
        ))
    }
    /// Runs `req` as [`Self::call`] does and traces it (geth `debug_traceCall`). A backend that
    /// cannot trace refuses.
    fn trace_call(
        &self,
        block: B256,
        req: &CallRequest,
        tracer: &Tracer,
        cancel: &AtomicBool,
    ) -> Result<TraceOut, RpcError> {
        let _ = (block, req, tracer, cancel);
        Err(RpcError::server(
            "debug_traceCall is not served by this backend",
        ))
    }
    /// Live step hooks (JavaScript tracers) on transaction `index` of `block`, or every
    /// transaction when `index` is `None`.
    #[allow(
        clippy::too_many_arguments,
        reason = "live tracing needs independent block, hook, budget, deadline and cancellation inputs"
    )]
    fn trace_live(
        &self,
        block: B256,
        index: Option<usize>,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        reexec: u64,
        cancel: &AtomicBool,
    ) -> Result<Vec<LiveTxOutcome>, RpcError> {
        let _ = (block, index, hook, budget, deadline, reexec, cancel);
        Err(RpcError::server(
            "JavaScript tracers are not served by this backend",
        ))
    }
    /// [`StateApi::trace_live`] for the run `range` of the block's transactions, for one worker of a
    /// parallel block trace. The default traces the whole block and keeps the run (same outcomes, no speed-up).
    #[allow(
        clippy::too_many_arguments,
        reason = "as trace_live, with a run of transactions instead of one index"
    )]
    fn trace_live_range(
        &self,
        block: B256,
        range: std::ops::Range<usize>,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        reexec: u64,
        cancel: &AtomicBool,
    ) -> Result<Vec<LiveTxOutcome>, RpcError> {
        let all = self.trace_live(block, None, hook, budget, deadline, reexec, cancel)?;
        Ok(all
            .into_iter()
            .skip(range.start)
            .take(range.len())
            .collect())
    }
    /// Live step hooks on a `debug_traceCall` message.
    fn trace_call_live(
        &self,
        block: B256,
        req: &CallRequest,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        cancel: &AtomicBool,
    ) -> Result<LiveTxOutcome, RpcError> {
        let _ = (block, req, hook, budget, deadline, cancel);
        Err(RpcError::server(
            "JavaScript tracers are not served by this backend",
        ))
    }
    /// Live step hooks on a raw RLP block, re-executed on the state of its parent.
    fn trace_raw_live(
        &self,
        raw: &[u8],
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        cancel: &AtomicBool,
    ) -> Result<Vec<LiveTxOutcome>, RpcError> {
        let _ = (raw, hook, budget, deadline, cancel);
        Err(RpcError::server(
            "JavaScript tracers are not served by this backend",
        ))
    }
    /// Live step hooks on the calls of simulated blocks (`debug_simulateV1` with a JS tracer).
    fn simulate_traced_live(
        &self,
        block: B256,
        blocks: Vec<xone_executor::simulate::SimBlock>,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        cancel: &AtomicBool,
    ) -> Result<Vec<LiveTxOutcome>, RpcError> {
        let _ = (block, blocks, hook, budget, deadline, cancel);
        Err(RpcError::server(
            "JavaScript tracers are not served by this backend",
        ))
    }
    /// Live step hooks on sequential calls and signed transactions. Each outcome goes to `sink`
    /// as it is produced; `false` stops the run.
    #[allow(
        clippy::too_many_arguments,
        reason = "live tracing needs independent hook, budget, deadline, cancellation and sink inputs"
    )]
    fn trace_sequence_live(
        &self,
        block: B256,
        items: Vec<xone_executor::simulate::SeqItem>,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(LiveTxOutcome) -> bool,
    ) -> Result<(), RpcError> {
        let _ = (block, items, hook, budget, deadline, cancel, sink);
        Err(RpcError::server(
            "JavaScript tracers are not served by this backend",
        ))
    }
    /// Sequential calls and signed transactions on a throw-away overlay.
    /// Must not write the stored or canonical state. Each item's trace goes to `sink` as soon as
    /// it is traced; `false` stops the run (the caller's response budget is spent).
    fn trace_sequence(
        &self,
        _block: B256,
        _items: Vec<xone_executor::simulate::SeqItem>,
        _tracer: &Tracer,
        _cancel: &AtomicBool,
        _sink: &mut dyn FnMut(TraceOut) -> bool,
    ) -> Result<(), RpcError> {
        Err(RpcError::server(
            "debug_traceSequence is not served by this backend",
        ))
    }
    /// Simulated blocks on the state after `block`, every call traced by `tracer`, flattened in
    /// block then call order (`debug_simulateV1`, `trace_simulateV1`). Writes nothing.
    fn simulate_traced(
        &self,
        _block: B256,
        _blocks: Vec<xone_executor::simulate::SimBlock>,
        _tracer: &Tracer,
        _cancel: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        Err(RpcError::server(
            "traced simulation is not served by this backend",
        ))
    }
    /// Account as it stands after transaction `tx_index` of `block`.
    /// Index is 0-based and inclusive. Does not write the canonical chain.
    fn account_after_tx(
        &self,
        _block: B256,
        _tx_index: u64,
        _address: Address,
    ) -> Result<Option<(xone_state::Account, Option<Bytes>)>, RpcError> {
        Err(RpcError::server(
            "debug_accountAt is not served by this backend",
        ))
    }
    /// `testing_buildBlockV1` under ethereum_rules: assemble but do not import.
    fn testing_build_block(
        &self,
        _parent: B256,
        _attrs: TestingAttrs,
        _txs: Vec<Bytes>,
        _extra: Bytes,
    ) -> Result<TestingBuilt, RpcError> {
        Err(RpcError::server(
            "testing_buildBlockV1 is not served by this backend",
        ))
    }
    /// `testing_commitBlockV1` under ethereum_rules: assemble, import, return the new hash.
    fn testing_commit_block(
        &self,
        _attrs: TestingAttrs,
        _txs: Vec<Bytes>,
        _extra: Bytes,
    ) -> Result<B256, RpcError> {
        Err(RpcError::server(
            "testing_commitBlockV1 is not served by this backend",
        ))
    }
}

/// The pool, as `txpool_*` and `eth_sendRawTransaction` read it.
/// Besu `ACCOUNT_ALLOWLIST_NOT_ENABLED`.
pub const PERM_NOT_ENABLED: &str = "Account allowlist has not been enabled";

pub trait PoolApi: Send + Sync {
    /// `(pending, queued)` counts.
    fn status(&self) -> (usize, usize);
    /// `(pending, queued)` by sender, each sorted by nonce, as consensus-encoded transactions.
    #[allow(clippy::type_complexity)]
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>);
    /// One pending or queued transaction by hash, consensus-encoded (geth `GetPoolTransaction`).
    /// Implementations answer from their hash index; the default scans [`Self::content`].
    fn transaction(&self, hash: B256) -> Option<Bytes> {
        let (pending, queued) = self.content();
        pending
            .into_values()
            .chain(queued.into_values())
            .flatten()
            .find(|raw| xone_executor::tx::tx_hash(raw) == hash)
    }
    /// Admits a transaction; the message of a refusal is geth's.
    fn add_raw(&self, raw: &[u8]) -> Result<B256, String>;
    /// the admission checks of [`Self::add_raw`] without adding the transaction, for
    /// `--rpc.txforward.local=false`. A backend that cannot check refuses.
    fn check_raw(&self, _raw: &[u8]) -> Result<B256, String> {
        Err("this node cannot check a transaction without adding it to its pool".into())
    }
    /// `engine_getBlobs`: per versioned hash, the blob and its proofs (one blob proof in a
    /// version-0 sidecar, the cell proofs in a version-1 one) from a pooled transaction's sidecar.
    fn blobs(&self, hashes: &[B256]) -> Vec<Option<(Bytes, Vec<Bytes>)>> {
        vec![None; hashes.len()]
    }
    /// Next nonce with the executable pool transactions applied (`eth_getTransactionCount` `pending`).
    fn pending_nonce(&self, who: Address) -> Option<u64>;
    /// Whether the `pending` tag shows the pool (`--rpc.pending-block full`, the default): the
    /// pool's next nonce in `eth_getTransactionCount` and the pool's pending transactions in
    /// GraphQL `pending`. `false` under `empty` and `none`, where the pending block has no
    /// transactions and a pending nonce is the head state's.
    fn pending_shows_pool(&self) -> bool {
        true
    }
    fn gas_price(&self) -> U256;
    /// Why transaction `hash` is where it is in the pool: `{"status": "pending" |
    /// "queued" | "replaced" | "unknown", ...}`, a queued one with `reason` and its fields. `None`:
    /// not served by this backend.
    fn diagnose(&self, _hash: B256) -> Option<serde_json::Value> {
        None
    }
    /// `txpool_getLifecycle`: last retained local status for `hash` (`None` if forgotten).
    fn lifecycle(&self, _hash: B256) -> Option<serde_json::Value> {
        None
    }
    /// transactions admitted since the start; `None` when not served.
    fn generation(&self) -> Option<u64> {
        None
    }
    /// removes the transactions admitted up to generation `upto` (everything held when
    /// `None`); `(generation at the call, removed)`.
    fn clear(&self, _upto: Option<u64>) -> Result<(u64, usize), String> {
        Err("clearing the pool is not served by this node".into())
    }
    /// drop one pending or queued transaction by hash. `Ok(false)` when the pool does not hold it.
    fn remove_pending(&self, _hash: B256) -> Result<bool, String> {
        Err("removing a pending transaction is not served by this node".into())
    }
    /// `admin_setMinTip`: the effective minimum tip after the change.
    /// `revalidate` drops already held transactions below the new tip.
    /// The pool minimum tip, when the pool serves one.
    fn min_tip(&self) -> Option<u128> {
        None
    }
    /// The pool capacity in transactions, when the pool serves one.
    fn capacity(&self) -> Option<u64> {
        None
    }
    /// Besu `perm_getAccountsAllowlist`; the error text is Besu's (-32000).
    fn perm_accounts(&self) -> Result<Vec<String>, String> {
        Err(PERM_NOT_ENABLED.into())
    }
    /// Besu `perm_addAccountsToAllowlist`.
    fn perm_add(&self, _accounts: &[String]) -> Result<(), String> {
        Err(PERM_NOT_ENABLED.into())
    }
    /// Besu `perm_removeAccountsFromAllowlist`.
    fn perm_remove(&self, _accounts: &[String]) -> Result<(), String> {
        Err(PERM_NOT_ENABLED.into())
    }
    /// Besu `perm_reloadPermissionsFromFile` for the account list; None when it is off.
    fn perm_reload(&self) -> Option<Result<(), String>> {
        None
    }
    fn set_min_tip(&self, _tip: u64, _revalidate: bool) -> Result<u64, String> {
        Err("updating the pool minimum tip is not served by this node".into())
    }
    /// `txpool_propagationStats`: currently held transactions, first-seen and propagation counts.
    fn propagation_stats(&self) -> serde_json::Value {
        serde_json::json!({})
    }
    /// `txpool_newPropagationStats`: recently admitted or evicted transactions.
    fn new_propagation_stats(&self) -> serde_json::Value {
        serde_json::json!({})
    }
}

#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub id: String,
    pub name: String,
    pub enode: String,
    pub remote: String,
    pub inbound: bool,
    pub trusted: bool,
    pub caps: Vec<String>,
    /// Negotiated eth protocol version (0 when the backend does not report one).
    pub eth_version: u64,
    /// Negotiated snap protocol version (0 when the peer did not offer snap).
    pub snap_version: u64,
    /// The peer is in the static set (dialled and redialled).
    pub r#static: bool,
    /// the ASN of the remote address, when `--p2p.asmap` covers it.
    pub asn: Option<u32>,
    /// `(name, version)` of the EIP-7636 `client` entry in this peer's node record; `None` when
    /// discovery has seen none. Self-declared, so informational only.
    pub enr_client: Option<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct NodeInfo {
    pub id: String,
    pub name: String,
    pub enode: String,
    /// Signed local ENR (`enr:…`); empty while discovery is off.
    pub enr: String,
    pub ip: String,
    pub listen_addr: String,
    pub network: u64,
    pub genesis: B256,
    pub head: B256,
    /// Bound TCP listener port, 0 when networking is stopped or disabled.
    pub listener_port: u16,
    /// Bound UDP discovery port, 0 when discovery is off or networking is stopped.
    pub discovery_port: u16,
    /// The best eth protocol version this node offers (`eth_protocolVersion`).
    pub eth_version: u64,
}

/// `xone_setSigner` / `xone_clearSigner`: runtime signing identity transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerSwapInfo {
    pub active: bool,
    pub signer: Option<Address>,
    pub previous_signer: Option<Address>,
    pub quiet_window: u32,
}

/// The connection an `admin_quit` came over, for the node's log line. The remote address is
/// only classified there (loopback, private, public); it is not logged whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuitCaller {
    /// `ipc`, `http` or `ws`.
    pub transport: &'static str,
    /// A JWT was verified for the request.
    pub authenticated: bool,
    /// The remote IP of an HTTP or WebSocket connection.
    pub client: Option<std::net::IpAddr>,
}

/// `xone_restartWindow`: next own turn, next epoch switch and idle seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartWindowInfo {
    pub pid: u32,
    pub validator: bool,
    pub signer: Option<Address>,
    pub head_number: u64,
    pub current_round: Option<u64>,
    pub next_own_turn: Option<u64>,
    pub next_own_turn_seconds: Option<u64>,
    pub next_epoch_switch: u64,
    pub next_epoch_switch_seconds: u64,
    pub idle_seconds: u64,
}

/// Public metadata of a managed validator key. No secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorKeyInfo {
    pub address: Address,
    pub file: String,
    pub enabled: bool,
    pub has_safety: bool,
}

/// One `admin_bannedPeers` row.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BannedPeer {
    /// Hex id: 128 digits for a node key, 64 for a geth `enode.ID`.
    pub id: String,
    /// `flag`, `file` or `rpc`.
    pub source: String,
    /// Unix seconds when this process applied the ban.
    pub since: u64,
}

pub trait NetApi: Send + Sync {
    /// The one stamp function of the build (`xone --version`, the P2P hello and this are equal).
    fn client_version(&self) -> String;
    fn network_id(&self) -> u64;
    fn peer_count(&self) -> usize;
    fn listening(&self) -> bool;
    fn node_info(&self) -> NodeInfo;
    fn peers(&self) -> Vec<PeerInfo>;
    /// Bound HTTP and WebSocket URLs, `None` when that listener is stopped. Secrets are omitted.
    fn rpc_endpoints(&self) -> (Option<String>, Option<String>) {
        (None, None)
    }
    fn add_peer(&self, enode: &str, trusted: bool) -> Result<bool, RpcError>;
    fn remove_peer(&self, enode: &str, trusted: bool) -> Result<bool, RpcError>;
    /// geth `admin_datadir`: the data directory of the node.
    fn datadir(&self) -> Result<String, RpcError> {
        Err(RpcError::server("this node does not report a datadir"))
    }
    /// `admin_banPeer`: ban a node id (enode URL or hex id); `false` when already banned.
    fn ban_peer(&self, _who: &str) -> Result<bool, RpcError> {
        Err(RpcError::server("peer bans are not served by this node"))
    }
    /// `admin_setMaxPeers`: change the peer cap of the running node (not persisted).
    fn set_max_peers(&self, _n: u64) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "the peer cap is not changeable on this node",
        ))
    }
    /// `admin_getMaxPeers`: the peer cap now in force.
    fn max_peers(&self) -> Result<u64, RpcError> {
        Err(RpcError::server(
            "the peer cap is not reported by this node",
        ))
    }
    /// `admin_unbanPeer`: `false` when the node was not banned.
    fn unban_peer(&self, _who: &str) -> Result<bool, RpcError> {
        Err(RpcError::server("peer bans are not served by this node"))
    }
    /// Why the node is not ready, as `/readyz` names it (`syncing`, `stale_head`, ...); empty when
    /// ready, `None` when the node has no readiness source.
    fn not_ready_reasons(&self) -> Option<Vec<String>> {
        None
    }
    /// Close (`true`) or reopen the import gate for block processing (Nethermind
    /// `admin_pauseBlockProcessing`); whether it is paused after the call.
    fn pause_block_processing(&self, on: bool) -> Result<bool, RpcError> {
        let _ = on;
        Err(RpcError::server(
            "block processing control is not served by this backend",
        ))
    }
    fn block_processing_paused(&self) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "block processing control is not served by this backend",
        ))
    }
    /// Start a background check of the state root of block `number` (`hash`) against `root`
    /// (Nethermind `admin_verifyTrie`).
    /// `admin_exportHistory`: era1 files of `from..=to` (`to` 0: the head) written to `dir`
    /// by a background task.
    fn export_history(&self, dir: &str, from: u64, to: u64) -> Result<String, RpcError> {
        let _ = (dir, from, to);
        Err(RpcError::server(
            "admin_exportHistory is not served by this backend",
        ))
    }
    /// `admin_importHistory`: the era1 files of `dir`, blocks `from..=to` (0: no bound),
    /// verified and imported by a background task; `accumulators` is a trusted root list.
    fn import_history(
        &self,
        dir: &str,
        from: u64,
        to: u64,
        accumulators: Option<&str>,
    ) -> Result<String, RpcError> {
        let _ = (dir, from, to, accumulators);
        Err(RpcError::server(
            "admin_importHistory is not served by this backend",
        ))
    }
    /// `admin_exportEraHistory`: EraE `noproofs` files of `from..=to` (`to` 0: the head)
    /// written to `dir` by a background task.
    fn export_era_history(&self, dir: &str, from: u64, to: u64) -> Result<String, RpcError> {
        let _ = (dir, from, to);
        Err(RpcError::server(
            "admin_exportEraHistory is not served by this backend",
        ))
    }
    /// `admin_importEraHistory`: the EraE files of `dir`, blocks `from..=to` (0: no bound),
    /// verified and imported by a background task; `checksums` is a sha256 list, or the directory's
    /// `checksums_sha256.txt` when omitted.
    fn import_era_history(
        &self,
        dir: &str,
        from: u64,
        to: u64,
        checksums: Option<&str>,
    ) -> Result<String, RpcError> {
        let _ = (dir, from, to, checksums);
        Err(RpcError::server(
            "admin_importEraHistory is not served by this backend",
        ))
    }
    fn verify_trie(&self, hash: B256, number: u64, root: B256) -> Result<String, RpcError> {
        let _ = (hash, number, root);
        Err(RpcError::server(
            "admin_verifyTrie is not served by this backend",
        ))
    }
    /// Whether the initial sync is done (Besu `isInitialSyncPhaseDone`); `None` when the node
    /// does not track it.
    fn initial_sync_done(&self) -> Option<bool> {
        None
    }
    /// The Prometheus text of the node's `/metrics` endpoint, for `debug_metrics`.
    fn metrics_text(&self) -> Option<String> {
        None
    }
    /// geth `debug_discoveryV4Table`: the discv4 buckets, nearest first.
    fn discovery_v4_table(&self) -> Result<serde_json::Value, RpcError> {
        Err(RpcError::server("discovery is not running"))
    }
    /// `admin_bannedPeers`: each ban's hex id, where it came from (`flag`, `file` or `rpc`) and
    /// the Unix time, in seconds, when this process applied it.
    fn banned_peers(&self) -> Vec<BannedPeer> {
        Vec::new()
    }
    /// `perm_getNodesAllowlist`. Off until the node was started with `--permissions.nodes`.
    fn nodes_allowlist(&self) -> Result<Vec<String>, RpcError> {
        Err(RpcError::server(
            "node permissioning is not enabled; start with --permissions.nodes",
        ))
    }
    /// One effective config value by its dotted `dumpconfig` key, secrets redacted
    /// (`debug_getConfigValue`); `None` when the key is not set.
    fn config_value(&self, _key: &str) -> Result<Option<serde_json::Value>, RpcError> {
        Err(RpcError::server(
            "debug_getConfigValue is not served by this backend",
        ))
    }
    /// Reload `--permissions.nodes` from its file (`perm_reloadPermissionsFromFile`); None when off.
    fn reload_nodes_allowlist(&self) -> Option<Result<(), String>> {
        None
    }
    /// `perm_addNodesToAllowlist`: append enode URLs, rewrite the file, disconnect nobody new.
    fn add_nodes_to_allowlist(&self, _nodes: &[String]) -> Result<Vec<String>, RpcError> {
        Err(RpcError::server(
            "node permissioning is not enabled; start with --permissions.nodes",
        ))
    }
    /// `perm_removeNodesFromAllowlist`: drop enode URLs, rewrite the file, disconnect those peers.
    fn remove_nodes_from_allowlist(&self, _nodes: &[String]) -> Result<Vec<String>, RpcError> {
        Err(RpcError::server(
            "node permissioning is not enabled; start with --permissions.nodes",
        ))
    }
    /// geth `debug_verbosity`: the default log level, 0 to 5.
    fn set_log_verbosity(&self, _level: u8) -> Result<(), RpcError> {
        Err(RpcError::server(
            "runtime log levels are not served by this node",
        ))
    }
    /// geth `debug_vmodule`: per-module log levels, `target=level,..`.
    fn set_log_vmodule(&self, _pattern: &str) -> Result<(), RpcError> {
        Err(RpcError::server(
            "runtime log levels are not served by this node",
        ))
    }
    /// `admin_logging`: the active default level and per-module filters.
    fn log_levels(&self) -> Result<(u8, Vec<(String, u8)>), RpcError> {
        Err(RpcError::server(
            "runtime log levels are not served by this node",
        ))
    }
    /// `admin_setGasFloor`: the effective gas-floor target after the change.
    fn set_gas_floor(&self, _floor: u64) -> Result<u64, RpcError> {
        Err(RpcError::server(
            "producer gas targets are not served by this node",
        ))
    }
    /// `admin_setGasCeil`: the effective gas ceiling after the change.
    fn set_gas_ceil(&self, _ceil: u64) -> Result<u64, RpcError> {
        Err(RpcError::server(
            "producer gas targets are not served by this node",
        ))
    }
    /// `miner_start`: resume block production after the quiet window and safeguards pass.
    fn miner_start(&self) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "mining control is not served by this node",
        ))
    }
    /// `miner_stop`: pause new proposals and votes without deleting the safety record.
    fn miner_stop(&self) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "mining control is not served by this node",
        ))
    }
    /// Key manager: public metadata only.
    fn list_validator_keys(&self) -> Result<Vec<ValidatorKeyInfo>, RpcError> {
        Err(RpcError::server(
            "the key manager is not served by this node",
        ))
    }
    fn import_validator_key(
        &self,
        _file: &str,
        _password_file: &str,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        Err(RpcError::server(
            "the key manager is not served by this node",
        ))
    }
    fn disable_validator_key(&self, _address: Address) -> Result<ValidatorKeyInfo, RpcError> {
        Err(RpcError::server(
            "the key manager is not served by this node",
        ))
    }
    /// `force`: enable without a safety record of this key (the node logs it).
    fn enable_validator_key(
        &self,
        _address: Address,
        _force: bool,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        Err(RpcError::server(
            "the key manager is not served by this node",
        ))
    }
    fn rotate_validator_key(
        &self,
        _file: &str,
        _password_file: &str,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        Err(RpcError::server(
            "the key manager is not served by this node",
        ))
    }
    /// `admin_startNetwork`: recreate p2p listeners and discovery.
    fn start_network(&self) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "network control is not served by this node",
        ))
    }
    /// `admin_stopNetwork`: drop peers and listeners, keep RPC and the peer file.
    fn stop_network(&self) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "network control is not served by this node",
        ))
    }
    /// `xone_setSigner`: hot-swap the active signing identity after fence and quiet-window checks.
    fn set_signer(
        &self,
        _source: &str,
        _password_or_file: Option<&str>,
        _handover: Option<u64>,
    ) -> Result<SignerSwapInfo, RpcError> {
        Err(RpcError::server(
            "runtime signer switching is not served by this node",
        ))
    }
    /// `xone_clearSigner`: drop the active signing identity and fall back to follower mode.
    fn clear_signer(&self) -> Result<SignerSwapInfo, RpcError> {
        Err(RpcError::server(
            "runtime signer switching is not served by this node",
        ))
    }
    /// `xone_restartWindow`: safe restart window from the producer schedule.
    fn restart_window(&self) -> Result<RestartWindowInfo, RpcError> {
        Err(RpcError::server(
            "restart window inspection is not served by this node",
        ))
    }
    /// `admin_quit`: start the clean stop SIGTERM starts once the reply is written
    /// ([`crate::server::after_reply`]). `force` skips the producer's signing-window refusal;
    /// `caller` is what the log may say about the connection. A repeated call while the stop is
    /// pending answers the same and starts nothing new.
    fn quit(&self, _force: bool, _caller: &QuitCaller) -> Result<String, RpcError> {
        Err(RpcError::server("process stop is not served by this node"))
    }
    /// `admin_dropNonReservedPeers`: refuse and disconnect ordinary peers.
    fn drop_non_reserved(&self) -> Result<u64, RpcError> {
        Err(RpcError::server(
            "peer admission control is not served by this node",
        ))
    }
    /// `admin_acceptNonReservedPeers`: admit ordinary peers again.
    fn accept_non_reserved(&self) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "peer admission control is not served by this node",
        ))
    }
    /// `admin_startHTTP`. `true` when the listener is started.
    fn start_http(
        &self,
        _host: Option<String>,
        _port: Option<u16>,
        _cors: Option<String>,
        _apis: Option<String>,
        _vhosts: Option<String>,
    ) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "admin_startHTTP is not served by this backend",
        ))
    }
    fn stop_http(&self) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "admin_stopHTTP is not served by this backend",
        ))
    }
    fn start_ws(
        &self,
        _host: Option<String>,
        _port: Option<u16>,
        _origins: Option<String>,
        _apis: Option<String>,
    ) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "admin_startWS is not served by this backend",
        ))
    }
    fn stop_ws(&self) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "admin_stopWS is not served by this backend",
        ))
    }
    /// Write canonical blocks `first..=last` (defaults: genesis to head) to `path`.
    fn export_chain(
        &self,
        _path: &str,
        _first: Option<u64>,
        _last: Option<u64>,
    ) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "admin_exportChain is not served by this backend",
        ))
    }
    /// Import a geth block file. Must be refused while this node follows the network.
    fn import_chain(&self, _path: &str) -> Result<bool, RpcError> {
        Err(RpcError::server(
            "admin_importChain is not served by this backend",
        ))
    }
    /// Publish a peer event to `admin_peerEvents` subscribers (`add` / `drop`).
    fn emit_peer_event(&self, _kind: &str, _peer: &str) {}
}

/// The reward report that `XDPoS_getMissedRoundsInEpochByBlockNum` returns.
#[derive(Debug, Clone, Default)]
pub struct MissedRounds {
    pub epoch_round: u64,
    pub epoch_block_number: u64,
    pub missed: Vec<MissedRound>,
}

#[derive(Debug, Clone)]
pub struct MissedRound {
    pub round: u64,
    pub miner: Address,
    pub current_hash: B256,
    pub current_number: u64,
    pub parent_hash: B256,
    pub parent_number: u64,
}

/// An epoch switch: `getBlockInfoByEpochNum`.
#[derive(Debug, Clone)]
pub struct EpochInfo {
    pub hash: B256,
    pub round: u64,
    pub first_block: u64,
    pub last_block: Option<u64>,
}

/// The XDPoS engine reads. Every method is keyed by a header the chain holds.
/// A best-effort last-seen signing observation. `best_effort` is always true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivenessSight {
    pub address: Address,
    pub message: String,
    pub round: u64,
    pub source: String,
}

pub trait ConsensusApi: Send + Sync {
    /// `API.GetSnapshot`: the V1 signer snapshot; V2 headers are the engine's error.
    fn snapshot(&self, hash: B256) -> Result<Snapshot, RpcError>;
    /// `XDPoS.GetMasternodes(chain, header)`.
    fn masternodes(&self, hash: B256) -> Result<Vec<Address>, RpcError>;
    /// `EngineV2.GetRoundNumber(header)`.
    fn round(&self, hash: B256) -> Result<u64, RpcError>;
    /// `EngineV2.GetPreviousPenaltyByHash(hash, 0)`.
    fn penalties(&self, hash: B256) -> Result<Vec<Address>, RpcError>;
    /// The standby pool of the epoch switch block of this block's epoch (`GetStandbynodes`).
    fn standbynodes(&self, hash: B256) -> Result<Vec<Address>, RpcError>;
    /// `EngineV2.GetBlockByEpochNumber`.
    fn epoch_info(&self, epoch: u64) -> Result<EpochInfo, RpcError>;
    /// `EngineV2.GetEpochSwitchInfoBetween`: the numbers of the epoch switch blocks.
    fn epoch_switches_between(&self, begin: B256, end: B256) -> Result<Vec<u64>, RpcError>;
    /// `EngineV2.CalculateMissingRounds`.
    fn missed_rounds(&self, hash: B256) -> Result<MissedRounds, RpcError>;
    /// `XDPoS_getLatestPoolStatus`: vote-pool size, timeout-pool size, current round.
    fn latest_pool_status(&self) -> (u64, u64, u64) {
        (0, 0, 0)
    }
    /// Best-effort last-seen signing observations. Not canonical proof.
    fn validator_liveness(&self) -> Vec<LivenessSight> {
        Vec::new()
    }
    /// kept vote and proposal equivocation evidence of round `from_round` and later.
    fn evidence(&self, _from_round: u64) -> Vec<serde_json::Value> {
        Vec::new()
    }
    /// `--store-reward` record of the block `hash` (amounts as decimal strings); `None` when none is stored.
    fn reward_by_hash(&self, _hash: B256) -> Option<serde_json::Value> {
        None
    }
    /// The `--store-reward` records of the paying blocks from `begin` to `end` (geth
    /// `getRewardFileNamesInRange`, which also keeps the first one past `end`), as `(number, record)`.
    /// Rows of a block the node does not know are left out. The error is geth's with the flag off.
    fn reward_rows(
        &self,
        _begin: u64,
        _end: u64,
    ) -> Result<Vec<(u64, serde_json::Value)>, RpcError> {
        Err(RpcError::server(
            "reward folder not configured; start node with --store-reward to enable reward history",
        ))
    }
    /// Verified Option B PQ epoch proof cached locally or relayed over `0xe6..=0xe8`.
    #[cfg(feature = "pq-devnet")]
    fn pq_epoch_proof(&self, _epoch: Option<u64>) -> Option<PqEpochProofView> {
        None
    }
}

/// Read-only view of a verified Option B PQ epoch proof for `eth_getPqEpochProof`.
#[cfg(feature = "pq-devnet")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqEpochProofView {
    pub epoch: u64,
    pub circuit_version: u16,
    pub last_block_hash: B256,
    pub headers_root: B256,
    pub pq_keys_root: B256,
    pub proof: Bytes,
}

/// Everything a handler may read.
#[derive(Clone)]
pub struct Backend {
    pub chain: Arc<dyn ChainApi>,
    pub state: Arc<dyn StateApi>,
    pub pool: Arc<dyn PoolApi>,
    pub net: Arc<dyn NetApi>,
    pub consensus: Arc<dyn ConsensusApi>,
}

#[cfg(test)]
mod banned_peer_json {
    use super::BannedPeer;

    #[test]
    fn a_banned_peer_row_is_id_source_and_since() {
        let v = serde_json::to_value(BannedPeer {
            id: "ab".into(),
            source: "file".into(),
            since: 9,
        })
        .unwrap();
        assert_eq!(v["id"], "ab");
        assert_eq!(v["source"], "file");
        assert_eq!(v["since"], 9);
    }
}
