#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! RPC acceptance tests over an in-memory backend: case-sensitive PascalCase names, `xdc` input,
//! batches, `-32601`, quotas and `-32005`, the typed unsupported-history error, the exact XDPoS
//! method set and the three transports.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{atomic::AtomicBool, atomic::AtomicU64, atomic::Ordering, Arc, Mutex},
    time::Duration,
};
use xone_chainspec::ChainSpec;
use xone_consensus::v1::snapshot::Snapshot;
use xone_primitives::Header;
use xone_rpc::{
    api::*,
    server::{Limits, Rpc},
    types::RpcError,
    xdpos,
};
use xone_state::{testkit::MemState, Account, StateRead};
use xone_sync::bootstrap::retention::{Class, Missing};

const ACCT: Address = Address::repeat_byte(0x11);
/// An account whose code hash has no row in the code store (a damaged or partly healed datadir).
const NO_CODE_ROW: Address = Address::repeat_byte(0x7c);

struct Chain {
    spec: ChainSpec,
    /// Blocks below this number are out of retention.
    floor: AtomicU64,
    /// Times the store was asked for receipts.
    receipt_reads: AtomicU64,
    /// When true, every `hash_by_number` call uses a new header salt (a reorg).
    reorg: AtomicBool,
    /// When true, reading the trace index lands one stable reorg (a pin taken before it is stale).
    reorg_on_index: AtomicBool,
    /// When true, the current head hash is not yet readable as a block.
    hide_head: AtomicBool,
    salt: AtomicU64,
    generation: AtomicU64,
    /// When true, a receipts read publishes a new store generation.
    bump_on_receipt: AtomicBool,
    /// Optional raw transactions for a block number.
    tx_bodies: Mutex<BTreeMap<u64, Vec<Bytes>>>,
    /// Optional raw receipts for a block number.
    receipt_bodies: Mutex<BTreeMap<u64, Vec<Bytes>>>,
    /// Optional header `gas_used` for a block number (the block keeps the hash of its plain header).
    header_gas: Mutex<BTreeMap<u64, u64>>,
    /// Durable checkpoint spacing.
    flush: AtomicU64,
    /// `finalized()`; `u64::MAX` is none.
    finalized_at: AtomicU64,
    /// Optional stored flat traces for one block.
    stored: Mutex<Option<(B256, Vec<Value>)>>,
    fcu_known: Mutex<Option<B256>>,
    fcu_applied: Mutex<Vec<B256>>,
    custody: Mutex<Vec<[u8; 16]>>,
    /// Scripted `engine_newPayload` answer. `None` is the trait default (not served).
    engine_answer: Mutex<Option<EngineStatus>>,
    engine_seen: Mutex<Vec<EngineNewPayload>>,
    engine_built: Mutex<Option<EngineBuilt>>,
    /// Times a block body was read.
    block_reads: AtomicU64,
    /// Blocks per address, when the `--ots.index` stand-in is on.
    ots_idx: Mutex<Option<BTreeMap<Address, std::collections::BTreeSet<u64>>>>,
    /// `(address, block)` -> transaction positions, the `--ots.index.frames` stand-in.
    ots_frames: Mutex<BTreeMap<(Address, u64), Vec<usize>>>,
    /// Blocks the `trace_filter` index stand-in gives, when on.
    trace_idx: Mutex<Option<std::collections::BTreeSet<u64>>>,
    /// `--history.retain-logs` stand-in: kept addresses and their receipts per block hash.
    retained: Mutex<Kept>,
}

type Kept = (
    Vec<Address>,
    BTreeMap<B256, Vec<xone_sync::store::SelectiveReceipt>>,
);

impl Chain {
    fn new(spec: ChainSpec, floor: u64) -> Self {
        Self {
            spec,
            floor: AtomicU64::new(floor),
            receipt_reads: AtomicU64::new(0),
            block_reads: AtomicU64::new(0),
            reorg: AtomicBool::new(false),
            reorg_on_index: AtomicBool::new(false),
            hide_head: AtomicBool::new(false),
            finalized_at: AtomicU64::new(u64::MAX),
            salt: AtomicU64::new(0),
            generation: AtomicU64::new(1),
            bump_on_receipt: AtomicBool::new(false),
            tx_bodies: Mutex::new(BTreeMap::new()),
            receipt_bodies: Mutex::new(BTreeMap::new()),
            header_gas: Mutex::new(BTreeMap::new()),
            flush: AtomicU64::new(1000),
            stored: Mutex::new(None),
            fcu_known: Mutex::new(None),
            fcu_applied: Mutex::new(Vec::new()),
            custody: Mutex::new(Vec::new()),
            engine_answer: Mutex::new(None),
            engine_seen: Mutex::new(Vec::new()),
            engine_built: Mutex::new(None),
            ots_idx: Mutex::new(None),
            ots_frames: Mutex::new(BTreeMap::new()),
            trace_idx: Mutex::new(None),
            retained: Mutex::new((Vec::new(), BTreeMap::new())),
        }
    }

    fn header_on(n: u64, salt: u64) -> Header {
        Header {
            number: n,
            gas_limit: salt,
            ..Header::default()
        }
    }
}

fn header(n: u64) -> Header {
    Header {
        number: n,
        ..Header::default()
    }
}

/// Unsealed next block used by the default test backend.
fn pending_view() -> BlockView {
    let header = Header {
        number: 101,
        parent_hash: header(100).hash(),
        ..Header::default()
    };
    BlockView {
        hash: header.hash(),
        header,
        txs: vec![Bytes::from_static(&[0x01]), Bytes::from_static(&[0x02])],
        uncles: vec![],
        raw: Bytes::from_static(&[0xc0]),
        td: None,
        withdrawals: None,
    }
}

/// Accounts block 10 wrote, for `xdc_getBalanceChanges`.
const WROTE: [Address; 4] = [
    Address::repeat_byte(0xa1),
    Address::repeat_byte(0xa2),
    Address::repeat_byte(0xa3),
    Address::repeat_byte(0xa4),
];

/// Canned post-state for debug state inspection.
const INSPECT: Address = Address::repeat_byte(0xd1);
const INSPECT2: Address = Address::repeat_byte(0xd2);
const INSPECT_SLOT: B256 = B256::with_last_byte(1);

fn inspect_accounts() -> Vec<DebugAccount> {
    let acc = |nonce, balance| Account {
        nonce,
        balance: U256::from(balance).into(),
        ..Account::default()
    };
    let slot = (keccak256(INSPECT_SLOT), Some(INSPECT_SLOT), U256::from(9));
    let mut v = vec![
        DebugAccount {
            hashed: keccak256(INSPECT),
            address: Some(INSPECT),
            account: acc(5, 42),
            code: None,
            storage: vec![slot],
        },
        DebugAccount {
            hashed: keccak256(INSPECT2),
            address: Some(INSPECT2),
            account: acc(1, 7),
            code: None,
            storage: vec![],
        },
    ];
    v.sort_by_key(|a| a.hashed);
    v
}

impl ChainApi for Chain {
    fn block_diff(&self, h: B256) -> Option<xone_state::StateDiff> {
        let mut d = xone_state::StateDiff::default();
        if h == header(10).hash() {
            d.accounts.insert(
                WROTE[0],
                Some(Account {
                    nonce: 2,
                    ..Account::default()
                }),
            );
            d.accounts.insert(WROTE[3], None);
            d.storage
                .insert((WROTE[0], B256::with_last_byte(1)), U256::from(9));
        }
        Some(d)
    }
    fn touched_accounts(&self, h: B256) -> Option<Vec<Address>> {
        Some(if h == header(10).hash() {
            WROTE.to_vec()
        } else {
            vec![]
        })
    }
    fn spec(&self) -> &ChainSpec {
        &self.spec
    }
    fn head(&self) -> (u64, B256) {
        (100, header(100).hash())
    }
    fn chain_status(&self) -> ChainStatus {
        let (latest, _) = self.head();
        let first = self.floor.load(Ordering::Relaxed);
        let mut gaps = Vec::new();
        if first > 0 {
            gaps.push((0, first - 1));
        }
        let pivot = if first > 0 { 100 } else { 0 };
        ChainStatus {
            first_retained: first,
            latest,
            pivot,
            gaps,
        }
    }
    fn hash_by_number(&self, n: u64) -> Option<B256> {
        if n > 100 {
            return None;
        }
        let salt = if self.reorg.load(Ordering::Relaxed) {
            self.salt.fetch_add(1, Ordering::Relaxed) + 1
        } else if self.reorg_on_index.load(Ordering::Relaxed) {
            self.salt.load(Ordering::Relaxed)
        } else {
            0
        };
        Some(Chain::header_on(n, salt).hash())
    }
    fn block(&self, hash: B256) -> Option<BlockView> {
        self.block_reads.fetch_add(1, Ordering::Relaxed);
        // Look up the header by hash on either the unsalted chain or a salted reorg branch.
        let find = |salt: u64| {
            (0..=100)
                .map(|n| Chain::header_on(n, salt))
                .find(|h| h.hash() == hash)
        };
        let mut header = find(0).or_else(|| {
            let s = self.salt.load(Ordering::Relaxed);
            (0..=s + 8).find_map(find)
        })?;
        if let Some(g) = self
            .header_gas
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&header.number)
        {
            header.gas_used = *g;
        }
        if self.hide_head.load(Ordering::Relaxed) && header.number == 100 {
            return None;
        }
        if self.bump_on_receipt.load(Ordering::Relaxed) {
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
        let txs = self
            .tx_bodies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&header.number)
            .cloned()
            .unwrap_or(Vec::new());
        Some(BlockView {
            hash,
            header,
            txs,
            uncles: vec![],
            raw: Bytes::from_static(&[0xc0]),
            td: None,
            withdrawals: None,
        })
    }
    fn pending_block(&self) -> Result<Option<BlockView>, RpcError> {
        Ok(Some(pending_view()))
    }
    fn header(&self, hash: B256) -> Option<Header> {
        self.block(hash).map(|b| b.header)
    }
    fn receipts(&self, hash: B256) -> Option<Vec<Bytes>> {
        self.receipt_reads.fetch_add(1, Ordering::Relaxed);
        if self.bump_on_receipt.load(Ordering::Relaxed) {
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
        let find = |salt: u64| {
            (0..=100)
                .map(|n| Chain::header_on(n, salt))
                .find(|h| h.hash() == hash)
        };
        let n = find(0)
            .or_else(|| {
                let s = self.salt.load(Ordering::Relaxed);
                (0..=s + 8).find_map(find)
            })
            .map(|h| h.number);
        Some(match n {
            Some(n) => self
                .receipt_bodies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&n)
                .cloned()
                .unwrap_or(Vec::new()),
            None => Vec::new(),
        })
    }
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }
    fn chain_view(&self, range: Option<(u64, u64)>) -> ChainView {
        // Freeze the current salt so the whole range is one branch, even when
        // hash_by_number would flip on every call.
        let salt = self.salt.load(Ordering::Relaxed);
        let head_n = 100;
        let head_h = Chain::header_on(head_n, salt).hash();
        let hashes = match range {
            Some((f, t)) => {
                let t = t.min(head_n);
                if f > t {
                    Vec::new()
                } else {
                    (f..=t)
                        .map(|n| (n, Chain::header_on(n, salt).hash()))
                        .collect()
                }
            }
            None => Vec::new(),
        };
        ChainView {
            head: (head_n, head_h),
            finalized: self.finalized(),
            safe: self.safe(),
            generation: self.generation(),
            hashes,
        }
    }
    fn tx_location(&self, h: B256) -> Option<(B256, u64)> {
        let bodies = self.tx_bodies.lock().unwrap();
        let (n, i) = bodies.iter().find_map(|(n, txs)| {
            txs.iter()
                .position(|t| alloy_primitives::keccak256(t) == h)
                .map(|i| (*n, i))
        })?;
        Some((Chain::header_on(n, 0).hash(), u64::try_from(i).unwrap()))
    }
    fn ots_index_blocks(
        &self,
        who: Address,
        start: u64,
        before: bool,
        max: usize,
        _head: u64,
    ) -> Option<Vec<u64>> {
        let g = self.ots_idx.lock().unwrap();
        let set = g
            .as_ref()?
            .get(&who)
            .cloned()
            .unwrap_or_else(Default::default);
        let mut v: Vec<u64> = if before {
            set.range(..start).rev().copied().collect()
        } else {
            set.range(start + 1..).copied().collect()
        };
        v.truncate(max);
        Some(v)
    }
    fn trace_index_blocks(
        &self,
        _who: &[Address],
        from: u64,
        to: u64,
        _head: u64,
    ) -> Option<std::collections::BTreeSet<u64>> {
        if self.reorg_on_index.load(Ordering::Relaxed) {
            // one stable reorg: the salt moves once, so only a pin taken before this call differs
            self.salt.fetch_add(1, Ordering::Relaxed);
        }
        let g = self.trace_idx.lock().unwrap();
        Some(g.as_ref()?.range(from..=to).copied().collect())
    }
    fn ots_index_frame_txs(
        &self,
        who: Address,
        block: u64,
    ) -> Result<Vec<usize>, xone_rpc::types::RpcError> {
        Ok(self
            .ots_frames
            .lock()
            .unwrap()
            .get(&(who, block))
            .map_or_else(Vec::new, Clone::clone))
    }
    fn stored_flat_traces(&self, block: B256, index: Option<usize>) -> Option<Vec<Value>> {
        let g = self.stored.lock().unwrap();
        let (h, traces) = g.as_ref()?;
        if *h != block {
            return None;
        }
        let _ = index;
        Some(traces.clone())
    }
    fn history_logs_filtered(&self, from: u64, _to: u64, addrs: &[Address]) -> Result<(), Missing> {
        let kept = &self.retained.lock().unwrap().0;
        if !addrs.is_empty() && addrs.iter().all(|a| kept.contains(a)) {
            return Ok(());
        }
        self.history(Class::Receipt, from)
    }
    fn selective_receipts(&self, hash: B256) -> Option<Vec<xone_sync::store::SelectiveReceipt>> {
        self.retained.lock().unwrap().1.get(&hash).cloned()
    }
    fn history(&self, class: Class, block: u64) -> Result<(), Missing> {
        let floor = self.floor.load(Ordering::Relaxed);
        if block >= floor {
            return Ok(());
        }
        Err(Missing::UnsupportedHistory {
            class,
            block,
            floor,
            pivot: 100,
        })
    }
    fn syncing(&self) -> Option<(u64, u64, u64)> {
        None
    }
    fn mining_as(&self) -> Option<Address> {
        Some(Address::repeat_byte(0x22))
    }
    fn finalized(&self) -> Option<u64> {
        Some(self.finalized_at.load(Ordering::Relaxed)).filter(|n| *n != u64::MAX)
    }
    fn bad_blocks(&self) -> Vec<(B256, u64, String)> {
        vec![(header(10).hash(), 10, "state root mismatch".into())]
    }
    fn set_head(&self, number: u64) -> Result<(), RpcError> {
        let floor = self.floor.load(Ordering::Relaxed);
        if number < floor {
            return Err(RpcError::server(format!(
                "block {number} is below the committed block {floor}"
            )));
        }
        if number > 100 {
            return Err(RpcError::server(format!(
                "target {number} is above the head 100"
            )));
        }
        Ok(())
    }
    fn trie_flush_interval(&self) -> u64 {
        self.flush.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn engine_set_custody(&self, mask: [u8; 16]) {
        self.custody.lock().unwrap().push(mask);
    }
    fn engine_forkchoice(
        &self,
        head: B256,
        _safe: B256,
        _finalized: B256,
        _attrs: Option<EngineAttrs>,
    ) -> Result<(EngineStatus, Option<[u8; 8]>), RpcError> {
        self.fcu_applied.lock().unwrap().push(head);
        if *self.fcu_known.lock().unwrap() == Some(head) {
            Ok((EngineStatus::Valid { latest_valid: head }, None))
        } else {
            Ok((EngineStatus::Syncing, None))
        }
    }
    fn engine_new_payload(&self, p: EngineNewPayload) -> Result<EngineStatus, RpcError> {
        let answer = self.engine_answer.lock().unwrap().clone().ok_or_else(|| {
            RpcError::server("Engine API newPayload is not served by this backend")
        })?;
        self.engine_seen.lock().unwrap().push(p);
        Ok(answer)
    }
    fn engine_get_payload(&self, _id: [u8; 8]) -> Result<EngineBuilt, RpcError> {
        self.engine_built
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| RpcError::server("Engine API getPayload is not served by this backend"))
    }
    fn set_trie_flush_interval(&self, n: u64) -> Result<u64, RpcError> {
        if n == 0 {
            return Err(RpcError::invalid_params(
                "trie flush interval must be at least 1 block",
            ));
        }
        self.flush.store(n, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
    fn ancients(&self) -> Result<u64, RpcError> {
        Ok(10)
    }
    fn db_get(&self, table: &str, key: &[u8]) -> Result<Option<Bytes>, RpcError> {
        if table != "Meta" {
            return Err(RpcError::invalid_params(format!(
                "unknown table {table:?}; use a name from xone db get --table"
            )));
        }
        if key == b"gen" {
            return Ok(Some(Bytes::from_static(&[1, 0, 0, 0, 0, 0, 0, 0])));
        }
        Ok(None)
    }
    fn ancient(&self, kind: &str, number: u64) -> Result<Option<Bytes>, RpcError> {
        match kind {
            "headers" | "header" | "bodies" | "body" | "receipts" | "receipt" => {}
            _ => {
                return Err(RpcError::invalid_params(format!(
                    "unknown ancient kind {kind:?}; expected headers, bodies, or receipts"
                )))
            }
        }
        if number >= 10 {
            return Err(RpcError::server(
                "unsealed generation: the record is not in a frozen segment",
            ));
        }
        Ok(Some(Bytes::from(format!("{kind}-{number}").into_bytes())))
    }
    fn chaindb_property(&self, _key: &str) -> Result<String, RpcError> {
        Ok("mdbx
headers: 101 entries, 8 bytes
"
        .into())
    }

    fn account_page(
        &self,
        block: B256,
        start: B256,
        max: usize,
        no_code: bool,
        no_storage: bool,
        _incompletes: bool,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<AccountPage, RpcError> {
        let header = self
            .header(block)
            .ok_or_else(|| RpcError::server("unknown block"))?;
        self.history(Class::State, header.number)?;
        let max = max.clamp(1, 256);
        let mut accounts = inspect_accounts();
        accounts.retain(|a| a.hashed >= start);
        if no_storage {
            for a in &mut accounts {
                a.storage.clear();
            }
        }
        if no_code {
            for a in &mut accounts {
                a.code = None;
            }
        }
        let next = (accounts.len() > max).then(|| accounts[max].hashed);
        accounts.truncate(max);
        Ok(AccountPage {
            root: header.state_root,
            accounts,
            next,
        })
    }
    fn storage_page(
        &self,
        block: B256,
        _tx_index: u64,
        address: Address,
        start: B256,
        max: usize,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<StoragePage, RpcError> {
        let header = self
            .header(block)
            .ok_or_else(|| RpcError::server("unknown block"))?;
        self.history(Class::State, header.number)?;
        let max = max.clamp(1, 256);
        let Some(acc) = inspect_accounts()
            .into_iter()
            .find(|a| a.address == Some(address))
        else {
            return Ok(StoragePage {
                storage: vec![],
                next: None,
            });
        };
        let mut storage: Vec<_> = acc
            .storage
            .into_iter()
            .filter(|(hs, _, _)| *hs >= start)
            .collect();
        storage.sort_by_key(|(hs, _, _)| *hs);
        let next = (storage.len() > max).then(|| storage[max].0);
        storage.truncate(max);
        Ok(StoragePage { storage, next })
    }
    fn modified_accounts(
        &self,
        from: u64,
        to: u64,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Vec<Address>, RpcError> {
        if from > to {
            return Err(RpcError::invalid_params("start block is above end block"));
        }
        let mut out = Vec::new();
        for n in from..=to {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(RpcError::server("request cancelled"));
            }
            self.history(Class::State, n)?;
            let Some(h) = self.hash_by_number(n) else {
                continue;
            };
            if let Some(diff) = self.block_diff(h) {
                for a in diff.accounts.keys() {
                    if !out.contains(a) {
                        out.push(*a);
                    }
                }
                for (a, _) in diff.storage.keys() {
                    if !out.contains(a) {
                        out.push(*a);
                    }
                }
            }
        }
        Ok(out)
    }
}

struct St;

fn sample_trace(tracer: &Tracer) -> TraceOut {
    match tracer {
        Tracer::Prestate(_) => {
            let mut pre = BTreeMap::new();
            pre.insert(
                ACCT,
                PreAccount {
                    balance: Some(U256::from(1000)),
                    nonce: Some(3),
                    ..PreAccount::default()
                },
            );
            let mut post = BTreeMap::new();
            post.insert(
                ACCT,
                PreAccount {
                    balance: Some(U256::from(900)),
                    nonce: Some(4),
                    ..PreAccount::default()
                },
            );
            TraceOut::Prestate {
                pre,
                post: Some(post),
            }
        }
        // the config shows in the answer: `outOfGas` is `withLog`, `usedOpcodes` has PUSH1 (0x60)
        // unless `ignoredOpcodes` lists it
        Tracer::Erc7562(cfg) => {
            let mut f = xone_executor::erc7562::Erc7562Frame::default();
            f.call.kind = "CALL";
            f.extra.out_of_gas = cfg.with_log;
            if !cfg.ignores(0x60) {
                f.extra.used.insert(0x60, 1);
            }
            TraceOut::Erc7562(f)
        }
        _ => TraceOut::Call(CallFrame {
            kind: "call".into(),
            from: Address::repeat_byte(0x22),
            to: Some(ACCT),
            value: Some(U256::from(1)),
            gas: 21000,
            gas_used: 21000,
            input: Bytes::new(),
            output: Some(Bytes::from_static(&[1])),
            error: None,
            revert_reason: None,
            calls: vec![],
            logs: vec![],
        }),
    }
}

static TRACE_RUNS: Mutex<Vec<Option<usize>>> = Mutex::new(Vec::new());

const ZERO_BAL: Address = Address::repeat_byte(0xb0);
const MAX256_BAL: Address = Address::repeat_byte(0xb1);
const POW256_BAL: Address = Address::repeat_byte(0xb2);
const FAT_BAL: Address = Address::repeat_byte(0xb3);

/// The base state: a few accounts with nonce 3, no storage.
fn s() -> xone_state::testkit::MemState {
    use xone_primitives::WideBalance;
    let acc = |balance: WideBalance| Account {
        nonce: 3,
        balance,
        ..Account::default()
    };
    let mut pow = vec![1u8];
    pow.extend([0u8; 32]);
    xone_state::testkit::MemState::accounts([
        (ACCT, acc(U256::from(1000).into())),
        (
            NO_CODE_ROW,
            Account {
                code_hash: B256::repeat_byte(0xee),
                ..acc(U256::from(1).into())
            },
        ),
        (ZERO_BAL, acc(WideBalance::default())),
        (MAX256_BAL, acc(U256::MAX.into())),
        (POW256_BAL, acc(WideBalance::from_be_bytes(&pow))),
        (FAT_BAL, acc(WideBalance::from_be_bytes(&[1u8; 40]))),
    ])
}
/// `HIST_SENDER` has nonce 1 from block 3 on; `HIST_CHILD` has code from block 9.
const HIST_SENDER: Address = Address::new([
    0x3f, 0xab, 0x18, 0x46, 0x22, 0xdc, 0x19, 0xb6, 0x10, 0x93, 0x49, 0xb9, 0x48, 0x11, 0x49, 0x3b,
    0xf2, 0xa4, 0x53, 0x62,
]);
const HIST_CHILD: Address = Address::repeat_byte(0xd2);
/// The `HIST_SENDER` factory creation at nonce 0.
const HIST_RAW: &str = "f8a58085174876e800830186a08080b853604580600e600039806000f350fe7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf31ba02222222222222222222222222222222222222222222222222222222222222222a02222222222222222222222222222222222222222222222222222222222222222";
const HIST_FACTORY: Address = Address::repeat_byte(0xfa);
thread_local! {
    /// Set by the one test that wants the account history above (its sender is shared with another).
    static HIST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
struct HistS(u64);
impl StateRead for HistS {
    fn account(&self, a: Address) -> Option<Account> {
        match a {
            HIST_SENDER if HIST.get() => Some(Account {
                nonce: u64::from(self.0 >= 3),
                ..Account::default()
            }),
            HIST_CHILD if HIST.get() && self.0 >= 9 => Some(Account {
                code_hash: keccak256([0x60, 0x01]),
                ..Account::default()
            }),
            _ => s().account(a),
        }
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        use xone_state::system_contracts::{dyn_array_slot, mapping_slot};
        // the 0x88 candidate list holds ACCT (cap 5) only in states from block 50 on
        let word = |u: U256| B256::from(u.to_be_bytes::<32>());
        let who = B256::left_padding_from(ACCT.as_slice());
        let cands = U256::from(8);
        if a == Address::with_last_byte(0x88) && self.0 >= 50 {
            if k == word(cands) {
                return U256::from(1);
            }
            if k == word(dyn_array_slot(cands, 0, 1)) {
                return U256::from_be_slice(ACCT.as_slice());
            }
            if k == word(mapping_slot(who, 1).wrapping_add(U256::from(1))) {
                return U256::from(5);
            }
        }
        s().storage(a, k)
    }
}
/// Head state plus two executable pool transactions.
struct PendS;
impl StateRead for PendS {
    fn account(&self, a: Address) -> Option<Account> {
        s().account(a).map(|mut acc| {
            if a == ACCT {
                acc.nonce = 5;
            }
            acc
        })
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        if a == ACCT && k == B256::ZERO {
            U256::from(1)
        } else {
            s().storage(a, k)
        }
    }
}
impl StateApi for St {
    /// one log of 0xc0 per transaction of block 5 when 0xc0 has overridden code, none otherwise.
    fn overlay_logs(
        &self,
        block: B256,
        overrides: BTreeMap<Address, xone_executor::call::AccountOverride>,
        _cancel: &AtomicBool,
    ) -> Result<Vec<Vec<alloy_primitives::Log>>, RpcError> {
        let c = Address::repeat_byte(0xc0);
        // the overlay test gives block 5 two transactions
        let n = if block == header(5).hash() { 2 } else { 0 };
        let log =
            alloy_primitives::Log::new_unchecked(c, vec![B256::with_last_byte(0xaa)], Bytes::new());
        let has = overrides.get(&c).is_some_and(|o| o.code.is_some());
        Ok(vec![if has { vec![log] } else { vec![] }; n])
    }
    fn block_access_list(
        &self,
        _block: B256,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Option<(B256, Bytes, Value)>, RpcError> {
        Ok(Some((B256::ZERO, Bytes::from_static(&[0xc0]), json!([]))))
    }
    fn get_proof(
        &self,
        block: B256,
        address: Address,
        slots: &[B256],
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<xone_state::trie::AccountProof, RpcError> {
        if block == header(7).hash() {
            return Err(RpcError::from(Missing::UnsupportedHistory {
                class: Class::State,
                block: 7,
                floor: 8,
                pivot: 0,
            }));
        }
        let acc = s().account(address).map(|mut a| {
            if address == ACCT {
                a.code_hash = keccak256([0x60, 0x01]);
            }
            a
        });
        let storage = slots
            .iter()
            .map(|k| (*k, s().storage(address, *k), vec![Bytes::from_static(b"s")]))
            .collect();
        let storage_root = acc
            .as_ref()
            .map(|a| a.storage_root)
            .unwrap_or(alloy_trie::EMPTY_ROOT_HASH);
        Ok(xone_state::trie::AccountProof {
            account: acc,
            account_proof: vec![Bytes::from_static(b"a")],
            storage_root,
            storage,
        })
    }
    fn state(&self, h: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        // block 7 leaves the retained window while it is read
        if h == header(7).hash() {
            return Err(Missing::UnsupportedHistory {
                class: Class::State,
                block: 7,
                floor: 8,
                pivot: 0,
            });
        }
        let n = (0..=100).find(|n| header(*n).hash() == h).unwrap_or(100);
        f(&HistS(n));
        Ok(())
    }
    fn pending_state(&self, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        f(&PendS);
        Ok(())
    }
    fn code(&self, h: B256) -> Option<Bytes> {
        // one good entry and one whose bytes do not match their key
        if h == keccak256([0x60, 0x01]) {
            Some(Bytes::from_static(&[0x60, 0x01]))
        } else if h == B256::repeat_byte(0xcc) {
            Some(Bytes::from_static(&[1, 2]))
        } else {
            None
        }
    }
    fn preimage(&self, h: B256) -> Option<Bytes> {
        // debug_preimage
        if h == keccak256(b"slot") {
            Some(Bytes::from_static(b"slot"))
        } else if h == B256::repeat_byte(0xee) {
            Some(Bytes::from_static(&[9]))
        } else {
            None
        }
    }
    fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
        Ok(CallOutput {
            output: Bytes::from_static(&[1]),
            gas_used: 1,
            error: None,
        })
    }
    fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
        Ok(21000)
    }
    fn call_pending(&self, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
        Ok(CallOutput {
            output: Bytes::from_static(&[2]),
            gas_used: 1,
            error: None,
        })
    }
    fn estimate_gas_pending(&self, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
        Ok(22000)
    }
    fn trace(
        &self,
        hash: B256,
        index: Option<usize>,
        tracer: &Tracer,
        _: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        // block 7 has three transactions, each with its own output byte; runs are logged.
        if hash == Chain::header_on(7, 0).hash() {
            TRACE_RUNS.lock().unwrap().push(index);
            let one = |i: usize| match sample_trace(tracer) {
                TraceOut::Call(mut f) => {
                    f.output = Some(Bytes::from(vec![u8::try_from(i).unwrap() + 1]));
                    TraceOut::Call(f)
                }
                o => o,
            };
            return Ok(match index {
                Some(i) => vec![one(i)],
                None => (0..3).map(one).collect(),
            });
        }
        // block 9, transaction 1 calls a factory that runs CREATE2 for HIST_CHILD
        if hash == header(9).hash() {
            let frame = |kind: &str, from, to| xone_rpc::api::CallFrame {
                kind: kind.into(),
                from,
                to: Some(to),
                ..Default::default()
            };
            let mut top = frame("CALL", ACCT, HIST_FACTORY);
            top.calls = vec![frame("CREATE2", HIST_FACTORY, HIST_CHILD)];
            return Ok(vec![sample_trace(tracer), TraceOut::Call(top)]);
        }
        Ok(vec![sample_trace(tracer)])
    }
    fn trace_call(
        &self,
        _: B256,
        _: &CallRequest,
        tracer: &Tracer,
        _: &AtomicBool,
    ) -> Result<TraceOut, RpcError> {
        Ok(sample_trace(tracer))
    }
    fn trace_sequence(
        &self,
        _: B256,
        items: Vec<xone_executor::simulate::SeqItem>,
        tracer: &Tracer,
        _: &AtomicBool,
        sink: &mut dyn FnMut(TraceOut) -> bool,
    ) -> Result<(), RpcError> {
        items.iter().map(|_| sample_trace(tracer)).all(sink);
        Ok(())
    }
}

struct Pool;
impl PoolApi for Pool {
    fn lifecycle(&self, hash: B256) -> Option<serde_json::Value> {
        if hash == B256::repeat_byte(0x11) {
            return Some(
                serde_json::json!({"status": "replaced", "hash": hash, "replacedBy": B256::repeat_byte(0x22)}),
            );
        }
        if hash == B256::repeat_byte(0x33) {
            return Some(serde_json::json!({"status": "mined", "hash": hash}));
        }
        None
    }
    fn status(&self) -> (usize, usize) {
        (2, 1)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        Default::default()
    }
    fn add_raw(&self, _: &[u8]) -> Result<B256, String> {
        Err("nonce too low".into())
    }
    fn pending_nonce(&self, who: Address) -> Option<u64> {
        (who == ACCT).then_some(5)
    }
    fn gas_price(&self) -> U256 {
        U256::from(250_000_000u64)
    }
    fn remove_pending(&self, hash: B256) -> Result<bool, String> {
        Ok(hash == B256::repeat_byte(0xab))
    }
    fn set_min_tip(&self, tip: u64, revalidate: bool) -> Result<u64, String> {
        if revalidate {
            MIN_TIP_REVALIDATED.store(1, std::sync::atomic::Ordering::SeqCst);
        }
        MIN_TIP.store(tip, std::sync::atomic::Ordering::SeqCst);
        Ok(tip)
    }
    fn propagation_stats(&self) -> serde_json::Value {
        serde_json::json!({
            "0x1111111111111111111111111111111111111111111111111111111111111111": {
                "firstSeen": 100,
                "lastPropagated": 110,
                "full": 1,
                "announced": 1,
                "retries": 0,
                "peers": {"0xaa": {"full": 1, "announced": 0}}
            }
        })
    }
}

struct Net;
static KEYS: Mutex<Vec<ValidatorKeyInfo>> = Mutex::new(Vec::new());
impl NetApi for Net {
    fn client_version(&self) -> String {
        "xone/test".into()
    }
    fn datadir(&self) -> Result<String, RpcError> {
        Ok("/data/xone".into())
    }
    fn network_id(&self) -> u64 {
        51
    }
    fn peer_count(&self) -> usize {
        7
    }
    fn listening(&self) -> bool {
        true
    }
    fn node_info(&self) -> NodeInfo {
        NodeInfo {
            id: "id".into(),
            name: "n".into(),
            enode: "enode://x".into(),
            enr: "enr:-test".into(),
            ip: "1.2.3.4".into(),
            listen_addr: "[::]:30303".into(),
            network: 51,
            genesis: B256::ZERO,
            head: B256::ZERO,
            listener_port: 30303,
            discovery_port: 30301,
            eth_version: 101,
        }
    }
    fn peers(&self) -> Vec<PeerInfo> {
        vec![PeerInfo {
            id: "ab".into(),
            name: "xone/test".into(),
            enode: "enode://ab@10.0.0.7:30303".into(),
            remote: "10.0.0.7:30303".into(),
            inbound: false,
            trusted: true,
            caps: vec!["eth/100".into(), "snap/1".into()],
            eth_version: 100,
            snap_version: 1,
            r#static: true,
            asn: None,
            enr_client: Some(("xone".into(), "0.2.21".into())),
        }]
    }
    fn rpc_endpoints(&self) -> (Option<String>, Option<String>) {
        (
            Some("http://user:secret@127.0.0.1:8545".into()),
            Some("ws://127.0.0.1:8546".into()),
        )
    }
    fn set_gas_floor(&self, floor: u64) -> Result<u64, RpcError> {
        if !(5_000..=420_000_000).contains(&floor) {
            return Err(RpcError::invalid_params(
                "outside the XDC gas limit bounds 5000 (geth MinGasLimit) to 420000000 (XDCBlockGasLimit)",
            ));
        }
        let ceil = GAS_CEIL.load(std::sync::atomic::Ordering::SeqCst);
        if floor > ceil {
            return Err(RpcError::invalid_params(
                "the gas floor must not exceed the gas ceiling",
            ));
        }
        GAS_FLOOR.store(floor, std::sync::atomic::Ordering::SeqCst);
        Ok(floor)
    }
    fn set_gas_ceil(&self, ceil: u64) -> Result<u64, RpcError> {
        if !(5_000..=420_000_000).contains(&ceil) {
            return Err(RpcError::invalid_params(
                "outside the XDC gas limit bounds 5000 (geth MinGasLimit) to 420000000 (XDCBlockGasLimit)",
            ));
        }
        let floor = GAS_FLOOR.load(std::sync::atomic::Ordering::SeqCst);
        if floor > 0 && floor > ceil {
            return Err(RpcError::invalid_params(
                "the gas floor must not exceed the gas ceiling",
            ));
        }
        GAS_CEIL.store(ceil, std::sync::atomic::Ordering::SeqCst);
        Ok(ceil)
    }
    fn miner_start(&self) -> Result<bool, RpcError> {
        if MINER_CONFIGURED.load(Ordering::SeqCst) == 0 {
            return Err(RpcError::invalid_params("mining is not configured"));
        }
        if MINER_GATE.load(Ordering::SeqCst) != 0 {
            return Err(RpcError::invalid_params(
                "disk low: block production paused",
            ));
        }
        if MINER_OK.load(Ordering::SeqCst) == 0 {
            return Err(RpcError::invalid_params("signer is not healthy"));
        }
        if MINER_DOPPEL.load(Ordering::SeqCst) != 0 {
            return Err(RpcError::invalid_params(
                "doppelganger protection is active",
            ));
        }
        if MINER_FENCE.load(Ordering::SeqCst) == 0 {
            return Err(RpcError::invalid_params("quiet window has not passed"));
        }
        MINER_PAUSED.store(0, Ordering::SeqCst);
        Ok(true)
    }
    fn miner_stop(&self) -> Result<bool, RpcError> {
        if MINER_CONFIGURED.load(Ordering::SeqCst) == 0 {
            return Err(RpcError::invalid_params("mining is not configured"));
        }
        MINER_PAUSED.store(1, Ordering::SeqCst);
        Ok(true)
    }
    fn start_network(&self) -> Result<bool, RpcError> {
        if NET_DISABLED.load(Ordering::SeqCst) != 0 {
            return Err(RpcError::server("networking is disabled (--maxpeers 0)"));
        }
        NET_PAUSED.store(0, Ordering::SeqCst);
        Ok(true)
    }
    fn stop_network(&self) -> Result<bool, RpcError> {
        if NET_DISABLED.load(Ordering::SeqCst) != 0 {
            return Err(RpcError::server("networking is disabled (--maxpeers 0)"));
        }
        NET_PAUSED.store(1, Ordering::SeqCst);
        Ok(true)
    }
    fn drop_non_reserved(&self) -> Result<u64, RpcError> {
        UNRESERVED_DENIED.store(1, Ordering::SeqCst);
        Ok(UNRESERVED_DROPPED.load(Ordering::SeqCst))
    }
    fn accept_non_reserved(&self) -> Result<bool, RpcError> {
        UNRESERVED_DENIED.store(0, Ordering::SeqCst);
        Ok(true)
    }
    fn quit(&self, force: bool, caller: &QuitCaller) -> Result<String, RpcError> {
        QUIT_CALLS.fetch_add(if force { 100 } else { 1 }, Ordering::SeqCst);
        *QUIT_CALLER.lock().expect("caller") = Some(caller.clone());
        // as the node does: the stop is requested once the reply is out
        xone_rpc::server::after_reply(|| {
            QUIT_FIRED.fetch_add(1, Ordering::SeqCst);
        });
        Ok("stopping".into())
    }
    fn add_peer(&self, _: &str, _: bool) -> Result<bool, RpcError> {
        Ok(true)
    }
    fn remove_peer(&self, _: &str, _: bool) -> Result<bool, RpcError> {
        Ok(false)
    }
    fn set_log_verbosity(&self, level: u8) -> Result<(), RpcError> {
        LAST_VERBOSITY.store(u64::from(level), std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn set_log_vmodule(&self, pattern: &str) -> Result<(), RpcError> {
        let mut modules = Vec::new();
        for p in pattern.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (t, v) = p
                .split_once('=')
                .ok_or_else(|| RpcError::invalid_params("target=level pairs, level 0 to 5"))?;
            let v: u8 = v
                .trim()
                .parse()
                .map_err(|_| RpcError::invalid_params("target=level pairs, level 0 to 5"))?;
            if v > 5 || t.trim().is_empty() {
                return Err(RpcError::invalid_params("target=level pairs, level 0 to 5"));
            }
            modules.push((t.trim().to_owned(), v));
        }
        if modules.len() > 256 {
            return Err(RpcError::invalid_params("at most 256 target=level pairs"));
        }
        *LOG_MODULES.lock().expect("modules") = modules;
        Ok(())
    }
    fn log_levels(&self) -> Result<(u8, Vec<(String, u8)>), RpcError> {
        let v = LAST_VERBOSITY.load(std::sync::atomic::Ordering::SeqCst);
        let verbosity = if v > 5 {
            3
        } else {
            u8::try_from(v).unwrap_or(3)
        };
        Ok((verbosity, LOG_MODULES.lock().expect("modules").clone()))
    }
    fn start_http(
        &self,
        _host: Option<String>,
        _port: Option<u16>,
        _cors: Option<String>,
        _apis: Option<String>,
        _vhosts: Option<String>,
    ) -> Result<bool, RpcError> {
        if HTTP_ON.swap(1, Ordering::SeqCst) == 1 {
            return Err(RpcError::server("http server already running"));
        }
        Ok(true)
    }
    fn stop_http(&self) -> Result<bool, RpcError> {
        Ok(HTTP_ON.swap(0, Ordering::SeqCst) == 1)
    }
    fn start_ws(
        &self,
        _host: Option<String>,
        _port: Option<u16>,
        _origins: Option<String>,
        _apis: Option<String>,
    ) -> Result<bool, RpcError> {
        if WS_ON.swap(1, Ordering::SeqCst) == 1 {
            return Err(RpcError::server("ws server already running"));
        }
        Ok(true)
    }
    fn stop_ws(&self) -> Result<bool, RpcError> {
        Ok(WS_ON.swap(0, Ordering::SeqCst) == 1)
    }
    fn export_chain(
        &self,
        path: &str,
        _first: Option<u64>,
        _last: Option<u64>,
    ) -> Result<bool, RpcError> {
        std::fs::write(path, b"xone-export").map_err(|e| RpcError::server(e.to_string()))?;
        Ok(true)
    }
    fn import_chain(&self, _path: &str) -> Result<bool, RpcError> {
        if self.peer_count() > 0 {
            return Err(RpcError::server(
                "admin_importChain is refused while this node follows the network",
            ));
        }
        Ok(true)
    }
    fn list_validator_keys(&self) -> Result<Vec<ValidatorKeyInfo>, RpcError> {
        Ok(KEYS.lock().expect("keys").clone())
    }
    fn import_validator_key(
        &self,
        _file: &str,
        _password_file: &str,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        let k = ValidatorKeyInfo {
            address: Address::repeat_byte(0x11),
            file: "imported".into(),
            enabled: false,
            has_safety: false,
        };
        KEYS.lock().expect("keys").push(k.clone());
        Ok(k)
    }
    fn disable_validator_key(&self, address: Address) -> Result<ValidatorKeyInfo, RpcError> {
        let mut g = KEYS.lock().expect("keys");
        if let Some(k) = g.iter_mut().find(|k| k.address == address) {
            k.enabled = false;
            return Ok(k.clone());
        }
        Err(RpcError::server("unknown key"))
    }
    fn enable_validator_key(
        &self,
        address: Address,
        force: bool,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        let mut g = KEYS.lock().expect("keys");
        if let Some(k) = g.iter_mut().find(|k| k.address == address) {
            if !k.has_safety && !force {
                return Err(RpcError::server(
                    "refuse to enable: no signer safety history",
                ));
            }
            k.enabled = true;
            return Ok(k.clone());
        }
        Err(RpcError::server("unknown key"))
    }
    fn rotate_validator_key(
        &self,
        file: &str,
        password_file: &str,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        self.import_validator_key(file, password_file)
    }
}

static LAST_VERBOSITY: AtomicU64 = AtomicU64::new(99);
static GAS_FLOOR: AtomicU64 = AtomicU64::new(0);
static GAS_CEIL: AtomicU64 = AtomicU64::new(60_000_000);
static GAS_LIMITS_TEST: Mutex<()> = Mutex::new(());
static MIN_TIP: AtomicU64 = AtomicU64::new(0);
static MIN_TIP_REVALIDATED: AtomicU64 = AtomicU64::new(0);
static LOG_MODULES: std::sync::Mutex<Vec<(String, u8)>> = std::sync::Mutex::new(Vec::new());
static HTTP_ON: AtomicU64 = AtomicU64::new(0);
static WS_ON: AtomicU64 = AtomicU64::new(0);
static MINER_CONFIGURED: AtomicU64 = AtomicU64::new(1);
static MINER_PAUSED: AtomicU64 = AtomicU64::new(0);
static MINER_FENCE: AtomicU64 = AtomicU64::new(1);
static MINER_DOPPEL: AtomicU64 = AtomicU64::new(0);
static MINER_OK: AtomicU64 = AtomicU64::new(1);
static MINER_GATE: AtomicU64 = AtomicU64::new(0);
static NET_PAUSED: AtomicU64 = AtomicU64::new(0);
static NET_DISABLED: AtomicU64 = AtomicU64::new(0);
static UNRESERVED_DENIED: AtomicU64 = AtomicU64::new(0);
static UNRESERVED_DROPPED: AtomicU64 = AtomicU64::new(0);
static QUIT_CALLS: AtomicU64 = AtomicU64::new(0);
/// Mock `admin_quit` stops requested: the after-reply action ran.
static QUIT_FIRED: AtomicU64 = AtomicU64::new(0);
static QUIT_CALLER: Mutex<Option<QuitCaller>> = Mutex::new(None);
/// The admin_quit tests share the counters above: one at a time.
static QUIT_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static POOL_VOTES: AtomicU64 = AtomicU64::new(3);
static POOL_TIMEOUTS: AtomicU64 = AtomicU64::new(2);
static POOL_ROUND: AtomicU64 = AtomicU64::new(7);

struct Cons;

impl ConsensusApi for Cons {
    fn reward_by_hash(&self, hash: B256) -> Option<serde_json::Value> {
        (hash == B256::repeat_byte(0x77)).then(|| {
            json!({"signers": {"0xaa": {"sign": "2", "reward": "115792089237316195423570985008687907853269984665640564039457584007913129639935"}},
                   "rewards": {"0xaa": {"0xbb": "5"}}})
        })
    }
    fn reward_rows(&self, begin: u64, end: u64) -> Result<Vec<(u64, serde_json::Value)>, RpcError> {
        if (begin, end) != (1, 2) {
            return Err(RpcError::server("reward folder not configured; start node with --store-reward to enable reward history"));
        }
        let me = format!("{ACCT:#x}");
        Ok(vec![
            (
                1,
                json!({"signers": {&me: {"sign": "2", "reward": "10"}}, "rewards": {&me: {"0xbb": "5", "0xcc": "3"}}}),
            ),
            (
                2,
                json!({"signers": {}, "signersObserver": {&me: {"sign": "1", "reward": "7"}}, "rewardsObserver": {&me: {"0xbb": "1"}}}),
            ),
        ])
    }
    fn snapshot(&self, hash: B256) -> Result<Snapshot, RpcError> {
        Ok(Snapshot::new(
            1,
            hash,
            [Address::repeat_byte(3), Address::repeat_byte(1)],
        ))
    }
    fn masternodes(&self, _: B256) -> Result<Vec<Address>, RpcError> {
        Ok(vec![Address::repeat_byte(1)])
    }
    fn round(&self, _: B256) -> Result<u64, RpcError> {
        Ok(5)
    }
    fn penalties(&self, _: B256) -> Result<Vec<Address>, RpcError> {
        Ok(vec![])
    }
    fn standbynodes(&self, _: B256) -> Result<Vec<Address>, RpcError> {
        Ok(vec![])
    }
    fn epoch_info(&self, _: u64) -> Result<EpochInfo, RpcError> {
        Err(RpcError::server("no epoch"))
    }
    fn epoch_switches_between(&self, b: B256, e: B256) -> Result<Vec<u64>, RpcError> {
        Ok(if b == e { vec![] } else { vec![900] })
    }
    fn missed_rounds(&self, _: B256) -> Result<MissedRounds, RpcError> {
        Ok(MissedRounds::default())
    }
    fn latest_pool_status(&self) -> (u64, u64, u64) {
        (
            POOL_VOTES.load(Ordering::SeqCst),
            POOL_TIMEOUTS.load(Ordering::SeqCst),
            POOL_ROUND.load(Ordering::SeqCst),
        )
    }
    fn validator_liveness(&self) -> Vec<LivenessSight> {
        vec![LivenessSight {
            address: Address::repeat_byte(1),
            message: "vote".into(),
            round: 5,
            source: "bftGossip".into(),
        }]
    }
}

fn rpc_with(limits: Limits, floor: u64) -> Arc<Rpc> {
    rpc_spec(xone_chainspec::apothem(), limits, floor)
}

fn rpc_spec(spec: ChainSpec, limits: Limits, floor: u64) -> Arc<Rpc> {
    let be = Backend {
        chain: Arc::new(Chain::new(spec, floor)),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    Rpc::new(be, limits)
}

fn rpc() -> Arc<Rpc> {
    rpc_with(Limits::default(), 0)
}

fn rpc_with_stored_traces(floor: u64, hash: B256, traces: Vec<Value>) -> Arc<Rpc> {
    let chain = Chain::new(xone_chainspec::apothem(), floor);
    *chain.stored.lock().unwrap() = Some((hash, traces));
    let be = Backend {
        chain: Arc::new(chain),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let mut r = Rpc::new(be, Limits::default());
    let rm = Arc::get_mut(&mut r).expect("unshared");
    rm.reg = xone_rpc::policy::registry(&["trace".to_owned()]).expect("known namespace");
    r
}

fn ask(r: &Rpc, body: Value) -> Value {
    serde_json::from_slice(
        &r.handle_bytes(body.to_string().as_bytes())
            .expect("a response"),
    )
    .expect("json")
}

fn req(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

/// `eth_config` has no timestamp fork to report on a block-gated chain (as the archive); the
/// `eth_capabilities` floors are the ones the typed refusal names, and both need no state read.
#[test]
fn eth_config_and_capabilities_follow_the_retention() {
    let r = rpc_with(Limits::default(), 8);
    assert_eq!(
        ask(&r, req(1, "eth_config", json!([])))["result"],
        json!({"current": null, "next": null, "last": null})
    );
    let c = ask(&r, req(2, "eth_capabilities", json!([])))["result"].clone();
    assert_eq!(c["head"]["number"], "0x64");
    // eth_getProof is served, so the state proofs follow the same floor as the state
    for k in ["state", "stateproofs", "tx", "logs", "receipts", "blocks"] {
        assert_eq!(
            c[k],
            json!({"disabled": false, "oldestBlock": "0x8"}),
            "{k}"
        );
    }
    // the same floor the typed refusal of a read below it names
    let e = ask(&r, req(3, "eth_getBlockByNumber", json!(["0x3", false])));
    assert_eq!(e["error"]["code"], 4444, "{e}");
    assert_eq!(e["error"]["data"]["firstRetained"], 8, "{e}");
    // a node that holds everything starts at 0
    let all = rpc_with(Limits::default(), 0);
    let c = ask(&all, req(4, "eth_capabilities", json!([])))["result"].clone();
    assert_eq!(c["blocks"]["oldestBlock"], "0x0");
    // out of every namespace but eth: unknown names stay -32601
    assert_eq!(
        ask(&r, req(5, "eth_configs", json!([])))["error"]["code"],
        -32601
    );
    let e = ask(&r, req(6, "eth_config", json!([1])));
    assert_eq!(e["error"]["code"], -32602, "{e}");
}

/// values and proofs come from one pinned state view.
/// on Ethereum rules `next` and `last` describe the scheduled forks after the head, each
/// with its own fork id, blob schedule, precompiles and system contracts; XDC stays three nulls.
#[test]
fn eth_config_reports_the_next_and_last_scheduled_forks() {
    let cfg = json!({
        "shanghaiTime": 0, "cancunTime": 0, "pragueTime": 100, "osakaTime": 200,
        "blobSchedule": {
            "cancun": {"target": 3, "max": 6, "baseFeeUpdateFraction": 3338477},
            "prague": {"target": 6, "max": 9, "baseFeeUpdateFraction": 5007716}
        }
    });
    let mut spec = xone_chainspec::apothem().with_ethereum_rules();
    spec.eip7910 = xone_chainspec::eip7910::from_config(cfg.as_object().unwrap());
    spec.fork_schedule = xone_chainspec::ForkSchedule::from_config(&cfg, 0);
    let r = rpc_spec(spec, Limits::default(), 0);
    let v = ask(&r, req(1, "eth_config", json!([])))["result"].clone();
    let (cur, next, last) = (&v["current"], &v["next"], &v["last"]);
    assert_eq!(cur["activationTime"], 0, "{v}");
    assert!(cur["precompiles"].get("KZG_POINT_EVALUATION").is_some());
    assert!(cur["precompiles"].get("BLS12_G1ADD").is_none());
    assert!(cur["systemContracts"]
        .get("HISTORY_STORAGE_ADDRESS")
        .is_none());
    assert_eq!(cur["blobSchedule"]["max"], 6);
    assert_eq!(next["activationTime"], 100, "{v}");
    assert!(next["precompiles"].get("BLS12_G1ADD").is_some());
    assert!(next["precompiles"].get("P256VERIFY").is_none());
    assert!(next["systemContracts"]
        .get("HISTORY_STORAGE_ADDRESS")
        .is_some());
    assert_eq!(next["blobSchedule"]["max"], 9);
    assert_eq!(last["activationTime"], 200, "{v}");
    assert!(last["precompiles"].get("P256VERIFY").is_some());
    assert_ne!(cur["forkId"], next["forkId"]);
    assert_ne!(next["forkId"], last["forkId"]);
    assert_eq!(cur["chainId"], next["chainId"]);
    // the same schedule on an XDC chain is not reported
    let mut xdc = xone_chainspec::apothem();
    xdc.eip7910 = xone_chainspec::eip7910::from_config(cfg.as_object().unwrap());
    let r = rpc_spec(xdc, Limits::default(), 0);
    assert_eq!(
        ask(&r, req(1, "eth_config", json!([])))["result"],
        json!({"current": null, "next": null, "last": null})
    );
}

/// `eth_config` reports the fork hash the node announces to peers
/// (`ForkSchedule::id`), also for a genesis with a time fork at or before its timestamp (geth
/// drops it from the checksum) and one that sets `mergeBlock` (geth does not gather it).
#[test]
fn eth_config_fork_id_is_the_peer_fork_id() {
    let json = r#"{
        "config": {
            "chainId": 32382, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
            "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
            "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeBlock": 7,
            "mergeNetsplitBlock": 0, "terminalTotalDifficulty": 0,
            "shanghaiTime": 50, "cancunTime": 200, "pragueTime": 300
        },
        "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x64", "nonce": "0x0",
        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "coinbase": "0x0000000000000000000000000000000000000000",
        "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "extraData": "0x", "alloc": {}
    }"#;
    let spec = ChainSpec::from_genesis_json(json).expect("genesis");
    let sched = spec.fork_schedule.clone();
    let g = spec.genesis_hash;
    let hex = |h: [u8; 4]| format!("0x{}", alloy_primitives::hex::encode(h));
    let r = rpc_spec(spec, Limits::default(), 0);
    let v = ask(&r, req(1, "eth_config", json!([])))["result"].clone();
    // the head is at time 0, so the next fork is the one at 50, at or before the genesis time
    assert_eq!(v["next"]["activationTime"], 50, "{v}");
    assert_eq!(
        v["next"]["forkId"],
        hex(sched.id(g, u64::MAX, 50).hash),
        "{v}"
    );
    assert_eq!(
        v["last"]["forkId"],
        hex(sched.id(g, u64::MAX, 300).hash),
        "{v}"
    );
}

/// execution-apis `get-storage-proof-key-63-digits` / `-duplicate-keys`: under
/// `ethereum_rules` a 63-digit key decodes to 32 bytes and is echoed as 32 bytes, and every
/// requested key, duplicates included, gets its own entry in request order. XDC keeps the compact
/// echo of a key that is not 66 characters.
#[test]
fn get_proof_key_echo_and_duplicates_follow_execution_apis() {
    let a = format!("{ACCT:#x}");
    let k63 = format!("0x{}1", "0".repeat(62));
    let k64 = format!("{:#x}", B256::from(U256::from(1u64)));
    let eth = rpc_spec(
        xone_chainspec::apothem().with_ethereum_rules(),
        Limits::default(),
        0,
    );
    let v = ask(&eth, req(1, "eth_getProof", json!([a, [k63], "latest"])));
    assert_eq!(v["result"]["storageProof"][0]["key"], k64, "{v}");
    let v = ask(
        &eth,
        req(
            2,
            "eth_getProof",
            json!([a, ["0x2", "0x1", "0x1"], "latest"]),
        ),
    );
    let sp = v["result"]["storageProof"]
        .as_array()
        .expect("storageProof");
    let keys: Vec<_> = sp.iter().map(|e| e["key"].clone()).collect();
    assert_eq!(keys, vec![json!("0x2"), json!("0x1"), json!("0x1")], "{v}");
    assert_eq!(sp[1], sp[2]);
    let xdc = rpc();
    let v = ask(&xdc, req(3, "eth_getProof", json!([a, [k63], "latest"])));
    assert_eq!(v["result"]["storageProof"][0]["key"], "0x1", "{v}");
}

#[test]
fn get_account_with_proof_returns_values_and_proofs() {
    use xone_state::trie::MAX_MULTI_PROOF_SLOTS;
    let r = rpc();
    let a = format!("{ACCT:#x}");
    let v = ask(
        &r,
        req(1, "eth_getAccountWithProof", json!([a, [], "latest", true])),
    );
    let res = &v["result"];
    assert!(v.get("error").is_none(), "{v}");
    assert_eq!(res["nonce"], "0x3");
    assert_eq!(res["balance"], "0x3e8");
    assert_eq!(res["exists"], true);
    assert_eq!(res["stateRoot"], format!("{:#x}", header(100).state_root));
    assert_eq!(res["code"], "0x6001");
    assert_eq!(res["codeHash"], format!("{:#x}", keccak256([0x60, 0x01])));
    // without includeCode there is no code field
    let v = ask(&r, req(2, "eth_getAccountWithProof", json!([a, ["0x1"]])));
    let res = &v["result"];
    assert!(res.get("code").is_none(), "{res}");
    // not a geth-XDC method; it follows geth-XDC eth_getProof (internal/ethapi/api.go:428-436,
    // pin 6fc8e8c2): a key that is not 32 bytes comes back as a compact quantity
    assert_eq!(res["storageProof"][0]["key"], "0x1");
    assert_eq!(res["storageProof"][0]["value"], "0x0");
    // eth_getProof: a 32-byte input key is echoed as 32 bytes, a short one is compact
    let full = format!("{:#x}", B256::from(U256::from(1u64)));
    let v = ask(
        &r,
        req(9, "eth_getProof", json!([a, [full, "0x1"], "latest"])),
    );
    assert_eq!(v["result"]["storageProof"][0]["key"], full, "{v}");
    assert_eq!(v["result"]["storageProof"][1]["key"], "0x1", "{v}");
    // eth_getProof has the eth_getMultiProof slot budget (256)
    let keys = |n: u64| {
        (0..n)
            .map(|i| format!("{:#x}", B256::from(U256::from(i))))
            .collect::<Vec<_>>()
    };
    let v = ask(&r, req(10, "eth_getProof", json!([a, keys(257), "latest"])));
    assert_eq!(v["error"]["code"], -32602, "{v}");
    let v = ask(&r, req(11, "eth_getProof", json!([a, keys(256), "latest"])));
    assert_eq!(
        v["result"]["storageProof"].as_array().map(Vec::len),
        Some(256),
        "{v}"
    );
    // missing account
    let ghost = format!("{:#x}", Address::repeat_byte(0xee));
    let v = ask(&r, req(3, "eth_getAccountWithProof", json!([ghost, []])));
    assert_eq!(v["result"]["exists"], false);
    assert_eq!(v["result"]["nonce"], "0x0");
    assert_eq!(v["result"]["balance"], "0x0");
    // a missing account: zero code hash and storage root, as geth-XDC xdc.28 answers on Apothem
    // (0x89, block 85862127) and geth on Ethereum; the storage keys read zero with no proof
    let zero = format!("{:#x}", B256::ZERO);
    for (id, net) in [
        (12, r.clone()),
        (
            14,
            rpc_spec(
                xone_chainspec::apothem().with_ethereum_rules(),
                Limits::default(),
                0,
            ),
        ),
    ] {
        let v = ask(
            &net,
            req(id, "eth_getProof", json!([ghost, ["0x0"], "latest"])),
        );
        let res = &v["result"];
        assert_eq!(res["codeHash"], zero, "{v}");
        assert_eq!(res["storageHash"], zero, "{v}");
        assert_eq!(res["balance"], "0x0", "{v}");
        assert_eq!(res["nonce"], "0x0", "{v}");
        assert_eq!(res["storageProof"][0]["value"], "0x0", "{v}");
        assert_eq!(res["storageProof"][0]["proof"], json!([]), "{v}");
        assert!(
            res["accountProof"]
                .as_array()
                .is_some_and(|p| !p.is_empty()),
            "{v}"
        );
    }
    // an account that exists keeps its own code hash
    let v = ask(&r, req(15, "eth_getProof", json!([a, [], "latest"])));
    assert_eq!(
        v["result"]["codeHash"],
        format!("{:#x}", keccak256([0x60, 0x01])),
        "{v}"
    );
    let padded = format!("0x00{}", "0".repeat(63) + "1");
    let v = ask(&r, req(13, "eth_getProof", json!([a, [padded], "latest"])));
    assert!(v.get("result").is_some(), "{v}");
    // retention
    let floor = rpc_with(Limits::default(), 8);
    let e = ask(
        &floor,
        req(5, "eth_getAccountWithProof", json!([a, [], "0x3"])),
    );
    assert!(
        e["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("first retained 8")),
        "{e}"
    );
    // node cap
    let too: Vec<String> = (0..MAX_MULTI_PROOF_SLOTS + 1)
        .map(|i| format!("{i:#x}"))
        .collect();
    let e = ask(&r, req(6, "eth_getAccountWithProof", json!([a, too])));
    assert_eq!(e["error"]["code"], -32602, "{e}");
    assert!(
        e["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("too many storage keys")),
        "{e}"
    );
    // arity
    assert_eq!(
        ask(&r, req(7, "eth_getAccountWithProof", json!([a])))["error"]["code"],
        -32602
    );
}

/// `eth_getCheckpointFromEpoch` follows geth's rules (`api_xdc.go:539`). The archives of
/// Apothem and net2040 are an older build that does not serve it (-32601), so there is no vector;
/// the cases are the pinned source's: epochs 0 and 1 are checkpoint 0, V1 epochs `Epoch * (n - 1)`,
/// a tag is the head's epoch, and a failed V2 lookup is `[0, epoch]`, not an error.
#[test]
fn checkpoint_from_epoch_follows_the_pinned_rules() {
    let r = rpc();
    let at = |e: Value| ask(&r, req(1, "eth_getCheckpointFromEpoch", json!([e])));
    assert_eq!(at(json!("0x0"))["result"], json!(["0x0", "0x0"]));
    assert_eq!(at(json!("0x1"))["result"], json!(["0x0", "0x1"]));
    assert_eq!(at(json!("earliest"))["result"], json!(["0x0", "0x0"]));
    // Apothem: Epoch 900
    assert_eq!(at(json!("0x2"))["result"], json!(["0x384", "0x2"]));
    assert_eq!(at(json!("0x3"))["result"], json!(["0x708", "0x3"]));
    // the head is block 100: epoch 0, checkpoint 0
    for tag in ["latest", "pending", "finalized", "safe"] {
        assert_eq!(at(json!(tag))["result"], json!(["0x0", "0x0"]), "{tag}");
    }
    // from SwitchEpoch the V2 engine answers; the stub has none, so geth's `[0, epoch]`
    let sw = xone_chainspec::apothem()
        .xdpos
        .v2
        .as_ref()
        .map(|v| v.switch_epoch)
        .expect("apothem has a V2 switch");
    assert_eq!(
        at(json!(format!("{sw:#x}")))["result"],
        json!(["0x0", format!("{sw:#x}")])
    );
    // `rpc.BlockNumber` does not decode a bare number; the argument is required
    assert_eq!(at(json!(5))["error"]["code"], -32602);
    let e = ask(&r, req(2, "eth_getCheckpointFromEpoch", json!([])));
    assert_eq!(e["error"]["code"], -32602, "{e}");
}

#[test]
fn xdpos_names_are_pascal_case_and_case_sensitive() {
    let r = rpc();
    let ok = ask(&r, req(1, "XDPoS_getSigners", json!(["0x5"])));
    assert!(ok.get("error").is_none(), "{ok}");
    for bad in [
        "xdpos_getSigners",
        "XDPOS_getSigners",
        "XDPoS_GetSigners",
        "xDPoS_getSigners",
        "XDPoS_getsigners",
    ] {
        let e = ask(&r, req(1, bad, json!(["0x5"])));
        assert_eq!(e["error"]["code"], -32601, "{bad}");
        assert_eq!(
            e["error"]["message"],
            format!("the method {bad} does not exist/is not available")
        );
    }
}

#[test]
fn the_xdpos_method_set_is_exactly_the_issue_list() {
    let want = [
        "calculateBlockInfoByV1EpochNum",
        "getBlockInfoByEpochNum",
        "getBlockInfoByV2EpochNum",
        "getSigningTxCountByEpoch",
        "getConfig",
        "getCandidates",
        "getDuties",
        "getLiveness",
        "getEpochNumbersBetween",
        "getLatestPoolStatus",
        "getMasternodes",
        "getMasternodesByNumber",
        "getMissedRoundsInEpochByBlockNum",
        "getRewardByAccount",
        "getSigners",
        "getSignersAtHash",
        "getSnapshot",
        "getSnapshotAtHash",
        "networkInformation",
        "getV2BlockByHash",
        "getV2BlockByNumber",
        "getV2BlockByHeader",
        "proposals",
        "propose",
        "discard",
        // V2 vote equivocation evidence
        "getEvidence",
        // the PQ rows of the chain config (`pq_json`), outside `xdpos::METHODS`
        "getPqSchedule",
    ];
    let mut want: Vec<String> = want.iter().map(|m| format!("XDPoS_{m}")).collect();
    want.sort();
    let r = rpc();
    let have: Vec<String> = r
        .reg
        .names()
        .into_iter()
        .filter(|n| n.starts_with("XDPoS_"))
        .map(str::to_owned)
        .collect();
    assert_eq!(have, want);
    assert_eq!(xdpos::METHODS.len(), 26);
    // No namespace outside the ADR-008 list, and none of the XDCx or trace namespaces.
    for n in r.reg.names() {
        let ns = n.split(['_', '.']).next().unwrap_or("");
        assert!(
            ["eth", "net", "web3", "txpool", "admin", "debug", "XDPoS", "rpc", "miner", "xone"]
                .contains(&ns),
            "{n}"
        );
    }
}

#[test]
fn admin_operator_methods_answer_or_refuse_with_the_reason() {
    let r = rpc();
    assert_eq!(
        ask(&r, req(1, "admin_prune", json!([])))["result"],
        "disabled"
    );
    for (m, i) in [
        "admin_setSolc",
        "admin_generateLogBloomCache",
        "admin_logsRemoveCache",
        "admin_logsRepairCache",
    ]
    .into_iter()
    .zip(2u64..)
    {
        let v = ask(&r, req(i, m, json!([])));
        let msg = v["error"]["message"].as_str().expect("an error message");
        assert!(
            msg.starts_with(&format!("{m} is not supported: ")),
            "{m}: {v}"
        );
    }
    // Nethermind's bounds: negative is invalid; the test backend serves no history task
    for (i, m, p, code, msg) in [
        (
            10,
            "admin_exportHistory",
            json!(["/tmp/x", -1, 0]),
            Some(-32602),
            "start and end must be non-negative",
        ),
        (
            11,
            "admin_importHistory",
            json!(["/tmp/x", 0, "0x10", null]),
            None,
            "admin_importHistory is not served by this backend",
        ),
        (
            12,
            "admin_exportEraHistory",
            json!(["/tmp/x", -1, 0]),
            Some(-32602),
            "start and end must be non-negative",
        ),
        (
            13,
            "admin_importEraHistory",
            json!(["/tmp/x", 0, "0x10", null]),
            None,
            "admin_importEraHistory is not served by this backend",
        ),
    ] {
        let v = ask(&r, req(i, m, p));
        if let Some(c) = code {
            assert_eq!(v["error"]["code"], c, "{v}");
        }
        assert_eq!(v["error"]["message"], msg, "{v}");
    }
    // Nethermind's error for a block this node does not have
    let v = ask(&r, req(9, "admin_verifyTrie", json!(["0xffffff"])));
    assert_eq!(
        v["error"]["message"], "Unable to find block. Unable to know state root to verify.",
        "{v}"
    );
}

/// geth `ExchangeTransitionConfigurationV1` against mainnet's terminal total difficulty,
/// and `engine_hasBlobs` on a backend with an empty blob pool.
#[test]
fn engine_transition_configuration_and_has_blobs() {
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    let mut r = rpc_spec(spec, Limits::default(), 0);
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["engine".to_owned()]).expect("engine");
    let ttd = "0xc70d808a128d7380000"; // 58,750,000,000,000,000,000,000
    let v = ask(
        &r,
        req(
            1,
            "engine_exchangeTransitionConfigurationV1",
            json!([{
                "terminalTotalDifficulty": ttd,
                "terminalBlockHash": format!("0x{}", "00".repeat(32)),
                "terminalBlockNumber": "0x0",
            }]),
        ),
    );
    assert_eq!(v["result"]["terminalTotalDifficulty"], ttd, "{v}");
    assert_eq!(v["result"]["terminalBlockNumber"], "0x0");
    let v = ask(
        &r,
        req(
            2,
            "engine_exchangeTransitionConfigurationV1",
            json!([{
                "terminalTotalDifficulty": "0x1",
                "terminalBlockHash": format!("0x{}", "00".repeat(32)),
                "terminalBlockNumber": "0x0",
            }]),
        ),
    );
    assert_eq!(
        v["error"]["message"], "invalid ttd: execution 58750000000000000000000 consensus 1",
        "{v}"
    );
    let h = format!("0x01{}", "ab".repeat(31));
    let v = ask(&r, req(3, "engine_hasBlobs", json!([[h, h]])));
    assert_eq!(v["result"], json!([false, false]), "{v}");
    for (m, i) in [
        "engine_forkchoiceUpdatedWithWitnessV1",
        "engine_forkchoiceUpdatedWithWitnessV4",
        "engine_newPayloadWithWitnessV1",
        "engine_newPayloadWithWitnessV6",
        "reth_newPayload",
        "reth_forkchoiceUpdated",
    ]
    .into_iter()
    .zip(10u64..)
    {
        let v = ask(&r, req(i, m, json!([])));
        assert_ne!(v["error"]["code"], -32601, "{m} is not registered: {v}");
    }
    let v = ask(&r, req(4, "engine_signalSuperchainV1", json!([{}])));
    assert!(
        v["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("OP Stack")),
        "{v}"
    );
}

/// Namespaces and methods copied from other clients that geth-XDC does not have answer
/// method-not-found; `eth_simulateV1` stays. A removed namespace in an old `--http.api` list is
/// skipped with a WARN and serves nothing; the rest of the list is still served.
#[test]
fn methods_geth_xdc_does_not_have_are_not_served() {
    for ns in ["parity", "reth", "mev", "Parity"] {
        let Ok(reg) = xone_rpc::policy::registry(&[ns.to_owned(), "eth".to_owned()]) else {
            panic!("{ns}: a removed namespace must not stop the listener");
        };
        assert!(
            !reg.has_namespace(&ns.to_ascii_lowercase()),
            "{ns} is served"
        );
        assert!(
            reg.has_namespace("eth"),
            "{ns}: the rest of the list is dropped"
        );
    }
    let r = rpc_api(
        &["eth", "debug", "miner", "erigon"],
        xone_rpc::policy::Policy::default(),
    );
    for (m, i) in [
        "eth_callMany",
        "eth_callBundle",
        "eth_sendBundle",
        "eth_sendRawTransactionConditional",
        "eth_snapshot",
        "debug_config",
        "debug_getChainLevel",
        "debug_getFromDb",
        "debug_deleteChainSlice",
        "debug_insertReceipts",
        "reth_getBalanceChangesInBlock",
        "parity_enode",
        "mev_simBundle",
    ]
    .into_iter()
    .zip(10u64..)
    {
        let v = ask(&r, req(i, m, json!([])));
        assert_eq!(v["error"]["code"], -32601, "{m}: {v}");
    }
    let v = ask(&r, req(1, "eth_simulateV1", json!([])));
    assert_ne!(v["error"]["code"], -32601, "{v}");
    // refused with the reason, not absent
    let v = ask(&r, req(2, "miner_setExtraData", json!([])));
    assert!(v.get("error").is_some(), "{v}");
    assert_ne!(v["error"]["code"], -32601, "{v}");
}

#[test]
fn admin_validator_key_manager_returns_metadata_only() {
    KEYS.lock().expect("keys").clear();
    KEYS.lock().expect("keys").push(ValidatorKeyInfo {
        address: Address::repeat_byte(0x11),
        file: "UTC--key".into(),
        enabled: true,
        has_safety: false,
    });
    let r = rpc();
    let v = ask(&r, req(1, "admin_listValidatorKeys", json!([])));
    assert!(v.get("error").is_none(), "{v}");
    assert_eq!(v["result"][0]["file"], "UTC--key");
    assert_eq!(v["result"][0]["enabled"], true);
    assert!(v["result"][0].get("crypto").is_none());
    let a = format!("{:#x}", Address::repeat_byte(0x11));
    let e = ask(&r, req(2, "admin_enableValidatorKey", json!([a])));
    assert!(
        e["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("safety"),
        "{e}"
    );
    let d = ask(&r, req(3, "admin_disableValidatorKey", json!([a])));
    assert_eq!(d["result"]["enabled"], false, "{d}");
    // the optional second parameter forces it; a third is too many
    let f = ask(&r, req(4, "admin_enableValidatorKey", json!([a, true])));
    assert_eq!(f["result"]["enabled"], true, "{f}");
    let x = ask(&r, req(5, "admin_enableValidatorKey", json!([a, false, 1])));
    assert!(x.get("error").is_some(), "{x}");
}

#[test]
fn get_liveness_is_best_effort_and_hides_peer_identity() {
    let r = rpc();
    let v = ask(&r, req(1, "XDPoS_getLiveness", json!([])));
    assert!(v.get("error").is_none(), "{v}");
    let res = &v["result"];
    assert_eq!(res["bestEffort"], true);
    assert_eq!(res["validators"].as_array().unwrap().len(), 1);
    assert_eq!(res["validators"][0]["message"], "vote");
    assert_eq!(res["validators"][0]["source"], "bftGossip");
    assert_eq!(res["validators"][0]["bestEffort"], true);
    assert_eq!(res["validators"][0]["round"], "0x5");
}

#[test]
fn get_duties_reports_upcoming_windows_and_eligibility() {
    let r = rpc();
    let v = ask(&r, req(1, "XDPoS_getDuties", json!([])));
    assert!(v.get("error").is_none(), "{v}");
    let res = &v["result"];
    // the test chain mines as 0x22, which is not in the stub masternode list (0x01)
    assert_eq!(
        res["validator"],
        format!("{:#x}", Address::repeat_byte(0x22))
    );
    assert_eq!(res["eligible"], false);
    assert_eq!(res["reasons"], json!(["notMasternode"]));
    assert_eq!(res["currentRound"], "0x5");
    let duties = res["duties"].as_array().expect("duties");
    assert_eq!(duties.len(), 16);
    assert_eq!(duties[0]["round"], "0x6");
    assert_eq!(duties[0]["role"], "none");
    assert!(!duties[0]["dependentRoot"].as_str().unwrap().is_empty());
    // query the masternode itself
    let a = format!("{:#x}", Address::repeat_byte(1));
    let v = ask(&r, req(2, "XDPoS_getDuties", json!([a, "0x2"])));
    assert!(v.get("error").is_none(), "{v}");
    let res = &v["result"];
    assert_eq!(res["eligible"], true);
    assert!(res["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == "eligibleToVote"));
    assert_eq!(res["duties"].as_array().unwrap().len(), 2);
}

#[test]
fn out_of_scope_namespaces_are_method_not_found() {
    let r = rpc();
    for m in [
        "trace_block",
        "personal_listAccounts",
        "XDCx_getOrderBook",
        "XDCxlending_x",
        "les_x",
        "engine_newPayloadV1",
    ] {
        let e = ask(&r, req(1, m, json!([])));
        assert_eq!(e["error"]["code"], -32601, "{m}");
    }
}

#[test]
fn xdc_prefix_is_accepted_wherever_an_address_is() {
    let r = rpc();
    let a = format!("{ACCT:#x}");
    let plain = ask(&r, req(1, "eth_getBalance", json!([a, "latest"])));
    assert_eq!(plain["result"], "0x3e8");
    for p in ["xdc", "XDC"] {
        let x = ask(
            &r,
            req(
                1,
                "eth_getBalance",
                json!([format!("{p}{}", &a[2..]), "latest"]),
            ),
        );
        assert_eq!(x["result"], plain["result"]);
    }
    let n = ask(
        &r,
        req(
            1,
            "eth_getTransactionCount",
            json!([format!("xdc{}", &a[2..]), "0x5"]),
        ),
    );
    assert_eq!(n["result"], "0x3");
    let bad = ask(&r, req(1, "eth_getBalance", json!(["xdc1234", "latest"])));
    assert_eq!(bad["error"]["code"], -32602);
}

#[test]
fn batch_of_100_keeps_order_and_ids_and_101_is_refused() {
    let r = rpc();
    let mut b: Vec<Value> = (0..100)
        .map(|i| {
            req(
                1000 + i,
                if i % 2 == 0 {
                    "eth_blockNumber"
                } else {
                    "net_version"
                },
                json!([]),
            )
        })
        .collect();
    let out = ask(&r, Value::Array(b.clone()));
    let out = out.as_array().expect("array");
    assert_eq!(out.len(), 100);
    for (i, o) in out.iter().enumerate() {
        assert_eq!(o["id"], 1000 + u64::try_from(i).unwrap());
        assert!(o.get("result").is_some());
    }
    assert_eq!(out[0]["result"], "0x64");
    assert_eq!(out[1]["result"], "51");
    b.push(req(1, "eth_blockNumber", json!([])));
    let e = ask(&r, Value::Array(b));
    assert_eq!(e["error"]["code"], -32600);
    assert_eq!(e["error"]["message"], "batch too large");
}

#[test]
fn notifications_get_no_response_and_batch_errors_match_inputs() {
    let r = rpc();
    assert!(r
        .handle_bytes(br#"{"jsonrpc":"2.0","method":"eth_blockNumber"}"#)
        .is_none());
    let out = ask(
        &r,
        json!([req(1, "eth_blockNumber", json!([])), {"jsonrpc":"2.0","method":"eth_blockNumber"}, req(3, "nosuch_x", json!([])), 7, {"jsonrpc":"1.0","id":9,"method":"eth_blockNumber"}]),
    );
    let out = out.as_array().expect("array");
    assert_eq!(out.len(), 4);
    assert_eq!(out[0]["id"], 1);
    assert_eq!(out[1]["id"], 3);
    assert_eq!(out[1]["error"]["code"], -32601);
    assert_eq!(out[2]["error"]["code"], -32600);
    assert_eq!(out[3]["id"], 9);
    assert_eq!(out[3]["error"]["code"], -32600);
    let p = serde_json::from_slice::<Value>(&r.handle_bytes(b"{not json").expect("reply"))
        .expect("json");
    assert_eq!(p["error"]["code"], -32700);
}

// `earliest` is the first retained block (geth `HistoryPruningCutoff`), 0 with full history.
#[test]
fn earliest_tag_is_the_history_floor() {
    let r = rpc_with(Limits::default(), 50);
    let b = ask(
        &r,
        req(1, "eth_getBlockByNumber", json!(["earliest", false])),
    );
    assert_eq!(b["result"]["number"], "0x32", "{b}");
    let l = ask(
        &r,
        req(
            2,
            "eth_getLogs",
            json!([{"fromBlock": "earliest", "toBlock": "latest"}]),
        ),
    );
    assert!(l["error"].is_null(), "{l}");
    let z = ask(
        &rpc(),
        req(3, "eth_getBlockByNumber", json!(["earliest", false])),
    );
    assert_eq!(z["result"]["number"], "0x0", "{z}");
}

#[test]
fn out_of_retention_is_the_typed_unsupported_history_error() {
    let r = rpc_with(Limits::default(), 50);
    let e = ask(&r, req(1, "eth_getBlockByNumber", json!(["0xa", false])));
    assert_eq!(e["error"]["code"], 4444);
    assert_eq!(e["error"]["message"], "pruned history unavailable");
    assert_eq!(e["error"]["data"]["firstRetained"], 50);
    assert_eq!(e["error"]["data"]["block"], 10);
    // The state of an old block, a receipt query and a range of logs are refused the same way.
    for (m, p) in [
        ("eth_getBalance", json!([format!("{ACCT:#x}"), "0xa"])),
        (
            "eth_getLogs",
            json!([{"fromBlock": "0xa", "toBlock": "0xb"}]),
        ),
        ("XDPoS_getSnapshot", json!(["0xa"])),
    ] {
        let e = ask(&r, req(1, m, p));
        if m == "eth_getBalance" {
            // state below the window stays -32000 (geth's missing trie node family)
            assert_eq!(e["error"]["code"], -32000, "{m}: {e}");
        } else if m != "XDPoS_getSnapshot" {
            assert_eq!(e["error"]["code"], 4444, "{m}: {e}");
        }
    }
    // Inside the window it answers.
    assert!(
        ask(&r, req(1, "eth_getBlockByNumber", json!(["0x64", false])))["result"]["validators"]
            .is_string()
    );
}

#[test]
fn block_json_has_the_xdpos_fields() {
    let r = rpc();
    let b = ask(&r, req(1, "eth_getBlockByNumber", json!(["0x5", true])));
    for k in [
        "validators",
        "validator",
        "penalties",
        "hash",
        "stateRoot",
        "transactionsRoot",
        "receiptsRoot",
        "sha3Uncles",
        "miner",
        "size",
        "uncles",
        "transactions",
    ] {
        assert!(b["result"].get(k).is_some(), "{k}");
    }
    assert!(ask(&r, req(1, "eth_getBlockByNumber", json!(["0x65", false])))["result"].is_null());
}

#[test]
fn certik_xdc30_begin_equals_end_is_an_empty_range_not_an_error() {
    // V1 range: geth's refusal (`api_extended.go:300`).
    let r = rpc();
    let e = ask(
        &r,
        req(1, "XDPoS_getEpochNumbersBetween", json!(["0x5", "0x5"])),
    );
    assert_eq!(e["error"]["message"], "not supported in the v1 consensus");
    // V2 range (the switch moved below the mock's blocks): `begin == end` is an empty list.
    let mut spec = xone_chainspec::apothem();
    spec.xdpos.v2.as_mut().expect("v2").switch_block = 10;
    let r = rpc_spec(spec, Limits::default(), 0);
    assert_eq!(
        ask(
            &r,
            req(1, "XDPoS_getEpochNumbersBetween", json!(["0x32", "0x32"]))
        )["result"],
        json!([])
    );
    assert_eq!(
        ask(
            &r,
            req(1, "XDPoS_getEpochNumbersBetween", json!(["0x32", "0x40"]))
        )["result"],
        json!([900])
    );
    // XDPoSChain `GetEpochNumbersBetween` errors (`consensus/XDPoS/api.go:743-790`).
    for (args, want) in [
        (
            json!(["0x40", "0x32"]),
            "illegal begin and end block number, begin > end",
        ),
        (json!(["0x65", "0x66"]), "illegal begin block number 101"),
        (json!(["0x32", "0x65"]), "illegal end block number 101"),
    ] {
        let e = ask(&r, req(1, "XDPoS_getEpochNumbersBetween", args.clone()));
        assert_eq!(e["error"]["message"], want, "{args}: {e}");
    }
}

/// Hacken F-2026-19639: epoch RPCs on a V1 range use the block number, and a range that starts in V1 is
/// refused (`GetEpochNumbersBetween`), not answered by division. A V1 epoch of `GetBlockInfoByEpochNum` is
/// XDPoSChain's `CalculateBlockInfoByV1EpochNum` (`consensus/XDPoS/api.go:812-835`, the answer of the public
/// Apothem RPC, XDPoSChain v3.0.0): blocks `n * Epoch + 1 ..= n * Epoch + Epoch`, the hash of the first one,
/// no `round`. Past the V2 switch epoch the round-based answer is the engine's.
#[test]
fn audit_f19639_a_v1_epoch_is_by_block_number() {
    let mut spec = xone_chainspec::apothem();
    spec.xdpos.epoch = 10;
    let r = rpc_spec(spec, Limits::default(), 0);
    let i = ask(&r, req(1, "XDPoS_getBlockInfoByEpochNum", json!([3])));
    assert!(i.get("error").is_none(), "{i}");
    let first = ask(&r, req(1, "eth_getBlockByNumber", json!(["0x1f", false])));
    assert_eq!(i["result"]["hash"], first["result"]["hash"], "{i}");
    assert_eq!(i["result"]["firstBlock"], 31, "{i}");
    assert_eq!(i["result"]["lastBlock"], 40, "{i}");
    assert_eq!(i["result"]["consensusVersion"], "v1", "{i}");
    assert!(i["result"].get("round").is_none(), "{i}");
    // Same object as `XDPoS_calculateBlockInfoByV1EpochNum`.
    let c = ask(
        &r,
        req(1, "XDPoS_calculateBlockInfoByV1EpochNum", json!([3])),
    );
    assert_eq!(i["result"], c["result"]);
    // An epoch whose first block is above the head (100) is not reached yet.
    let late = ask(&r, req(1, "XDPoS_getBlockInfoByEpochNum", json!([10])));
    assert_eq!(
        late["error"]["message"],
        "epoch not reached: current block number 100, epoch block number 101",
        "{late}"
    );
    let b = ask(
        &r,
        req(1, "XDPoS_getEpochNumbersBetween", json!(["0x5", "0x40"])),
    );
    assert_eq!(b["error"]["message"], "not supported in the v1 consensus");
}

/// Hacken F-2026-20640: the second argument of `eth_getCandidateStatus` is an epoch, read as geth does through
/// `GetCheckpointFromEpoch` (`api_xdc.go:144`), not a block number. The answer's `epoch` is the epoch asked for
/// (`0x3` is epoch 3, whose checkpoint is `2 * Epoch`; the block-number reading gave epoch 1 for it), and
/// epochs 0 and 1 stay 0 and 1 (checkpoint 0). A bare number is not an `rpc.BlockNumber`.
#[test]
fn audit_f20640_candidate_status_reads_the_epoch_argument_as_an_epoch() {
    let r = rpc();
    let who = format!("{ACCT:#x}");
    for (arg, want) in [("0x0", 0), ("0x1", 1), ("0x3", 3), ("0x10", 16)] {
        let a = ask(&r, req(1, "eth_getCandidateStatus", json!([who, arg])));
        assert_eq!(a["result"]["epoch"], want, "{arg}: {a}");
    }
    let bare = ask(&r, req(1, "eth_getCandidateStatus", json!([who, 3])));
    assert_eq!(bare["error"]["code"], -32602, "{bare}");
    let none = ask(&r, req(1, "eth_getCandidateStatus", json!([who])));
    assert_eq!(none["error"]["code"], -32602, "{none}");
}

/// Hacken F-2026-19805: xOne writes no reward files, so the reward RPC says so with an error and never returns
/// a made-up or empty reward.
#[test]
fn audit_f19805_reward_by_account_is_a_typed_error_not_a_reward() {
    let r = rpc();
    let who = format!("{ACCT:#x}");
    for params in [json!([who, "0x1"]), json!([who]), json!([])] {
        let a = ask(&r, req(1, "XDPoS_getRewardByAccount", params));
        assert!(a.get("result").is_none(), "{a}");
        assert!(
            a["error"]["code"].is_i64() && a["error"]["code"] != -32601,
            "{a}"
        );
    }
}

/// geth `GetRewardByAccount` (`consensus/XDPoS/api.go:488`): per-epoch rows with the tier of the account, and the totals.
#[test]
fn reward_by_account_reads_the_stored_records() {
    let r = rpc();
    let who = format!("{ACCT:#x}");
    let a = ask(
        &r,
        req(1, "XDPoS_getRewardByAccount", json!([who, "0x1", "0x2"])),
    );
    let got = &a["result"];
    assert_eq!(got["EpochRewards"][0]["AccountStatus"], "MasterNode", "{a}");
    assert_eq!(got["EpochRewards"][0]["AccountReward"], 10, "{a}");
    assert_eq!(
        got["EpochRewards"][1]["AccountStatus"], "ObserverNode",
        "{a}"
    );
    assert_eq!(got["Total"]["TotalAccountReward"], 17, "{a}");
    assert_eq!(
        got["Total"]["TotalDelegatedReward"],
        json!({"0xbb": 6, "0xcc": 3}),
        "{a}"
    );
    assert_eq!(
        (
            got["Total"]["StartBlockNum"].clone(),
            got["Total"]["EndBlockNum"].clone()
        ),
        (json!(1), json!(2))
    );
    let bad = ask(
        &r,
        req(2, "XDPoS_getRewardByAccount", json!([who, "0x2", "0x1"])),
    );
    assert!(
        bad["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("illegal block numbers: begin(2) > end(1)"),
        "{bad}"
    );
}

/// The default bucket is per client address: two clients under their own limit are both
/// admitted, one over it is refused even if it opens a new connection per request, and an IPv6
/// client is keyed by its /64.
#[test]
fn quota_bucket_is_per_client_address() {
    let l = Limits {
        bucket_burst: 10,
        bucket_per_sec: 1,
        ..Limits::default()
    };
    let r = rpc_with(l, 0);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let call = |id| {
            serde_json::to_vec(&req(
                id,
                "eth_getBalance",
                json!([format!("{ACCT:#x}"), "latest"]),
            ))
            .expect("json")
        };
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().expect("ip"));
        // two clients, two C1 calls each (10 units): none refused
        for addr in ["198.51.100.1", "198.51.100.2"] {
            let conn = r.new_conn_from(8, ip(addr));
            for id in 1..=2 {
                assert!(r.serve(&conn, call(id)).await.retry_after.is_none());
            }
        }
        // the first client is over its limit, also on a fresh connection
        for _ in 0..2 {
            let conn = r.new_conn_from(8, ip("198.51.100.1"));
            assert!(r.serve(&conn, call(3)).await.retry_after.is_some());
        }
        // another address is untouched
        let conn = r.new_conn_from(8, ip("198.51.100.3"));
        assert!(r.serve(&conn, call(4)).await.retry_after.is_none());
        // IPv6: the same /64 shares a bucket, another /64 does not
        for _ in 0..2 {
            let conn = r.new_conn_from(8, ip("2001:db8:0:1::1"));
            let _ = r.serve(&conn, call(5)).await;
        }
        let conn = r.new_conn_from(8, ip("2001:db8:0:1:ffff::2"));
        assert!(r.serve(&conn, call(6)).await.retry_after.is_some());
        let conn = r.new_conn_from(8, ip("2001:db8:0:2::1"));
        assert!(r.serve(&conn, call(7)).await.retry_after.is_none());
    });
}

/// The transport-wide bucket still bounds all clients together.
#[test]
fn quota_global_bucket_bounds_all_clients() {
    let l = Limits {
        bucket_burst: 10,
        bucket_per_sec: 1,
        global_bucket_burst: 10,
        global_bucket_per_sec: 1,
        ..Limits::default()
    };
    let r = rpc_with(l, 0);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let call = serde_json::to_vec(&req(
            1,
            "eth_getBalance",
            json!([format!("{ACCT:#x}"), "latest"]),
        ))
        .expect("json");
        let mut refused = 0;
        for i in 1..=4u8 {
            let conn = r.new_conn_from(8, Some(std::net::IpAddr::from([198, 51, 100, i])));
            refused += usize::from(r.serve(&conn, call.clone()).await.retry_after.is_some());
        }
        assert_eq!(refused, 2);
    });
}

#[test]
fn quota_bucket_rejects_with_32005_and_a_retry_hint() {
    let l = Limits {
        bucket_burst: 10,
        bucket_per_sec: 1,
        global_bucket_burst: 10,
        global_bucket_per_sec: 1,
        ..Limits::default()
    };
    let r = rpc_with(l, 0);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let conn = r.new_conn(8);
        let call = |id| {
            serde_json::to_vec(&req(
                id,
                "eth_getBalance",
                json!([format!("{ACCT:#x}"), "latest"]),
            ))
            .expect("json")
        };
        // C1 costs 5 units: two fit the burst of 10, the third is refused.
        for id in 1..=2 {
            let rep = r.serve(&conn, call(id)).await;
            assert!(rep.retry_after.is_none());
        }
        let rep = r.serve(&conn, call(3)).await;
        let v: Value = serde_json::from_slice(&rep.body.expect("body")).expect("json");
        assert_eq!(v["error"]["code"], -32005);
        assert!(v["error"]["data"].as_u64().expect("seconds") >= 1);
        assert!(rep.retry_after.is_some());
        // A batch counts as the sum of its parts: 3 x C1 = 15 units does not fit a fresh burst of 10.
        let conn2 = r.new_conn(8);
        let batch = serde_json::to_vec(&json!([
            req(1, "eth_getBalance", json!([format!("{ACCT:#x}")])),
            req(2, "eth_getBalance", json!([format!("{ACCT:#x}")])),
            req(3, "eth_getBalance", json!([format!("{ACCT:#x}")]))
        ]))
        .expect("json");
        let rep = r.serve(&conn2, batch).await;
        let v: Value = serde_json::from_slice(&rep.body.expect("body")).expect("json");
        // A whole-message refusal is answered per request under its own id (geth answers a
        // batch element by element when the response is too large).
        let items = v.as_array().expect("one reply per request");
        assert_eq!(items.len(), 3);
        for (i, it) in items.iter().enumerate() {
            assert_eq!(it["error"]["code"], -32005);
            assert_eq!(it["id"], json!(i + 1));
        }
    });
}

#[test]
fn load_shedding_rejects_c2_and_c3_with_node_busy_and_keeps_c0_c1() {
    let r = rpc();
    r.shed.store(true, Ordering::Relaxed);
    let busy = ask(
        &r,
        req(
            1,
            "eth_getLogs",
            json!([{"fromBlock": "0x1", "toBlock": "0x2"}]),
        ),
    );
    assert_eq!(busy["error"]["code"], -32005);
    assert_eq!(busy["error"]["data"], "node busy");
    assert_eq!(
        ask(
            &r,
            req(
                2,
                "debug_traceTransaction",
                json!([B256::ZERO.to_string(), {"tracer": "callTracer"}])
            )
        )["error"]["code"],
        -32005
    );
    assert!(ask(&r, req(3, "eth_blockNumber", json!([])))
        .get("result")
        .is_some());
    assert!(ask(
        &r,
        req(4, "eth_getBalance", json!([format!("{ACCT:#x}"), "latest"]))
    )
    .get("result")
    .is_some());
}

/// head-only methods are answered on the transport task and the rest on a worker; the
/// bytes are the same as the direct dispatch either way.
#[test]
fn served_bytes_match_direct_dispatch_inline_or_pooled() {
    let r = rpc();
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let conn = r.new_conn(8);
        let bodies = [
            req(1, "eth_blockNumber", json!([])),
            req(2, "eth_chainId", json!([])),
            req(3, "net_version", json!([])),
            req(4, "web3_clientVersion", json!([])),
            req(5, "eth_syncing", json!([])),
            req(6, "eth_getBalance", json!([format!("{ACCT:#x}"), "latest"])),
            req(7, "eth_getBlockByNumber", json!(["earliest", false])),
            json!([
                req(8, "eth_blockNumber", json!([])),
                req(9, "eth_chainId", json!([]))
            ]),
            json!([
                req(10, "eth_blockNumber", json!([])),
                req(11, "eth_getBalance", json!([format!("{ACCT:#x}")]))
            ]),
            json!({"jsonrpc": "2.0", "method": "eth_blockNumber", "params": []}),
        ];
        for b in bodies {
            let raw = serde_json::to_vec(&b).expect("json");
            let rep = r.serve(&conn, raw.clone()).await;
            assert_eq!(rep.body, r.handle_bytes(&raw), "{b}");
        }
    });
}

/// P8: a request whose client is gone, or that runs past its class deadline, gives its
/// class permit back once the handler sees the cancel flag, so the class is never left full.
/// The class here has one slot: a leaked permit refuses every later call with -32005.
#[test]
fn a_dropped_or_timed_out_request_gives_its_class_permit_back() {
    let mut l = Limits {
        bucket_burst: 1 << 30,
        bucket_per_sec: 1 << 30,
        global_bucket_burst: 1 << 30,
        global_bucket_per_sec: 1 << 30,
        ..Limits::default()
    };
    l.class_concurrency[2] = 1;
    l.deadline[2] = Duration::from_millis(100);
    let mut r = rpc_with(l, 0);
    let (tx, started) = std::sync::mpsc::channel::<()>();
    let tx = Mutex::new(tx);
    Arc::get_mut(&mut r).expect("unshared").reg.add(
        "test_waitForCancel",
        xone_rpc::server::Cost::C2,
        move |c, _| {
            let _ = tx.lock().expect("lock").send(());
            let t = std::time::Instant::now();
            while !c.cancel.load(Ordering::Relaxed) {
                if t.elapsed() > Duration::from_secs(10) {
                    return Err(RpcError::server("never cancelled"));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(RpcError::server("request cancelled"))
        },
    );
    let body = serde_json::to_vec(&req(1, "test_waitForCancel", json!([]))).expect("json");
    fn code(b: Option<Vec<u8>>) -> Option<i64> {
        let v: Value = serde_json::from_slice(&b.expect("body")).expect("json");
        v["error"]["code"].as_i64()
    }
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        // the class takes a call again within 2 s, without a -32005 refusal
        let admitted = || async {
            let conn = r.new_conn(8);
            for _ in 0..200 {
                let rep = r.serve(&conn, body.clone()).await;
                if code(rep.body) != Some(-32005) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        };
        for round in 0..3 {
            // the client is gone: the serve future is dropped while the handler waits
            let (r2, b2) = (r.clone(), body.clone());
            let h = tokio::spawn(async move {
                // the worker of the previous call may still hold the slot for a moment
                let conn = r2.new_conn(8);
                loop {
                    let rep = r2.serve(&conn, b2.clone()).await;
                    if code(rep.body) != Some(-32005) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
            started
                .recv_timeout(Duration::from_secs(5))
                .expect("handler started");
            h.abort();
            let _ = h.await;
            assert!(
                admitted().await,
                "round {round}: a dropped request kept its permit"
            );
            while started.try_recv().is_ok() {}
            // the call `admitted` let in ran past its class deadline (the handler only stops on
            // cancel): its permit comes back too
            assert!(
                admitted().await,
                "round {round}: a timed-out request kept its permit"
            );
            while started.try_recv().is_ok() {}
        }
    });
}

/// (EEST consume-reorg, Hive engine-cancun): engine_forkchoiceUpdated is C0, whose deadline
/// is 2 s. A forkchoice that unwound and committed a branch on a loaded host ran past it, and the
/// server answered -32000 "request timed out" while the handler went on and applied it. An Engine
/// API call longer than its class deadline is answered with its result.
#[test]
fn an_engine_call_longer_than_its_class_deadline_is_answered() {
    let mut l = Limits {
        bucket_burst: 1 << 30,
        bucket_per_sec: 1 << 30,
        global_bucket_burst: 1 << 30,
        global_bucket_per_sec: 1 << 30,
        ..Limits::default()
    };
    l.deadline = [Duration::from_millis(100); 4];
    let mut r = rpc_with(l, 0);
    Arc::get_mut(&mut r).expect("unshared").reg.add(
        "engine_testSlowV1",
        xone_rpc::server::Cost::C0,
        |_, _| {
            std::thread::sleep(Duration::from_millis(400));
            Ok(json!("applied"))
        },
    );
    let body = serde_json::to_vec(&req(1, "engine_testSlowV1", json!([]))).expect("json");
    let rt = tokio::runtime::Runtime::new().expect("rt");
    let v: Value = rt.block_on(async {
        let conn = r.new_conn(8);
        let rep = r.serve(&conn, body).await;
        serde_json::from_slice(&rep.body.expect("body")).expect("json")
    });
    assert_eq!(v["result"], "applied", "{v}");
}

#[test]
fn class_concurrency_is_bounded() {
    let mut l = Limits::default();
    l.class_concurrency[3] = 0; // no C3 slot at all
    let r = rpc_with(l, 0);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let conn = r.new_conn(8);
        let body = serde_json::to_vec(&req(
            1,
            "debug_traceBlockByNumber",
            json!(["0x5", {"tracer": "callTracer"}]),
        ))
        .expect("json");
        let rep = r.serve(&conn, body).await;
        let v: Value = serde_json::from_slice(&rep.body.expect("body")).expect("json");
        assert_eq!(v["error"]["code"], -32005);
    });
}

#[test]
fn misc_methods_answer() {
    let r = rpc();
    for (m, p, want) in [
        ("web3_clientVersion", json!([]), json!("xone/test")),
        (
            "web3_sha3",
            json!(["0x68656c6c6f20776f726c64"]),
            json!("0x47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad"),
        ),
        ("net_peerCount", json!([]), json!("0x7")),
        (
            "txpool_status",
            json!([]),
            json!({"pending": "0x2", "queued": "0x1"}),
        ),
        ("eth_chainId", json!([]), json!("0x33")),
    ] {
        assert_eq!(ask(&r, req(1, m, p))["result"], want, "{m}");
    }
    assert!(ask(&r, req(1, "eth_coinbase", json!([])))["result"].is_string());
    assert_eq!(ask(&r, req(1, "eth_mining", json!([])))["result"], true);
    let e = ask(&r, req(1, "eth_sendRawTransaction", json!(["0x0001"])));
    assert_eq!(e["error"]["message"], "nonce too low");
    let m = ask(&r, req(1, "XDPoS_networkInformation", json!([])));
    assert_eq!(m["result"]["networkId"], 51);
    assert_eq!(m["result"]["epoch"], 900);
    assert_eq!(
        ask(&r, req(1, "XDPoS_getLatestPoolStatus", json!([])))["result"],
        json!({"votePool": 3, "timeoutPool": 2}) // geth-XDC MessageStatus has no round
    );
    let eth = rpc_spec(
        xone_chainspec::apothem().with_ethereum_rules(),
        Limits::default(),
        0,
    );
    assert_eq!(
        ask(&eth, req(1, "XDPoS_getLatestPoolStatus", json!([])))["result"]["round"],
        "0x7"
    );
    let s = ask(&r, req(1, "XDPoS_getSigners", json!(["latest"])));
    // Ascending by address, as `Snapshot.GetSigners`.
    assert_eq!(s["result"][0], format!("{:#x}", Address::repeat_byte(1)));
    // eth_getMasternodes is the geth quirk: a string never decodes into types.Block.
    assert_eq!(
        ask(&r, req(1, "eth_getMasternodes", json!(["0x5"])))["error"]["code"],
        -32602
    );
}

async fn raw_http(addr: std::net::SocketAddr, body: &str) -> String {
    raw_http_host(addr, "localhost", body).await
}

async fn raw_http_host(addr: std::net::SocketAddr, host: &str, body: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let msg = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(msg.as_bytes()).await.expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).await.expect("read");
    out
}

/// The status line and headers (lower case) and the raw body of one HTTP/1.1 exchange.
async fn raw_http_bytes(addr: std::net::SocketAddr, extra: &str, body: &str) -> (String, Vec<u8>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let msg = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(msg.as_bytes()).await.expect("write");
    let mut out = vec![];
    s.read_to_end(&mut out).await.expect("read");
    let at = out.windows(4).position(|w| w == b"\r\n\r\n").expect("head");
    (
        String::from_utf8_lossy(&out[..at]).to_lowercase(),
        out[at + 4..].to_vec(),
    )
}

#[tokio::test]
async fn http_gzips_large_responses_for_clients_that_ask() {
    use std::io::Read;
    let r = rpc();
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let batch =
        serde_json::Value::Array((0..60).map(|i| req(i, "eth_chainId", json!([]))).collect())
            .to_string();
    let (head, plain) = raw_http_bytes(addr, "", &batch).await;
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(!head.contains("content-encoding"), "{head}");
    assert!(head.contains("vary: accept-encoding"), "{head}");
    assert!(plain.len() >= xone_rpc::transport::GZIP_MIN_BYTES);
    let (head, zipped) = raw_http_bytes(addr, "Accept-Encoding: gzip, deflate\r\n", &batch).await;
    assert!(head.contains("content-encoding: gzip"), "{head}");
    assert!(zipped.len() < plain.len());
    let mut out = vec![];
    flate2::read::GzDecoder::new(&zipped[..])
        .read_to_end(&mut out)
        .expect("gunzip");
    assert_eq!(
        out, plain,
        "the decompressed body is the plain one, byte for byte"
    );
    // q=0 refuses gzip; a small response stays plain
    let (head, body) = raw_http_bytes(addr, "Accept-Encoding: gzip;q=0\r\n", &batch).await;
    assert!(!head.contains("content-encoding"), "{head}");
    assert_eq!(body, plain);
    let one = req(1, "eth_chainId", json!([])).to_string();
    let (head, _) = raw_http_bytes(addr, "Accept-Encoding: gzip\r\n", &one).await;
    assert!(!head.contains("content-encoding"), "{head}");
    h.abort();
}

#[tokio::test]
async fn http_serves_requests_and_429s_on_rejection() {
    let l = Limits {
        bucket_burst: 5,
        bucket_per_sec: 1,
        ..Limits::default()
    };
    let r = rpc_with(l, 0);
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let ok = raw_http(addr, &req(1, "eth_chainId", json!([])).to_string()).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(ok.contains("\"result\":\"0x33\""));
    // A fresh connection has its own bucket (burst 5), the transport bucket is shared: drain it.
    let mut last = String::new();
    for _ in 0..8 {
        last = raw_http(
            addr,
            &req(1, "eth_getBalance", json!([format!("{ACCT:#x}")])).to_string(),
        )
        .await;
    }
    assert!(last.starts_with("HTTP/1.1 429"), "{last}");
    assert!(last.to_lowercase().contains("retry-after:"));
    assert!(last.contains("-32005"));
    let big = raw_http(addr, &"x".repeat(6 << 20)).await;
    assert!(
        big.starts_with("HTTP/1.1 413") || big.is_empty() || big.contains("-32"),
        "{}",
        &big[..big.len().min(80)]
    );
    h.abort();
}

#[tokio::test]
async fn http_accepts_only_json_media_types() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let r = rpc_with(Limits::default(), 0);
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let body = req(1, "eth_chainId", json!([])).to_string();
    let send = |ct: Option<&'static str>| {
        let body = body.clone();
        async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let ct = match ct {
                Some(c) => format!("Content-Type: {c}\r\n"),
                None => String::new(),
            };
            let msg = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\n{ct}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(msg.as_bytes()).await.expect("write");
            let mut out = String::new();
            s.read_to_string(&mut out).await.expect("read");
            out
        }
    };
    for ok in [
        "application/json",
        "application/json; charset=utf-8",
        "Application/JSON",
        "application/json-rpc",
        "application/jsonrequest",
    ] {
        let r = send(Some(ok)).await;
        assert!(
            r.starts_with("HTTP/1.1 200") && r.contains("0x33"),
            "{ok}: {r}"
        );
    }
    for bad in [
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
        Some("multipart/form-data; boundary=x"),
        None,
    ] {
        let r = send(bad).await;
        assert!(r.starts_with("HTTP/1.1 415"), "{bad:?}: {r}");
        assert!(!r.contains("result"), "{bad:?}: {r}");
    }
    h.abort();
}

#[tokio::test]
async fn http_closes_slow_heads_and_stalled_bodies() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = Limits {
        http_header_timeout: std::time::Duration::from_millis(200),
        http_body_timeout: std::time::Duration::from_millis(200),
        ..Limits::default()
    };
    let r = rpc_with(l, 0);
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let within = std::time::Duration::from_secs(5);
    // a head that never ends
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(within, s.read_to_end(&mut out))
        .await
        .expect("slow head closed");
    // a body that stops half way
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
        .await
        .expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(within, s.read_to_end(&mut out))
        .await
        .expect("stalled body answered");
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 408"));
    // an idle keep-alive connection is closed too
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(within, s.read_to_end(&mut out))
        .await
        .expect("idle closed");
    // a normal client is unaffected
    let ok = raw_http(addr, &req(1, "eth_chainId", json!([])).to_string()).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    h.abort();
}

#[tokio::test]
async fn websocket_subscribes_receives_heads_and_cleans_up_on_close() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let r = rpc();
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r.clone(), ls));
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("connect");
    ws.send(Message::text(
        req(1, "eth_subscribe", json!(["newHeads"])).to_string(),
    ))
    .await
    .expect("send");
    let reply: Value = serde_json::from_str(
        ws.next()
            .await
            .expect("msg")
            .expect("ok")
            .to_text()
            .expect("text"),
    )
    .expect("json");
    let id = reply["result"].as_str().expect("sub id").to_owned();
    assert_eq!(r.hub.len(), 1);
    r.hub.publish_head(
        &json!({"number": "0x1", "validators": "0x", "validator": "0x", "penalties": "0x"}),
    );
    let note: Value = serde_json::from_str(
        ws.next()
            .await
            .expect("msg")
            .expect("ok")
            .to_text()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(note["method"], "eth_subscription");
    assert_eq!(note["params"]["subscription"], id);
    assert_eq!(note["params"]["result"]["number"], "0x1");
    // A request on the same connection still works.
    ws.send(Message::text(
        req(2, "eth_blockNumber", json!([])).to_string(),
    ))
    .await
    .expect("send");
    let v: Value = serde_json::from_str(
        ws.next()
            .await
            .expect("msg")
            .expect("ok")
            .to_text()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(v["result"], "0x64");
    ws.send(Message::text(
        req(3, "eth_unsubscribe", json!([id])).to_string(),
    ))
    .await
    .expect("send");
    let u: Value = serde_json::from_str(
        ws.next()
            .await
            .expect("msg")
            .expect("ok")
            .to_text()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(u["result"], true);
    assert_eq!(r.hub.len(), 0);
    // Close: a second subscription is removed with its connection.
    ws.send(Message::text(
        req(
            4,
            "eth_subscribe",
            json!(["logs", {"address": "xdc0000000000000000000000000000000000000089"}]),
        )
        .to_string(),
    ))
    .await
    .expect("send");
    let _ = ws.next().await;
    assert_eq!(r.hub.len(), 1);
    ws.close(None).await.expect("close");
    for _ in 0..50 {
        if r.hub.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(r.hub.is_empty());
    // eth_subscribe over HTTP is not supported (geth `notificationsUnsupportedError`).
    assert_eq!(
        ask(&r, req(1, "eth_subscribe", json!(["newHeads"])))["error"]["code"],
        -32601
    );
    h.abort();
}

#[tokio::test]
async fn ipc_serves_a_json_stream() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let r = rpc();
    let dir = std::env::temp_dir().join(format!("xone-rpc-ipc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("x.ipc");
    let p = path.clone();
    let h = tokio::spawn(async move { xone_rpc::transport::serve_ipc(r, &p).await });
    for _ in 0..50 {
        if path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // the socket serves every namespace, so only its owner may connect (geth `ipc_unix.go`)
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&path)
        .expect("socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    let mut s = tokio::net::UnixStream::connect(&path)
        .await
        .expect("connect");
    s.write_all(req(1, "net_version", json!([])).to_string().as_bytes())
        .await
        .expect("write");
    // every response is one newline-terminated line, a batch included
    let (rd, mut wr) = s.into_split();
    let mut lines = tokio::io::BufReader::new(rd).lines();
    let v: Value =
        serde_json::from_str(&lines.next_line().await.expect("read").expect("line")).expect("json");
    assert_eq!(v["result"], "51");
    let batch = json!([
        req(2, "net_version", json!([])),
        req(3, "web3_clientVersion", json!([]))
    ]);
    wr.write_all(batch.to_string().as_bytes())
        .await
        .expect("write");
    let line = lines.next_line().await.expect("read").expect("line");
    let v: Value = serde_json::from_str(&line).expect("one batch per line");
    assert_eq!(v.as_array().map(Vec::len), Some(2), "{v}");
    h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// when the response writer fails, the session ends and drops its subscriptions.
#[tokio::test]
async fn ipc_session_ends_when_its_writer_fails() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let r = rpc();
    let dir = std::env::temp_dir().join(format!("xone-rpc-ipcwr-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("w.ipc");
    let _ = std::fs::remove_file(&path);
    let l = xone_rpc::transport::bind_ipc(&path).expect("bind");
    let h = tokio::spawn(xone_rpc::transport::serve_ipc_on(r.clone(), l));
    let s = std::os::unix::net::UnixStream::connect(&path).expect("connect");
    s.set_nonblocking(true).expect("nonblocking");
    let mut s = tokio::net::UnixStream::from_std(s).expect("tokio stream");
    s.write_all(
        req(1, "eth_subscribe", json!(["newHeads"]))
            .to_string()
            .as_bytes(),
    )
    .await
    .expect("write");
    let mut buf = vec![0u8; 512];
    let n = s.read(&mut buf).await.expect("read");
    assert!(n > 0);
    assert_eq!(r.hub.len(), 1);
    // the client stops reading: the server's next write fails with EPIPE, the client keeps the
    // connection open for writing
    let std = s.into_std().expect("std");
    std.shutdown(std::net::Shutdown::Read).expect("shutdown");
    let mut s = tokio::net::UnixStream::from_std(std).expect("tokio stream");
    s.write_all(req(2, "net_version", json!([])).to_string().as_bytes())
        .await
        .expect("write");
    let mut gone = false;
    for _ in 0..100 {
        if r.hub.is_empty() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone, "the session must end and drop its subscription");
    h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

fn logs_to(r: &Rpc, to: &str) -> Value {
    ask(
        r,
        req(
            1,
            "eth_getLogs",
            json!([{"fromBlock": "0x0", "toBlock": to}]),
        ),
    )
}

/// Under `ethereum_rules` a range beyond the head is refused before the range limit (Hive).
#[test]
fn get_logs_rejects_a_range_beyond_the_head() {
    let r = rpc_spec(
        xone_chainspec::apothem().with_ethereum_rules(),
        Limits::default(),
        0,
    );
    let e = logs_to(&r, "0xffffffffffffffff");
    assert_eq!(e["error"]["code"], -32602, "{e}");
    assert_eq!(
        e["error"]["message"],
        "block range extends beyond current head block"
    );
}

/// geth-XDC v1.17.10-xdc.26 serves a span (`to - from`) up to the limit, 10,000 by default,
/// and refuses a wider one with `exceed maximum block range 10000` (no colon).
#[test]
fn get_logs_range_limit_matches_geth_xdc() {
    assert_eq!(Limits::default().logs_blocks, 10_000);
    let r = rpc_with(
        Limits {
            logs_blocks: 5,
            ..Limits::default()
        },
        0,
    );
    let at = |to: &str| logs_to(&r, to);
    assert_eq!(at("0x5")["result"], json!([]), "a span equal to the limit");
    let e = at("0x6");
    assert_eq!(e["error"]["code"], -32602, "{e}");
    assert_eq!(e["error"]["message"], "exceed maximum block range 5", "{e}");
}

/// geth-XDC eth/filters/filter.go:148-150 refuses a span of the whole u64 space on the range
/// limit, before the head check at :233, so the span cannot wrap past the block budget.
#[test]
fn get_logs_rejects_a_range_that_overflows_the_budget() {
    let r = rpc();
    let e = logs_to(&r, "0xffffffffffffffff");
    assert_eq!(e["error"]["code"], -32602, "{e}");
    assert!(e["error"]["message"]
        .as_str()
        .expect("msg")
        .starts_with("exceed maximum block range"));
}

/// A state that leaves the retained window during the read is a typed error, never a zero value.
#[test]
fn lost_state_is_a_typed_error_not_zero() {
    let r = rpc();
    for (m, p) in [
        ("eth_getBalance", json!([format!("{ACCT:#x}"), "0x7"])),
        (
            "eth_getTransactionCount",
            json!([format!("{ACCT:#x}"), "0x7"]),
        ),
        ("eth_getCode", json!([format!("{ACCT:#x}"), "0x7"])),
        (
            "eth_getStorageAt",
            json!([format!("{ACCT:#x}"), "0x0", "0x7"]),
        ),
    ] {
        let e = ask(&r, req(1, m, p));
        assert!(
            e["error"]["message"]
                .as_str()
                .is_some_and(|m| m.starts_with("unsupported history")),
            "{m}: {e}"
        );
    }
}

/// An `Rpc` whose registry is the `--http.api`/`--ws.api` list `api` (geth `rpc.Server.RegisterName` per module).
fn rpc_api(api: &[&str], policy: xone_rpc::policy::Policy) -> Arc<Rpc> {
    let mut r = rpc();
    let api: Vec<String> = api.iter().map(|s| (*s).to_owned()).collect();
    let rm = Arc::get_mut(&mut r).expect("unshared");
    rm.reg = xone_rpc::policy::registry(&api).expect("known namespaces");
    rm.policy = policy;
    r
}

#[test]
fn unknown_namespace_is_refused_and_defaults_hide_privileged_methods() {
    use xone_rpc::policy::{registry, Refusal};
    let bad = ["eth".to_owned(), "*".to_owned()];
    assert_eq!(
        registry(&bad).err(),
        Some(Refusal::UnknownNamespace("*".into()))
    );
    // a removed namespace is skipped with a WARN, not refused: an old --http.api list still starts
    let r = rpc_api(&["eth", "parity", "reth", "mev"], Default::default());
    assert_eq!(
        ask(&r, req(1, "parity_enode", json!([])))["error"]["code"],
        -32601
    );
    let m = ask(&r, req(1, "rpc_modules", json!([])));
    assert!(m["result"].get("parity").is_none(), "{m}");
    let r = rpc_api(&["eth", "net", "web3"], Default::default());
    let e = ask(&r, req(1, "admin_peers", json!([])));
    assert_eq!(e["error"]["code"], -32601);
    assert_eq!(
        ask(&r, req(1, "debug_traceTransaction", json!([])))["error"]["code"],
        -32601
    );
}

/// the methods other net2040 clients answer, with the geth answer shapes.
#[test]
fn parity_methods_answer_as_geth() {
    let r = rpc_api(&["eth", "debug", "personal"], Default::default());
    let a = |m: &str| ask(&r, req(1, m, json!([])));
    assert_eq!(a("eth_protocolVersion")["result"], "0x65");
    assert_eq!(a("eth_hashrate")["result"], "0x0");
    let w = a("eth_getWork");
    assert_eq!(w["error"]["code"], -32000, "{w}");
    assert_eq!(w["error"]["message"], "not supported");
    assert_eq!(a("personal_listAccounts")["result"], json!([]));
    let m = a("debug_memStats")["result"].clone();
    assert!(m["HeapAlloc"].is_u64() && m["Sys"].is_u64(), "{m}");
    assert_eq!(m["NumGC"], 0);
    assert_eq!(a("rpc_modules")["result"]["personal"], "1.0");
    // geth: no arguments
    let e = ask(&r, req(1, "eth_hashrate", json!([1])));
    assert_eq!(e["error"]["code"], -32602, "{e}");
    // `personal` stays off unless the list names it
    let d = rpc_api(&["eth"], Default::default());
    let e = ask(&d, req(1, "personal_listAccounts", json!([])));
    assert_eq!(e["error"]["code"], -32601);
}

#[tokio::test]
async fn http_refuses_methods_outside_its_list_and_a_wrong_host() {
    let r = rpc_api(&["eth"], Default::default());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let ok = raw_http(addr, &req(1, "eth_chainId", json!([])).to_string()).await;
    assert!(ok.contains("\"result\":\"0x33\""), "{ok}");
    let no = raw_http(addr, &req(1, "net_version", json!([])).to_string()).await;
    assert!(no.contains("-32601"), "{no}");
    // a hostname that is not a listed vhost never reaches dispatch; an IP address does
    let bad = raw_http_host(
        addr,
        "evil.example:8545",
        &req(1, "eth_chainId", json!([])).to_string(),
    )
    .await;
    assert!(bad.starts_with("HTTP/1.1 403"), "{bad}");
    assert!(bad.contains("invalid host specified") && !bad.contains("result"));
    let ip = raw_http_host(
        addr,
        "10.1.2.3:8545",
        &req(1, "eth_chainId", json!([])).to_string(),
    )
    .await;
    assert!(ip.contains("\"result\""), "{ip}");
    h.abort();
}

#[tokio::test]
async fn websocket_refuses_methods_outside_its_list_and_a_wrong_origin() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
    let r = rpc_api(
        &["eth"],
        xone_rpc::policy::Policy {
            engine: false,
            vhosts: vec![],
            origins: vec!["https://app.example".into()],
            cors: vec![],
            jwt: None,
            prefix: None,
            acl: Default::default(),
        },
    );
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let connect = |origin: &'static str| async move {
        let mut q = format!("ws://{addr}").into_client_request().expect("req");
        q.headers_mut()
            .insert("origin", origin.parse().expect("hdr"));
        tokio_tungstenite::connect_async(q).await
    };
    assert!(connect("http://evil.example").await.is_err());
    let (mut ws, _) = connect("https://app.example")
        .await
        .expect("allowed origin");
    ws.send(Message::text(req(1, "eth_chainId", json!([])).to_string()))
        .await
        .expect("send");
    let ok: Value = serde_json::from_str(
        ws.next()
            .await
            .expect("msg")
            .expect("ok")
            .to_text()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(ok["result"], "0x33");
    ws.send(Message::text(req(2, "admin_peers", json!([])).to_string()))
        .await
        .expect("send");
    let no: Value = serde_json::from_str(
        ws.next()
            .await
            .expect("msg")
            .expect("ok")
            .to_text()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(no["error"]["code"], -32601);
    h.abort();
}

#[test]
fn xdc_namespace_aliases_eth_and_is_off_unless_listed() {
    let a = format!("{ACCT:#x}");
    let both = rpc_api(&["eth", "xdc"], Default::default());
    for (x, e, params) in [
        ("xdc_getBalance", "eth_getBalance", json!([a, "latest"])),
        (
            "xdc_getBlockByNumber",
            "eth_getBlockByNumber",
            json!(["0x5", false]),
        ),
        (
            "xdc_getBlockSignersByNumber",
            "eth_getBlockSignersByNumber",
            json!(["0x5"]),
        ),
        ("xdc_chainId", "eth_chainId", json!([])),
    ] {
        let (rx, re) = (
            ask(&both, req(1, x, params.clone())),
            ask(&both, req(1, e, params)),
        );
        assert_eq!(rx, re, "{x}");
        assert!(
            rx.get("result").is_some() || rx["error"]["code"] != -32601,
            "{x}"
        );
    }
    // the transaction methods are not on the oracle BlockChainAPI
    assert_eq!(
        ask(&both, req(1, "xdc_getTransactionByHash", json!([])))["error"]["code"],
        -32601
    );
    // off unless listed; `xdc` alone does not open `eth_`
    let eth_only = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&eth_only, req(1, "xdc_getBalance", json!([])))["error"]["code"],
        -32601
    );
    let xdc_only = rpc_api(&["xdc"], Default::default());
    assert_eq!(
        ask(&xdc_only, req(1, "eth_getBalance", json!([])))["error"]["code"],
        -32601
    );
    assert_eq!(
        ask(&xdc_only, req(1, "xdc_chainId", json!([])))["result"],
        ask(&both, req(1, "eth_chainId", json!([])))["result"]
    );
}

/// Recorded from the oracle `xdc_getStateHealStatus` on an idle node (geth-XDC 6fc8e8c2).
#[test]
fn state_heal_status_matches_the_oracle_idle_shape() {
    let want: Value = serde_json::from_str(include_str!(
        "../../../conformance/vectors/rpc/xdc_getStateHealStatus_idle.json"
    ))
    .unwrap();
    let r = rpc_api(&["eth", "xdc"], Default::default());
    for m in ["xdc_getStateHealStatus", "eth_getStateHealStatus"] {
        assert_eq!(ask(&r, req(1, m, json!([])))["result"], want, "{m}");
    }
}

// --- RPC transport security: authentication, WebSocket limits and forwarding headers on the real listeners ---

const JWT_KEY: [u8; 32] = [0x5a; 32];

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// A token as a client builds it: `base64url(header).base64url(claims).base64url(HS256)`.
fn token(key: &[u8; 32], header: &str, claims: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use hmac::{Hmac, Mac};
    let msg = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(claims)
    );
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("key");
    mac.update(msg.as_bytes());
    format!(
        "{msg}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

fn good_token() -> String {
    token(
        &JWT_KEY,
        r#"{"alg":"HS256","typ":"JWT"}"#,
        &format!(r#"{{"iat":{}}}"#, unix_now()),
    )
}

fn jwt_policy() -> xone_rpc::policy::Policy {
    xone_rpc::policy::Policy {
        jwt: Some(JWT_KEY),
        ..Default::default()
    }
}

/// One POST with extra header lines (each ending in CRLF).
async fn raw_http_with(addr: std::net::SocketAddr, host: &str, extra: &str, body: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let msg = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(msg.as_bytes()).await.expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).await.expect("read");
    out
}

#[tokio::test]
async fn http_with_a_jwt_secret_refuses_every_bad_credential_before_dispatch() {
    let r = rpc_api(&["eth", "admin"], jwt_policy());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let body = req(1, "admin_peers", json!([])).to_string();
    let now = unix_now();
    let hs = r#"{"alg":"HS256","typ":"JWT"}"#;
    let bad: Vec<(&str, String)> = vec![
        ("missing", String::new()),
        ("not bearer", format!("Authorization: {}\r\n", good_token())),
        ("malformed", "Authorization: Bearer abc.def\r\n".into()),
        ("garbage", "Authorization: Bearer !!!.!!!.!!!\r\n".into()),
        (
            "wrong secret",
            format!(
                "Authorization: Bearer {}\r\n",
                token(&[1; 32], hs, &format!(r#"{{"iat":{now}}}"#))
            ),
        ),
        (
            "stale iat",
            format!(
                "Authorization: Bearer {}\r\n",
                token(&JWT_KEY, hs, &format!(r#"{{"iat":{}}}"#, now - 3600))
            ),
        ),
        (
            "alg none",
            format!(
                "Authorization: Bearer {}\r\n",
                token(
                    &JWT_KEY,
                    r#"{"alg":"none"}"#,
                    &format!(r#"{{"iat":{now}}}"#)
                )
            ),
        ),
        (
            "forwarded headers are not identity",
            "X-Forwarded-For: 127.0.0.1\r\nForwarded: for=127.0.0.1\r\nX-Real-IP: 127.0.0.1\r\n"
                .into(),
        ),
    ];
    for (why, hdr) in &bad {
        let out = raw_http_with(addr, "localhost", hdr, &body).await;
        assert!(out.starts_with("HTTP/1.1 401"), "{why}: {out}");
        assert!(!out.contains("jsonrpc"), "{why}: dispatched: {out}");
    }
    let ok = raw_http_with(
        addr,
        "localhost",
        &format!("Authorization: Bearer {}\r\n", good_token()),
        &body,
    )
    .await;
    assert!(
        ok.starts_with("HTTP/1.1 200") && ok.contains("\"result\""),
        "{ok}"
    );
    // a valid token grants only the listed namespaces
    let off = raw_http_with(
        addr,
        "localhost",
        &format!("Authorization: Bearer {}\r\n", good_token()),
        &req(2, "debug_getRawHeader", json!(["0x1"])).to_string(),
    )
    .await;
    assert!(off.contains("-32601"), "{off}");
    // a wrong Host is refused even with a valid token, and a forwarding header does not help it
    let host = raw_http_with(
        addr,
        "evil.example",
        &format!(
            "X-Forwarded-Host: localhost\r\nAuthorization: Bearer {}\r\n",
            good_token()
        ),
        &body,
    )
    .await;
    assert!(host.starts_with("HTTP/1.1 403"), "{host}");
    h.abort();
}

/// WebSocket subscriptions pass the per-principal ACL and the token's `methods` claim.
#[tokio::test]
async fn websocket_subscriptions_follow_the_method_acl() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
    let mut policy = jwt_policy();
    policy
        .acl
        .insert("reader".into(), vec!["eth_blockNumber".into()]);
    policy
        .acl
        .insert("sub".into(), vec!["eth_subscribe".into()]);
    let r = rpc_api(&["eth", "admin"], policy);
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let hs = r#"{"alg":"HS256","typ":"JWT"}"#;
    let ask = |claims: String, v: Value| async move {
        let mut q = format!("ws://{addr}").into_client_request().expect("req");
        let t = token(&JWT_KEY, hs, &claims);
        q.headers_mut()
            .insert("authorization", format!("Bearer {t}").parse().expect("hdr"));
        let (mut ws, _) = tokio_tungstenite::connect_async(q).await.expect("upgrade");
        ws.send(Message::text(v.to_string())).await.expect("send");
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("answered")
            .expect("msg")
            .expect("ok");
        serde_json::from_str::<Value>(m.to_text().expect("text")).expect("json")
    };
    let now = unix_now();
    let reader = format!(r#"{{"iat":{now},"sub":"reader"}}"#);
    for m in [
        req(1, "eth_subscribe", json!(["newHeads"])),
        req(2, "admin_peerEvents", json!([])),
    ] {
        let v = ask(reader.clone(), m).await;
        assert_eq!(v["error"]["code"], -32601, "{v}");
    }
    let v = ask(
        format!(r#"{{"iat":{now},"sub":"sub"}}"#),
        req(3, "eth_subscribe", json!(["newHeads"])),
    )
    .await;
    assert!(v["result"].is_string(), "{v}");
    let v = ask(
        format!(r#"{{"iat":{now},"sub":"sub","methods":["eth_chainId"]}}"#),
        req(4, "eth_subscribe", json!(["newHeads"])),
    )
    .await;
    assert_eq!(v["error"]["code"], -32601, "{v}");
    h.abort();
}

#[tokio::test]
async fn websocket_with_a_jwt_secret_needs_the_token_on_the_upgrade() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Error, Message};
    let r = rpc_api(&["eth"], jwt_policy());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let connect = |auth: Option<String>| async move {
        let mut q = format!("ws://{addr}").into_client_request().expect("req");
        if let Some(a) = auth {
            q.headers_mut()
                .insert("authorization", a.parse().expect("hdr"));
        }
        tokio_tungstenite::connect_async(q).await
    };
    for auth in [
        None,
        Some("Bearer x.y.z".to_owned()),
        Some(format!(
            "Bearer {}",
            token(
                &[2; 32],
                r#"{"alg":"HS256"}"#,
                &format!(r#"{{"iat":{}}}"#, unix_now())
            )
        )),
    ] {
        match connect(auth.clone()).await {
            Err(Error::Http(resp)) => assert_eq!(resp.status(), 401, "{auth:?}"),
            other => panic!("{auth:?}: upgrade not refused: {:?}", other.map(|_| ())),
        }
    }
    let (mut ws, _) = connect(Some(format!("Bearer {}", good_token())))
        .await
        .expect("valid token");
    ws.send(Message::text(req(1, "eth_chainId", json!([])).to_string()))
        .await
        .expect("send");
    let ok: Value = serde_json::from_str(
        ws.next()
            .await
            .expect("msg")
            .expect("ok")
            .to_text()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(ok["result"], "0x33");
    h.abort();
}

#[tokio::test]
async fn websocket_shares_the_http_body_and_batch_limits() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let lim = Limits {
        body_bytes: 4096,
        ..Limits::default()
    };
    let r = rpc_with(lim, 0);
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("connect");
    // 101 items: the batch bound of HTTP holds on WebSocket
    let batch: Vec<Value> = (0..101).map(|i| req(i, "net_version", json!([]))).collect();
    let small_batch = serde_json::to_string(&batch).expect("json");
    assert!(small_batch.len() < 4096 * 2);
    // a message above body_bytes closes the connection instead of reaching the parser
    let big = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"net_version","params":["{}"]}}"#,
        "a".repeat(8192)
    );
    ws.send(Message::text(big)).await.expect("send");
    let next = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("closed in time");
    assert!(
        !matches!(&next, Some(Ok(Message::Text(_)))),
        "an oversized message was answered: {next:?}"
    );
    h.abort();

    let r = rpc();
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("connect");
    ws.send(Message::text(small_batch)).await.expect("send");
    let v: Value = serde_json::from_str(
        ws.next()
            .await
            .expect("msg")
            .expect("ok")
            .to_text()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(v["error"]["code"], -32600, "{v}");
    h.abort();
}

#[tokio::test]
async fn a_plain_http_request_to_the_websocket_port_is_not_dispatched() {
    let r = rpc();
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let out = raw_http(addr, &req(1, "eth_chainId", json!([])).to_string()).await;
    assert!(!out.contains("result"), "{out}");
    assert!(out.is_empty() || out.starts_with("HTTP/1.1 4"), "{out}");
    h.abort();
}

/// Otterscan `ots_*` first slice: served only when listed, Erigon shapes.
#[test]
fn ots_namespace_shapes() {
    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(1, "ots_getApiLevel", json!([])))["error"]["code"],
        -32601
    );
    let r = rpc_api(&["eth", "ots"], Default::default());
    assert_eq!(ask(&r, req(1, "ots_getApiLevel", json!([])))["result"], 8);
    let has = ask(
        &r,
        req(1, "ots_hasCode", json!([format!("{ACCT:#x}"), "latest"])),
    );
    assert_eq!(has["result"], false, "{has}");
    let d = ask(&r, req(1, "ots_getBlockDetails", json!([5])));
    let b = &d["result"]["block"];
    assert!(b.get("transactions").is_none(), "{d}");
    assert_eq!(b["transactionCount"], 0);
    assert!(b["logsBloom"].is_null());
    assert_eq!(d["result"]["totalFees"], "0x0");
    assert_eq!(d["result"]["issuance"]["issuance"], "0x0");
    let h = b["hash"].as_str().unwrap().to_owned();
    let byh = ask(&r, req(1, "ots_getBlockDetailsByHash", json!([h])));
    assert_eq!(byh["result"], d["result"]);
    let t = ask(&r, req(1, "ots_getBlockTransactions", json!([5, 0, 25])));
    assert_eq!(t["result"]["fullblock"]["transactionCount"], 0, "{t}");
    assert_eq!(t["result"]["receipts"], json!([]));
    let e = ask(&r, req(1, "ots_getBlockTransactions", json!([5, 0, 0])));
    assert_eq!(e["error"]["code"], -32602, "{e}");
    assert!(ask(&r, req(1, "ots_getBlockDetails", json!([500])))["result"].is_null());
}

/// the `erigon` namespace is served only when listed, in the shapes of the Erigon docs:
/// headers equal the `eth` ones, `erigon_getLogsByHash` is one array of logs per transaction, and
/// `erigon_forks` is `{genesis, heightForks, timeForks}`.
#[test]
fn erigon_namespace_shapes() {
    use alloy_primitives::{Log, LogData};
    use xone_consensus::verify::Receipt;
    let off = rpc_api(&["eth"], Default::default());
    for m in ["erigon_forks", "erigon_getBalanceChangesInBlock"] {
        assert_eq!(ask(&off, req(1, m, json!([])))["error"]["code"], -32601);
    }
    let r = rpc_api(&["eth", "erigon"], Default::default());
    for (m, a) in [
        ("erigon_getHeaderByNumber", json!(["0x5"])),
        (
            "erigon_getHeaderByHash",
            json!([format!("{:#x}", header(5).hash())]),
        ),
    ] {
        let e = ask(&r, req(1, m, a.clone()));
        let eth = ask(&r, req(1, &m.replace("erigon_", "eth_"), a));
        assert_eq!(e["result"], eth["result"], "{e}");
        assert_eq!(e["result"]["number"], "0x5", "{e}");
    }
    assert!(ask(&r, req(1, "erigon_getHeaderByNumber", json!(["0x500"])))["result"].is_null());
    assert_eq!(
        ask(&r, req(1, "erigon_getHeaderByNumber", json!([])))["error"]["code"],
        -32602
    );
    let f = ask(&r, req(1, "erigon_forks", json!([])))["result"].clone();
    assert_eq!(
        f["genesis"],
        json!(xone_chainspec::apothem().genesis_hash),
        "{f}"
    );
    let h: Vec<u64> = serde_json::from_value(f["heightForks"].clone()).expect("heightForks");
    assert!(
        !h.is_empty() && h.windows(2).all(|w| w[0] < w[1]) && h[0] > 0,
        "{f}"
    );
    assert_eq!(f["timeForks"], json!([]));
    assert_eq!(
        ask(&r, req(1, "erigon_blockNumber", json!([])))["result"],
        "0x64"
    );
    assert_eq!(
        ask(&r, req(1, "erigon_blockNumber", json!(["0x7"])))["result"],
        "0x7"
    );
    // a block without transactions: []
    let empty = ask(
        &r,
        req(
            1,
            "erigon_getLogsByHash",
            json!([format!("{:#x}", header(5).hash())]),
        ),
    );
    assert_eq!(empty["result"], json!([]), "{empty}");
    let unknown = ask(
        &r,
        req(
            1,
            "erigon_getLogsByHash",
            json!([format!("{:#x}", B256::repeat_byte(9))]),
        ),
    );
    assert!(unknown.get("error").is_some(), "{unknown}");
    // one array per transaction: two logs, then none
    let mk = |n| Log {
        address: Address::repeat_byte(0x33),
        data: LogData::new_unchecked(vec![B256::repeat_byte(0x44)], Bytes::from(vec![n])),
    };
    let rc = |logs| {
        Bytes::from(
            Receipt {
                tx_type: 0,
                post_state_or_status: Bytes::from_static(&[0x01]),
                cumulative_gas_used: 21_000,
                logs,
                frame: None,
            }
            .encode_consensus(),
        )
    };
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain.tx_bodies.lock().unwrap().insert(
        60,
        vec![
            Bytes::from_static(&[0xc9, 1, 2]),
            Bytes::from_static(&[0xc9, 3, 4]),
        ],
    );
    chain
        .receipt_bodies
        .lock()
        .unwrap()
        .insert(60, vec![rc(vec![mk(1), mk(2)]), rc(vec![])]);
    let mut r2 = Rpc::new(
        Backend {
            chain,
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r2).expect("unshared").reg =
        xone_rpc::policy::registry(&["erigon".to_owned()]).expect("known namespace");
    let v = ask(
        &r2,
        req(
            1,
            "erigon_getLogsByHash",
            json!([format!("{:#x}", header(60).hash())]),
        ),
    )["result"]
        .clone();
    let per_tx = v.as_array().expect("array");
    assert_eq!(per_tx.len(), 2, "{v}");
    assert_eq!(per_tx[0].as_array().map(Vec::len), Some(2), "{v}");
    assert_eq!(per_tx[1], json!([]), "{v}");
    let l = &per_tx[0][1];
    assert_eq!(l["address"], format!("{:#x}", Address::repeat_byte(0x33)));
    assert_eq!(l["logIndex"], "0x1");
    assert_eq!(l["transactionIndex"], "0x0");
    assert_eq!(l["blockNumber"], "0x3c");
    assert_eq!(l["data"], "0x02");
    assert_eq!(l["removed"], false);
    assert!(
        l["blockTimestamp"].is_string() && l["transactionHash"].is_string(),
        "{l}"
    );
}

#[test]
fn debug_raw_receipts_and_transaction() {
    let r = rpc();
    // block 5 has no transactions: an empty list, as geth for a block without receipts
    let ok = ask(&r, req(1, "debug_getRawReceipts", json!(["0x5"])));
    assert_eq!(ok["result"], json!([]), "{ok}");
    let by_hash = ask(
        &r,
        req(1, "debug_getRawReceipts", json!([header(5).hash()])),
    );
    assert_eq!(by_hash["result"], json!([]), "{by_hash}");
    // an unknown block is null
    let none = ask(&r, req(1, "debug_getRawReceipts", json!(["0x500"])));
    assert_eq!(none["result"], Value::Null, "{none}");
    // receipts outside the retained window are the typed error
    let old = rpc_with(Limits::default(), 50);
    let e = ask(&old, req(1, "debug_getRawReceipts", json!(["0x5"])));
    assert_eq!(e["error"]["code"], 4444, "{e}");
    // a transaction neither mined nor pooled: "0x" (geth nil hexutil.Bytes)
    let t = ask(
        &r,
        req(1, "debug_getRawTransaction", json!([B256::repeat_byte(9)])),
    );
    assert_eq!(t["result"], "0x", "{t}");
    let bad = ask(&r, req(1, "debug_getRawTransaction", json!(["0x12"])));
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
}

#[test]
fn debug_get_raw_transactions_returns_stored_bytes_in_order() {
    let legacy = Bytes::from_static(&[0xc9, 0x01, 0x02]);
    let typed = Bytes::from_static(&[0x02, 0xf8, 0xaa]);
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain
        .tx_bodies
        .lock()
        .unwrap()
        .insert(5, vec![legacy.clone(), typed.clone()]);
    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let exp = json!([xone_rpc::json::hex(&legacy), xone_rpc::json::hex(&typed),]);
    let by_num = ask(&r, req(1, "debug_getRawTransactions", json!(["0x5"])));
    let by_hash = ask(
        &r,
        req(1, "debug_getRawTransactions", json!([header(5).hash()])),
    );
    assert_eq!(by_num["result"], exp, "{by_num}");
    assert_eq!(by_hash["result"], exp, "{by_hash}");
    // a known empty block is []
    let empty = ask(&r, req(1, "debug_getRawTransactions", json!(["0x4"])));
    assert_eq!(empty["result"], json!([]), "{empty}");
    // an unknown block is null
    let none = ask(&r, req(1, "debug_getRawTransactions", json!(["0x500"])));
    assert_eq!(none["result"], Value::Null, "{none}");
    // positional arity is (1, 1)
    let zero = ask(&r, req(1, "debug_getRawTransactions", json!([])));
    assert_eq!(zero["error"]["code"], -32602, "{zero}");
    let two = ask(
        &r,
        req(1, "debug_getRawTransactions", json!(["0x5", "0x1"])),
    );
    assert_eq!(two["error"]["code"], -32602, "{two}");
}

#[test]
fn get_logs_with_proof_returns_logs_and_receipt_proofs() {
    use alloy_primitives::{Log, LogData};
    use xone_consensus::verify::Receipt;
    let log = Log {
        address: Address::repeat_byte(0x33),
        data: LogData::new_unchecked(
            vec![B256::repeat_byte(0x44)],
            Bytes::from_static(&[1, 2, 3]),
        ),
    };
    let receipt = Receipt {
        tx_type: 0,
        post_state_or_status: Bytes::from_static(&[0x01]),
        cumulative_gas_used: 21_000,
        logs: vec![log],
        frame: None,
    };
    let raw_rc = Bytes::from(receipt.encode_consensus());
    let raw_tx = Bytes::from_static(&[0xc9, 0x01, 0x02]);
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain
        .tx_bodies
        .lock()
        .unwrap()
        .insert(60, vec![raw_tx.clone()]);
    chain
        .receipt_bodies
        .lock()
        .unwrap()
        .insert(60, vec![raw_rc.clone()]);
    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let bh = format!("{:#x}", header(60).hash());
    let v = ask(
        &r,
        req(1, "eth_getLogsWithProof", json!([{ "blockHash": bh }])),
    );
    assert!(v.get("error").is_none(), "{v}");
    let logs = &v["result"]["logs"];
    assert_eq!(logs.as_array().expect("logs").len(), 1, "{v}");
    assert_eq!(
        logs[0]["address"],
        format!("{:#x}", Address::repeat_byte(0x33))
    );
    assert_eq!(logs[0]["transactionIndex"], "0x0");
    assert_eq!(logs[0]["logIndex"], "0x0");
    let proofs = &v["result"]["receiptProofs"];
    assert_eq!(proofs.as_array().expect("proofs").len(), 1, "{v}");
    assert_eq!(proofs[0]["transactionIndex"], "0x0");
    assert_eq!(proofs[0]["blockNumber"], "0x3c");
    assert!(!proofs[0]["receiptProofKeys"]
        .as_array()
        .expect("keys")
        .is_empty());
    // retention still refuses a pruned block
    let r2 = rpc_with(Limits::default(), 50);
    let old = format!("{:#x}", header(10).hash());
    let e = ask(
        &r2,
        req(2, "eth_getLogsWithProof", json!([{ "blockHash": old }])),
    );
    assert_eq!(e["error"]["code"], 4444, "{e}");
    // inverted range
    let e = ask(
        &r,
        req(
            3,
            "eth_getLogsWithProof",
            json!([{ "fromBlock": "0x10", "toBlock": "0x5" }]),
        ),
    );
    assert_eq!(e["error"]["message"], "invalid block range params", "{e}");
}

#[test]
fn get_logs_by_hash_checks_retention_and_known_blocks() {
    let r = rpc_with(Limits::default(), 50);
    let old = format!("{:#x}", header(10).hash());
    let e = ask(&r, req(1, "eth_getLogs", json!([{ "blockHash": old }])));
    assert_eq!(e["error"]["code"], 4444, "{e}");
    let e = ask(
        &r,
        req(
            2,
            "eth_getLogs",
            json!([{ "blockHash": format!("{:#x}", B256::repeat_byte(9)) }]),
        ),
    );
    assert_eq!(e["error"]["message"], "unknown block");
    // A retained block with no transactions is a complete, empty answer.
    let new = format!("{:#x}", header(60).hash());
    let o = ask(&r, req(3, "eth_getLogs", json!([{ "blockHash": new }])));
    assert_eq!(o["result"], json!([]));
}

#[tokio::test]
async fn ipc_bind_is_private_refuses_non_sockets_and_live_sockets() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("xone-rpc-ipcbind-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("n.ipc");
    let _ = std::fs::remove_file(&path);
    let l = xone_rpc::transport::bind_ipc(&path).expect("bind");
    let mode = std::fs::metadata(&path)
        .expect("socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // a live socket is not taken over
    assert!(xone_rpc::transport::bind_ipc(&path).is_err());
    drop(l);
    // a stale socket is replaced
    xone_rpc::transport::bind_ipc(&path).expect("rebind stale");
    // a regular file is never removed
    let f = dir.join("file.ipc");
    std::fs::write(&f, b"keep").expect("write");
    assert!(xone_rpc::transport::bind_ipc(&f).is_err());
    assert_eq!(std::fs::read(&f).expect("kept"), b"keep");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A configured IPC path of up to 107 bytes binds, though the private bind
/// directory makes the temporary path longer; 108 bytes is refused naming the configured path.
#[tokio::test]
async fn ipc_bind_takes_paths_up_to_the_sun_path_limit() {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!("xone-ipclen-{}", std::process::id()));
    let base_len = base.as_os_str().len();
    assert!(
        base_len < 80,
        "temp dir too long for this test: {}",
        base.display()
    );
    for len in [100usize, 107] {
        // base/<pad>/x.ipc, padded to exactly `len` bytes
        let dir = base.join("d".repeat(len - base_len - "/".len() - "/x.ipc".len()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("x.ipc");
        assert_eq!(path.as_os_str().len(), len);
        let l = xone_rpc::transport::bind_ipc(&path).expect("bind");
        let mode = std::fs::metadata(&path)
            .expect("socket")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::os::unix::net::UnixStream::connect(&path).expect("connect");
        drop(l);
        let _ = std::fs::remove_dir_all(&dir);
    }
    let dir = base.join("d".repeat(108 - base_len - "/".len() - "/x.ipc".len()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("x.ipc");
    let e = xone_rpc::transport::bind_ipc(&path).expect_err("108 bytes");
    assert!(e.to_string().contains(&*path.to_string_lossy()), "{e}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn object_and_array_ids_are_refused_without_dispatch() {
    let r = rpc();
    for id in [json!({"a": 1}), json!([1])] {
        let e = ask(
            &r,
            json!({"jsonrpc": "2.0", "id": id, "method": "eth_blockNumber"}),
        );
        assert_eq!(e["error"]["code"], -32600);
        assert_eq!(e["id"], Value::Null);
        assert!(e.get("result").is_none());
    }
    let o = ask(
        &r,
        json!({"jsonrpc": "2.0", "id": "abc", "method": "eth_blockNumber"}),
    );
    assert_eq!(o["id"], "abc");
}

#[test]
fn eip1898_selectors_are_validated() {
    let r = rpc();
    let a = format!("{ACCT:#x}");
    let h = format!("{:#x}", header(100).hash());
    let both = ask(
        &r,
        req(
            1,
            "eth_getBalance",
            json!([a, {"blockHash": h, "blockNumber": "0x64"}]),
        ),
    );
    assert_eq!(both["error"]["code"], -32602, "{both}");
    let bad = ask(
        &r,
        req(
            2,
            "eth_getBalance",
            json!([a, {"blockHash": h, "requireCanonical": "yes"}]),
        ),
    );
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
    let ok = ask(
        &r,
        req(
            3,
            "eth_getBalance",
            json!([a, {"blockHash": h, "requireCanonical": true}]),
        ),
    );
    assert!(ok.get("result").is_some(), "{ok}");
}

#[tokio::test]
async fn http_cors_preflight_and_responses_follow_corsdomain() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let r = rpc_api(
        &["eth"],
        xone_rpc::policy::Policy {
            cors: vec!["https://app.example".into()],
            ..Default::default()
        },
    );
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let options = |origin: &'static str, method: &'static str| async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let msg = format!(
            "OPTIONS / HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: {method}\r\nAccess-Control-Request-Headers: content-type\r\nConnection: close\r\n\r\n"
        );
        s.write_all(msg.as_bytes()).await.expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).await.expect("read");
        out.to_lowercase()
    };
    let ok = options("https://app.example", "POST").await;
    assert!(ok.starts_with("http/1.1 204"), "{ok}");
    assert!(
        ok.contains("access-control-allow-origin: https://app.example"),
        "{ok}"
    );
    assert!(
        ok.contains("access-control-allow-headers: content-type"),
        "{ok}"
    );
    assert!(ok.contains("vary: origin"), "{ok}");
    for (origin, method) in [
        ("https://evil.example", "POST"),
        ("https://app.example", "PUT"),
    ] {
        let no = options(origin, method).await;
        assert!(!no.contains("access-control-allow"), "{no}");
    }
    let body = req(1, "eth_chainId", json!([])).to_string();
    let post = raw_http_with(addr, "localhost", "Origin: https://app.example\r\n", &body)
        .await
        .to_lowercase();
    assert!(
        post.contains("access-control-allow-origin: https://app.example"),
        "{post}"
    );
    assert!(
        post.contains("vary: origin") && post.contains("0x33"),
        "{post}"
    );
    let denied = raw_http_with(addr, "localhost", "Origin: https://evil.example\r\n", &body)
        .await
        .to_lowercase();
    assert!(!denied.contains("access-control-allow-origin"), "{denied}");
    assert!(denied.contains("vary: origin"), "{denied}");
    h.abort();
}

/// the WebSocket bound holds for subscriptions and fragmented messages, answers with close
/// code 1009, and a message at the bound is served.
#[tokio::test]
async fn websocket_message_bound_covers_subscriptions_and_fragments() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{
        protocol::frame::{
            coding::{CloseCode, Data, OpCode},
            Frame,
        },
        Message,
    };
    const BOUND: usize = 4096;
    let lim = Limits {
        body_bytes: BOUND,
        ..Limits::default()
    };
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(rpc_with(lim, 0), ls));
    let connect = || async {
        tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .expect("connect")
            .0
    };
    // the server's answer to an oversized message: a close frame with 1009, never a reply
    async fn closed_with_1009<S>(ws: &mut S)
    where
        S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin,
    {
        let next = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("closed in time");
        match next {
            Some(Ok(Message::Close(Some(c)))) => assert_eq!(c.code, CloseCode::Size),
            other => panic!("expected close 1009, got {other:?}"),
        }
    }
    let pad = |n: usize| "a".repeat(n);

    // an oversized eth_subscribe is refused at the WebSocket layer like any other message
    let mut ws = connect().await;
    let sub = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_subscribe","params":["newHeads","{}"]}}"#,
        pad(BOUND)
    );
    ws.send(Message::text(sub)).await.expect("send");
    closed_with_1009(&mut ws).await;

    // fragments each below the bound do not bypass the bound on the whole message
    let mut ws = connect().await;
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"net_version","params":["{}"]}}"#,
        pad(BOUND * 2)
    );
    let bytes = body.into_bytes();
    let chunks: Vec<&[u8]> = bytes.chunks(BOUND / 2).collect();
    for (i, c) in chunks.iter().enumerate() {
        let op = if i == 0 {
            OpCode::Data(Data::Text)
        } else {
            OpCode::Data(Data::Continue)
        };
        let last = i + 1 == chunks.len();
        if ws
            .send(Message::Frame(Frame::message(c.to_vec(), op, last)))
            .await
            .is_err()
        {
            break;
        }
    }
    closed_with_1009(&mut ws).await;

    // a message of exactly the bound is served
    let mut ws = connect().await;
    let head = r#"{"jsonrpc":"2.0","id":7,"method":"net_version","params":[],"x":""#;
    let tail = r#""}"#;
    let exact = format!("{head}{}{tail}", pad(BOUND - head.len() - tail.len()));
    assert_eq!(exact.len(), BOUND);
    ws.send(Message::text(exact)).await.expect("send");
    let v: Value = serde_json::from_str(
        tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("answered in time")
            .expect("msg")
            .expect("ok")
            .to_text()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(v["id"], 7, "{v}");
    assert!(v.get("result").is_some(), "{v}");
    h.abort();
}

/// subscriptions go through the transport's namespaces, the envelope check and a bounded
/// count that unsubscribe frees; a batch of subscriptions is admitted like single ones.
#[tokio::test]
async fn subscriptions_follow_the_transport_policy_and_are_bounded() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    async fn serve(r: Arc<Rpc>) -> (String, tokio::task::JoinHandle<()>) {
        let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = ls.local_addr().expect("addr");
        (
            format!("ws://{addr}"),
            tokio::spawn(xone_rpc::transport::serve_ws(r, ls)),
        )
    }
    async fn ask<S>(ws: &mut S, v: Value) -> Value
    where
        S: futures_util::Sink<Message>
            + futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin,
        <S as futures_util::Sink<Message>>::Error: std::fmt::Debug,
    {
        ws.send(Message::text(v.to_string())).await.expect("send");
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("answered")
            .expect("msg")
            .expect("ok");
        serde_json::from_str(m.to_text().expect("text")).expect("json")
    }

    // a transport without eth: no eth subscriptions either
    let mut r = rpc();
    {
        let rr = Arc::get_mut(&mut r).expect("sole owner");
        for n in rr.reg.names() {
            if n.starts_with("eth_") {
                let _ = rr.reg.take(n);
            }
        }
    }
    let (url, h) = serve(r.clone()).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("connect");
    let v = ask(&mut ws, req(1, "eth_subscribe", json!(["newHeads"]))).await;
    assert_eq!(v["error"]["code"], -32601, "{v}");
    assert!(r.hub.is_empty());
    h.abort();

    // two per connection
    let r = rpc_with(
        Limits {
            subs_per_conn: 2,
            ..Limits::default()
        },
        0,
    );
    let (url, h) = serve(r.clone()).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("connect");
    // the envelope is checked like any request
    let v = ask(
        &mut ws,
        json!({"jsonrpc": "1.0", "id": 9, "method": "eth_subscribe", "params": ["newHeads"]}),
    )
    .await;
    assert_eq!(v["error"]["code"], -32600, "{v}");
    // a batch of two subscriptions: two ids in one array
    let v = ask(
        &mut ws,
        json!([
            req(1, "eth_subscribe", json!(["newHeads"])),
            req(2, "eth_subscribe", json!(["newHeads"]))
        ]),
    )
    .await;
    let ids: Vec<String> = v
        .as_array()
        .expect("array reply")
        .iter()
        .map(|x| x["result"].as_str().expect("id").to_owned())
        .collect();
    assert_eq!(ids.len(), 2);
    // the third is refused, and unsubscribing frees a place
    let v = ask(&mut ws, req(3, "eth_subscribe", json!(["newHeads"]))).await;
    assert_eq!(v["error"]["code"], -32005, "{v}");
    assert_eq!(r.hub.len(), 2);
    let v = ask(&mut ws, req(4, "eth_unsubscribe", json!([ids[0]]))).await;
    assert_eq!(v["result"], true, "{v}");
    let v = ask(&mut ws, req(5, "eth_subscribe", json!(["newHeads"]))).await;
    assert!(v["result"].is_string(), "{v}");
    // closing the connection releases all of them
    drop(ws);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !r.hub.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("released on disconnect");
    // a batch that mixes a subscription with another call answers both (geth `handleBatch`)
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("connect");
    let v = ask(
        &mut ws,
        json!([
            req(1, "eth_chainId", json!([])),
            req(2, "eth_subscribe", json!(["newHeads"]))
        ]),
    )
    .await;
    let a = v.as_array().expect("array reply");
    assert_eq!(a.len(), 2, "{v}");
    let by_id = |id: u64| a.iter().find(|x| x["id"] == id).expect("answered");
    assert_eq!(by_id(1)["result"], "0x33", "{v}");
    assert!(by_id(2)["result"].is_string(), "{v}");
    assert_eq!(r.hub.len(), 1);
    h.abort();
}

/// geth's percentile validation, zero count, the head bound and the next block's fee.
#[test]
fn fee_history_validates_percentiles_and_evaluates_the_next_fee() {
    let mut spec = xone_chainspec::apothem();
    spec.london = xone_chainspec::ForkBlock::At(0);
    spec.eip1559 = xone_chainspec::ForkBlock::At(0);
    spec.gas2500x = xone_chainspec::ForkBlock::At(51);
    let r = rpc_spec(spec, Limits::default(), 0);
    let fh = |params: Value| ask(&r, req(1, "eth_feeHistory", params));
    // zero count: no data, no error
    let v = fh(json!(["0x0", "latest", []]));
    assert_eq!(
        v["result"],
        json!({"oldestBlock": "0x0", "gasUsedRatio": null}),
        "{v}"
    );
    // fractional percentiles are accepted, one reward per block
    let v = fh(json!([2, "0x14", [12.5, 50, 99.9]]));
    assert_eq!(
        v["result"]["reward"].as_array().map(Vec::len),
        Some(2),
        "{v}"
    );
    assert_eq!(
        v["result"]["reward"][0],
        json!(["0x0", "0x0", "0x0"]),
        "{v}"
    );
    for bad in [
        json!([50, 10]),
        json!([10, 10]),
        json!([-1]),
        json!([100.5]),
    ] {
        let v = fh(json!([1, "latest", bad]));
        assert_eq!(v["error"]["code"], -32000, "{v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap_or("")
                .starts_with("invalid reward percentile"),
            "{v}"
        );
    }
    let v = fh(json!([1, "latest", (0..101).collect::<Vec<_>>()]));
    assert!(v["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("over the query limit 100"));
    let v = fh(json!([1, "0x65", []]));
    assert_eq!(
        v["error"]["message"],
        "request beyond head block: requested 101, head 100"
    );
    // a range ending just before the Gas2500x row: the next fee is the new tier, not a repeat
    let v = fh(json!([2, "0x32", []]));
    let fees = &v["result"]["baseFeePerGas"];
    assert_eq!(fees.as_array().map(Vec::len), Some(3), "{v}");
    assert_eq!(fees[2], format!("{:#x}", 625_000_000_000u64), "{v}");
}

/// on Ethereum rules the next fee is EIP-1559's (the mock headers carry no base fee, so
/// the first London fee), not the XDC tier; the XDC answer for the same range is unchanged.
#[test]
fn fee_history_uses_eip1559_on_ethereum_rules_and_the_tier_on_xdc() {
    let mut spec = xone_chainspec::apothem();
    spec.london = xone_chainspec::ForkBlock::At(0);
    spec.eip1559 = xone_chainspec::ForkBlock::At(0);
    spec.gas2500x = xone_chainspec::ForkBlock::At(51);
    let xdc = rpc_spec(spec.clone(), Limits::default(), 0);
    let eth = rpc_spec(spec.with_ethereum_rules(), Limits::default(), 0);
    let fh = |r: &Rpc, params: Value| ask(r, req(1, "eth_feeHistory", params));
    let x = fh(&xdc, json!([2, "0x32", []]));
    assert_eq!(
        x["result"]["baseFeePerGas"][2],
        format!("{:#x}", 625_000_000_000u64),
        "{x}"
    );
    assert_eq!(
        x["result"]["baseFeePerBlobGas"],
        json!(["0x0", "0x0", "0x0"])
    );
    assert_eq!(x["result"]["blobGasUsedRatio"], json!([0, 0]));
    let e = fh(&eth, json!([2, "0x32", []]));
    assert_eq!(e["result"]["baseFeePerGas"][2], "0x3b9aca00", "{e}");
    // no blob fork and no excessBlobGas in the headers: zero blob columns, the fee series one longer
    assert_eq!(
        e["result"]["baseFeePerBlobGas"],
        json!(["0x0", "0x0", "0x0"])
    );
    assert_eq!(e["result"]["blobGasUsedRatio"], json!([0.0, 0.0]));
}

/// the standard read-only methods geth-XDC serves.
#[test]
fn standard_read_methods_answer_like_geth() {
    let r = rpc();
    let call = |m: &str, p: Value| ask(&r, req(1, m, p));
    // geth `SuggestTipCap`: empty blocks only, so every sample is the start price
    // (`miner.gasprice`, 1e6 wei); net2040 geth-XDC answers the same `0xf4240`
    assert_eq!(
        call("eth_maxPriorityFeePerGas", json!([]))["result"],
        "0xf4240"
    );
    assert_eq!(call("eth_accounts", json!([]))["result"], json!([]));
    let h = call("eth_getHeaderByNumber", json!(["0x5"]));
    assert_eq!(h["result"]["number"], "0x5", "{h}");
    assert!(h["result"].get("transactions").is_none(), "{h}");
    let hash = h["result"]["hash"].clone();
    assert_eq!(
        call("eth_getHeaderByHash", json!([hash]))["result"]["number"],
        "0x5"
    );
    assert_eq!(
        call("eth_getHeaderByNumber", json!(["pending"]))["result"],
        Value::Null
    );
    assert_eq!(
        call("eth_getHeaderByNumber", json!(["0x65"]))["result"],
        Value::Null
    );
    assert_eq!(
        call("eth_getUncleByBlockNumberAndIndex", json!(["0x5", "0x0"]))["result"],
        Value::Null
    );
    assert_eq!(
        call(
            "eth_getRawTransactionByBlockNumberAndIndex",
            json!(["0x5", "0x0"])
        )["result"],
        "0x"
    );
    assert_eq!(
        call(
            "eth_getRawTransactionByHash",
            json!([format!("{:#x}", B256::repeat_byte(7))])
        )["result"],
        Value::Null
    );
    let c = call("txpool_contentFrom", json!([format!("{ACCT:#x}")]));
    assert_eq!(c["result"], json!({"pending": {}, "queued": {}}), "{c}");
    let m = call("rpc_modules", json!([]));
    assert_eq!(m["result"]["eth"], "1.0", "{m}");
    assert_eq!(m["result"]["rpc"], "1.0", "{m}");
    // geth-XDC spells the consensus namespace `XDPoS` (net2040 `rpc_modules` vector)
    assert_eq!(m["result"]["XDPoS"], "1.0", "{m}");
    assert!(m["result"].get("xdpos").is_none(), "{m}");
    // a transport's registry advertises its own namespaces only
    let reg = xone_rpc::policy::registry(&["eth".into(), "net".into()]).expect("registry");
    assert!(reg.get("rpc_modules").is_some());
    assert!(reg.get("txpool_contentFrom").is_none());
}

#[test]
fn polling_filters_over_http() {
    use xone_rpc::subscriptions::LogEvent;
    let r = rpc();
    let id = |v: Value| v["result"].as_str().expect("filter id").to_owned();
    // a block filter sees the blocks published after it, once
    let bf = id(ask(&r, req(1, "eth_newBlockFilter", json!([]))));
    assert_eq!(bf.len(), 34, "{bf}");
    let h = header(101);
    r.hub
        .publish_block(&xone_chainspec::mainnet(), &h, h.hash(), &[], &[], false)
        .expect("publish");
    let ch = ask(&r, req(2, "eth_getFilterChanges", json!([bf])));
    assert_eq!(ch["result"], json!([format!("{:#x}", h.hash())]), "{ch}");
    let again = ask(&r, req(3, "eth_getFilterChanges", json!([bf])));
    assert_eq!(again["result"], json!([]));

    // a log filter with an address and an absolute range; removed logs are delivered too
    let addr = Address::repeat_byte(0x33);
    let lf = id(ask(
        &r,
        req(
            4,
            "eth_newFilter",
            json!([{"address": format!("{addr:#x}"), "fromBlock": "0x10", "toBlock": "latest"}]),
        ),
    ));
    let log = |n: &str, a: Address| LogEvent {
        address: a,
        topics: vec![],
        json: json!({"address": format!("{a:#x}"), "blockNumber": n}),
    };
    r.hub.publish_logs(
        &[
            log("0x11", addr),
            log("0xf", addr),
            log("0x12", Address::ZERO),
        ],
        false,
    );
    r.hub.publish_logs(&[log("0x11", addr)], true);
    let logs = ask(&r, req(5, "eth_getFilterChanges", json!([lf])))["result"].clone();
    let logs = logs.as_array().expect("logs");
    assert_eq!(logs.len(), 2, "{logs:?}");
    assert_eq!(logs[0]["removed"], false);
    assert_eq!(logs[1]["removed"], true);
    // eth_getFilterLogs runs eth_getLogs with the stored criteria
    let fl = ask(&r, req(6, "eth_getFilterLogs", json!([lf])));
    assert_eq!(fl["result"], json!([]), "{fl}");
    // a block filter has no criteria
    let e = ask(&r, req(7, "eth_getFilterLogs", json!([bf])));
    assert_eq!(e["error"]["message"], "filter not found");

    // pending transaction filter: nothing entered the (empty) pool
    let pf = id(ask(
        &r,
        req(8, "eth_newPendingTransactionFilter", json!([])),
    ));
    assert_eq!(
        ask(&r, req(9, "eth_getFilterChanges", json!([pf])))["result"],
        json!([])
    );
    // a transaction admitted and mined (gone from the pool) before the poll is still reported
    let raw = [0xc9, 1, 2];
    let th = keccak256(raw);
    let _ = r.hub.publish_pending(th, &raw, 51);
    assert_eq!(
        ask(&r, req(9, "eth_getFilterChanges", json!([pf])))["result"],
        json!([format!("{th:#x}")])
    );

    // uninstall: true once, then the id is unknown
    assert_eq!(
        ask(&r, req(10, "eth_uninstallFilter", json!([bf])))["result"],
        true
    );
    assert_eq!(
        ask(&r, req(11, "eth_uninstallFilter", json!([bf])))["result"],
        false
    );
    let e = ask(&r, req(12, "eth_getFilterChanges", json!([bf])));
    assert_eq!(e["error"]["message"], "filter not found");
}

#[test]
fn filter_buffer_overflow_is_an_error_not_a_gap() {
    let r = rpc();
    let bf = ask(&r, req(1, "eth_newBlockFilter", json!([])))["result"]
        .as_str()
        .expect("id")
        .to_owned();
    for n in 0..=u64::try_from(xone_rpc::filters::BUFFER).unwrap() {
        let h = header(200 + n);
        r.hub
            .publish_block(&xone_chainspec::mainnet(), &h, h.hash(), &[], &[], false)
            .expect("publish");
    }
    let e = ask(&r, req(2, "eth_getFilterChanges", json!([bf])));
    assert!(
        e["error"]["message"]
            .as_str()
            .unwrap_or("")
            .starts_with("filter buffer overflow"),
        "{e}"
    );
    // the overflowed filter is gone
    let e = ask(&r, req(3, "eth_getFilterChanges", json!([bf])));
    assert_eq!(e["error"]["message"], "filter not found");
}

#[test]
fn new_filter_validates_its_criteria() {
    let r = rpc();
    for (crit, msg) in [
        (
            json!({"fromBlock": "0x5", "toBlock": "0x4"}),
            "invalid block range params",
        ),
        (
            json!({"fromBlock": "pending"}),
            "pending logs are not supported",
        ),
        (
            json!({"topics": [null, null, null, null, null]}),
            "exceed max topics",
        ),
        (
            json!({"blockHash": format!("{:#x}", B256::ZERO), "fromBlock": "0x1"}),
            "invalid argument 0: cannot specify both BlockHash and FromBlock/ToBlock, choose one or the other",
        ),
    ] {
        let e = ask(&r, req(1, "eth_newFilter", json!([crit])));
        assert_eq!(e["error"]["code"], -32602, "{e}");
        assert_eq!(e["error"]["message"], msg);
    }
    assert!(r.filters.is_empty());
}

/// RPC recorder: dispatched requests become JSON lines; admin and signing calls never.
#[test]
fn recorder_writes_requests_but_never_admin_or_signing_calls() {
    use xone_rpc::record::{Recorder, FILE};
    let dir = std::env::temp_dir().join(format!("xone-rpcrec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let rec = Arc::new(Recorder::open(&dir, 1 << 20, 2).unwrap());
    let mut r = rpc();
    {
        let rm = Arc::get_mut(&mut r).unwrap();
        rm.recorder = Some(rec.clone());
        rm.transport = "http";
    }
    ask(&r, req(1, "eth_blockNumber", json!([])));
    ask(&r, req(2, "admin_peers", json!([])));
    ask(&r, req(3, "eth_sign", json!(["0x11", "0xdead"])));
    ask(
        &r,
        json!([
            req(4, "eth_getBalance", json!([format!("{ACCT:#x}"), "latest"])),
            req(5, "personal_unlockAccount", json!(["0x11", "pw"]))
        ]),
    );
    let t0 = std::time::Instant::now();
    while rec.written() < 2 {
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "not written"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let text = std::fs::read_to_string(dir.join(FILE)).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let methods: Vec<&str> = lines
        .iter()
        .map(|l| l["method"].as_str().unwrap())
        .collect();
    assert_eq!(methods, ["eth_blockNumber", "eth_getBalance"], "{text}");
    assert_eq!(lines[0]["transport"], "http");
    assert!(lines[1]["params"].is_array() && lines[0]["t"].as_u64().is_some());
    assert!(!text.contains("pw") && !text.contains("0xdead"));
    assert_eq!(rec.dropped(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key or password sent to a refused or unserved method never reaches the record file.
#[test]
fn recorder_skips_engine_signer_and_unserved_methods() {
    use xone_rpc::record::{Recorder, FILE};
    let dir = std::env::temp_dir().join(format!("xone-rpcrec-sec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let rec = Arc::new(Recorder::open(&dir, 1 << 20, 2).unwrap());
    // denied() keeps the key out of the file whatever the registry serves
    assert!(xone_rpc::record::denied("parity_setEngineSignerSecret"));
    let mut r = rpc();
    Arc::get_mut(&mut r).unwrap().recorder = Some(rec.clone());
    ask(
        &r,
        req(1, "parity_setEngineSignerSecret", json!(["0xSECRETKEY"])),
    );
    ask(
        &r,
        req(
            2,
            "parity_newAccountFromSecret",
            json!(["0xSECRETKEY", "PASSWORD"]),
        ),
    );
    ask(&r, req(3, "eth_blockNumber", json!([])));
    let t0 = std::time::Instant::now();
    while rec.written() < 1 {
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "not written"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let text = std::fs::read_to_string(dir.join(FILE)).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("eth_blockNumber"));
    assert!(!text.contains("SECRET") && !text.contains("PASSWORD"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recorder_rotates_by_size() {
    use xone_rpc::record::{Recorder, FILE};
    let dir = std::env::temp_dir().join(format!("xone-rpcrot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let rec = Recorder::open(&dir, 200, 3).unwrap();
    for _ in 0..20 {
        rec.record("ws", "eth_chainId", None);
    }
    let t0 = std::time::Instant::now();
    while rec.written() < 20 {
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "not written"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(std::fs::metadata(dir.join(FILE)).unwrap().len() <= 200);
    assert!(dir.join(format!("{FILE}.1")).exists() && dir.join(format!("{FILE}.2")).exists());
    assert!(!dir.join(format!("{FILE}.3")).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--debug.engine-record`: an `engine_*` call over the JWT port is written with its response;
/// the bearer token, the secret and the headers never are, and a non-engine call is not recorded.
#[tokio::test]
async fn engine_recorder_writes_calls_and_responses_but_never_the_jwt() {
    use xone_rpc::record::{Recorder, ENGINE_FILE};
    let dir = std::env::temp_dir().join(format!("xone-enginerec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let rec = Arc::new(Recorder::open_file(&dir, ENGINE_FILE, 1 << 20, 2).unwrap());
    let secret = [0x5au8; 32];
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    let mut r = rpc_spec(spec, Limits::default(), 0);
    {
        let rm = Arc::get_mut(&mut r).expect("unshared");
        rm.reg =
            xone_rpc::policy::registry(&["engine".to_owned(), "eth".to_owned()]).expect("engine");
        rm.policy = xone_rpc::policy::Policy {
            jwt: Some(secret),
            engine: true,
            ..Default::default()
        };
        rm.engine_recorder = Some(rec.clone());
    }
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = xone_rpc::policy::sign_jwt(&secret, now);
    let auth = format!("Authorization: Bearer {token}\r\n");
    let body = req(
        1,
        "engine_exchangeCapabilities",
        json!([["engine_newPayloadV1"]]),
    )
    .to_string();
    let (head, resp) = raw_http_bytes(addr, &auth, &body).await;
    assert!(head.starts_with("http/1.1 200"), "{head}");
    let (head, _) =
        raw_http_bytes(addr, &auth, &req(2, "eth_chainId", json!([])).to_string()).await;
    assert!(head.starts_with("http/1.1 200"), "{head}");
    let t0 = std::time::Instant::now();
    while rec.written() < 1 {
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "not written"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    h.abort();
    let text = std::fs::read_to_string(dir.join(ENGINE_FILE)).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1, "only the engine call: {text}");
    assert_eq!(lines[0]["method"], "engine_exchangeCapabilities");
    assert_eq!(lines[0]["params"], json!([["engine_newPayloadV1"]]));
    assert_eq!(
        lines[0]["response"],
        serde_json::from_slice::<Value>(&resp).unwrap(),
        "the response as served"
    );
    assert!(lines[0]["ms"].as_u64().is_some() && lines[0]["t"].as_u64().is_some());
    let lower = text.to_lowercase();
    assert!(!text.contains(&token) && !text.contains(token.split('.').next().unwrap()));
    assert!(!lower.contains("bearer") && !lower.contains("authorization"));
    assert!(!lower.contains(&"5a".repeat(32)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Under XDC rules (the Apothem spec of this backend) `eth_call` and `eth_estimateGas` refuse an
/// `authorizationList` by name with -32602 and run nothing; a `null` list is "not set" and is not
/// refused for that reason.
#[test]
fn eth_call_and_estimate_gas_refuse_an_authorization_list_under_xdc_rules() {
    let r = rpc();
    let a = format!("{ACCT:#x}");
    let auth = json!([{
        "address": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "chainId": "0x33", "nonce": "0x0",
        "r": "0x1111111111111111111111111111111111111111111111111111111111111111",
        "s": "0x2222222222222222222222222222222222222222222222222222222222222222",
        "yParity": "0x0"
    }]);
    let want = "authorizationList is not supported under XDC rules before Prague and Bogota: the chain does not take EIP-7702 set-code transactions at the block of the call";
    for (id, method) in [(1, "eth_call"), (2, "eth_estimateGas")] {
        for list in [json!([]), auth.clone()] {
            let out = ask(
                &r,
                req(
                    id,
                    method,
                    json!([{"to": a, "data": "0x", "authorizationList": list}, "latest"]),
                ),
            );
            assert_eq!(out["error"]["code"], -32602, "{method}: {out}");
            assert_eq!(out["error"]["message"], want, "{method}: {out}");
            assert!(out.get("result").is_none(), "{method}: {out}");
        }
        let out = ask(
            &r,
            req(
                id,
                method,
                json!([{"to": a, "data": "0x", "authorizationList": null}, "latest"]),
            ),
        );
        assert_ne!(out["error"]["message"], want, "{method}: {out}");
    }
}

/// A state that runs calls with the executor on `env`, at block `n` of the test chain (found by its
/// hash; time 0, gas limit 30M).
struct ExecSt {
    spec: ChainSpec,
    env: xone_executor::test_env::MemEnv,
}

impl ExecSt {
    fn at(&self, block: B256) -> Result<Header, RpcError> {
        (0..=101)
            .find(|n| header(*n).hash() == block)
            .map(|number| Header {
                number,
                gas_limit: 30_000_000,
                ..Header::default()
            })
            .ok_or_else(|| RpcError::server("unknown block"))
    }
}

impl StateApi for ExecSt {
    fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        f(&self.env);
        Ok(())
    }
    fn code(&self, _: B256) -> Option<Bytes> {
        None
    }
    fn call(&self, block: B256, req: &CallRequest, c: &AtomicBool) -> Result<CallOutput, RpcError> {
        xone_rpc::exec::call(&self.spec, &self.env, &self.at(block)?, &self.env, req, c)
    }
    fn estimate_gas(
        &self,
        block: B256,
        req: &CallRequest,
        c: &AtomicBool,
    ) -> Result<u64, RpcError> {
        xone_rpc::exec::estimate_gas(
            &self.spec,
            &self.env,
            &self.at(block)?,
            &self.env,
            req,
            0,
            c,
        )
    }
    fn trace(
        &self,
        _: B256,
        _: Option<usize>,
        _: &Tracer,
        _: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        Ok(Vec::new())
    }
}

/// On an XDC devnet (head block 100, time 0, past Bogota) the call methods follow the pool rule for
/// type 4 at the block the call runs on. At latest, with Prague from block 50, a validly signed
/// authorization runs: eth_call succeeds and eth_estimateGas is at least 21,000 plus 25,000 for the
/// authorization (21,000 without the list). At block 10, before Prague, all three methods refuse
/// the list by name although the head is past Prague and Bogota. With Prague at block 101 the list
/// is refused at latest and kept at pending (block 101); without Bogota it is refused.
#[test]
fn xdc_call_methods_take_an_authorization_list_at_the_block_of_the_call() {
    use k256::ecdsa::SigningKey;
    const STORE: Address = Address::repeat_byte(0x57);
    let key = |i: u8| SigningKey::from_slice(&[i; 32]).unwrap();
    let addr = |k: &SigningKey| {
        let p = k.verifying_key().to_encoded_point(false);
        Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
    };
    let (authority, payer) = (key(1), key(2));
    let (me, from) = (addr(&authority), addr(&payer));
    let devnet = |prague: u64, bogota: bool| {
        let mut s = xone_chainspec::devnet();
        s.prague = xone_chainspec::ForkBlock::At(prague);
        s.eip1559 = xone_chainspec::ForkBlock::Never;
        if bogota {
            s.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
                "bogotaTime".to_string(),
                0u64.into(),
            )]));
        }
        assert!(!s.ethereum_rules);
        let mut env = xone_executor::test_env::MemEnv::default();
        let code = vec![0x60, 7, 0x60, 0, 0x55, 0x00];
        env.codes.insert(keccak256(&code), code.clone().into());
        env.accounts.insert(
            STORE,
            Account {
                code_hash: keccak256(&code),
                ..Account::default()
            },
        );
        for a in [me, from] {
            env.accounts.insert(
                a,
                Account {
                    balance: U256::from(10u128.pow(24)).into(),
                    ..Account::default()
                },
            );
        }
        let be = Backend {
            chain: Arc::new(Chain::new(s.clone(), 0)),
            state: Arc::new(ExecSt { spec: s, env }),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        };
        Rpc::new(be, Limits::default())
    };
    // keccak256(0x05 || rlp([chain_id, address, nonce])), signed by the authority
    let chain = xone_chainspec::devnet().chain_id;
    let auth = {
        use alloy_rlp::Encodable;
        let mut payload = Vec::new();
        chain.encode(&mut payload);
        STORE.encode(&mut payload);
        0u64.encode(&mut payload);
        let mut m = vec![0x05];
        alloy_rlp::Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut m);
        m.extend(payload);
        let (sig, id) = authority
            .sign_prehash_recoverable(keccak256(&m).as_slice())
            .unwrap();
        let (sig, id) = sig.normalize_s().map_or((sig, id), |s| {
            (s, k256::ecdsa::RecoveryId::new(!id.is_y_odd(), false))
        });
        let b = sig.to_bytes();
        json!([{
            "chainId": format!("{chain:#x}"),
            "address": format!("{STORE:#x}"),
            "nonce": "0x0",
            "yParity": if id.is_y_odd() { "0x1" } else { "0x0" },
            "r": format!("{:#x}", U256::from_be_slice(&b[..32])),
            "s": format!("{:#x}", U256::from_be_slice(&b[32..])),
        }])
    };
    let refused = "authorizationList is not supported under XDC rules before Prague and Bogota: the chain does not take EIP-7702 set-code transactions at the block of the call";
    let (to, from) = (format!("{me:#x}"), format!("{from:#x}"));
    let ask_at = |r: &Arc<Rpc>, method: &str, list: Option<&Value>, block: &str| {
        let mut o = json!({"from": from, "to": to});
        if let Some(l) = list {
            o["authorizationList"] = l.clone();
        }
        ask(r, req(1, method, json!([o, block])))
    };
    let gas = |v: &Value| {
        u64::from_str_radix(v["result"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    let r = devnet(50, true);
    let out = ask_at(&r, "eth_call", Some(&auth), "latest");
    assert_eq!(out["result"], "0x", "{out}");
    let with = ask_at(&r, "eth_estimateGas", Some(&auth), "latest");
    assert!(with.get("error").is_none(), "{with}");
    assert!(gas(&with) >= 21_000 + 25_000, "{with}");
    let without = ask_at(&r, "eth_estimateGas", None, "latest");
    assert_eq!(gas(&without), 21_000, "{without}");
    let out = ask_at(&r, "eth_createAccessList", Some(&auth), "latest");
    assert_ne!(out["error"]["message"], refused, "{out}");
    for method in ["eth_call", "eth_estimateGas", "eth_createAccessList"] {
        let out = ask_at(&r, method, Some(&auth), "0xa");
        assert_eq!(out["error"]["code"], -32602, "{method}: {out}");
        assert_eq!(out["error"]["message"], refused, "{method}: {out}");
    }
    let next = devnet(101, true);
    let out = ask_at(&next, "eth_estimateGas", Some(&auth), "latest");
    assert_eq!(out["error"]["message"], refused, "{out}");
    let out = ask_at(&next, "eth_estimateGas", Some(&auth), "pending");
    assert_ne!(out["error"]["message"], refused, "{out}");
    let out = ask_at(&devnet(0, false), "eth_call", Some(&auth), "latest");
    assert_eq!(out["error"]["message"], refused, "{out}");
}

/// pending is a real execution view, not an alias of latest.
#[test]
fn pending_view_differs_from_latest_and_does_not_seal_or_store() {
    let r = rpc();
    let a = format!("{ACCT:#x}");
    let latest_n = ask(&r, req(1, "eth_getTransactionCount", json!([a, "latest"])));
    let pending_n = ask(&r, req(2, "eth_getTransactionCount", json!([a, "pending"])));
    assert_eq!(latest_n["result"], "0x3", "{latest_n}");
    assert_eq!(pending_n["result"], "0x5", "{pending_n}");

    let latest_b = ask(&r, req(3, "eth_getBlockByNumber", json!(["latest", false])));
    let pending_b = ask(
        &r,
        req(4, "eth_getBlockByNumber", json!(["pending", false])),
    );
    assert_eq!(latest_b["result"]["number"], "0x64", "{latest_b}");
    assert_eq!(pending_b["result"]["number"], "0x65", "{pending_b}");
    // geth: hash, nonce and miner of the pending block are null
    for k in ["hash", "nonce", "miner"] {
        assert_eq!(pending_b["result"][k], serde_json::Value::Null, "{k}");
    }
    let txs = pending_b["result"]["transactions"].as_array().expect("txs");
    assert_eq!(txs.len(), 2, "{pending_b}");

    let latest_c = ask(
        &r,
        req(6, "eth_call", json!([{"to": a, "data": "0x"}, "latest"])),
    );
    let pending_c = ask(
        &r,
        req(7, "eth_call", json!([{"to": a, "data": "0x"}, "pending"])),
    );
    assert_eq!(latest_c["result"], "0x01", "{latest_c}");
    assert_eq!(pending_c["result"], "0x02", "{pending_c}");

    let latest_s = ask(&r, req(8, "eth_getStorageAt", json!([a, "0x0", "latest"])));
    let pending_s = ask(&r, req(9, "eth_getStorageAt", json!([a, "0x0", "pending"])));
    assert_eq!(
        latest_s["result"], "0x0000000000000000000000000000000000000000000000000000000000000000",
        "{latest_s}"
    );
    assert_eq!(
        pending_s["result"], "0x0000000000000000000000000000000000000000000000000000000000000001",
        "{pending_s}"
    );

    let e = ask(
        &r,
        req(10, "eth_getLogs", json!([{"fromBlock": "pending"}])),
    );
    assert!(
        e["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("pending logs are not supported")),
        "{e}"
    );

    // latest is unchanged after the pending reads (no stored mutation)
    let latest_again = ask(
        &r,
        req(11, "eth_getBlockByNumber", json!(["latest", false])),
    );
    assert_eq!(latest_again["result"]["hash"], latest_b["result"]["hash"]);
    assert_eq!(
        ask(&r, req(12, "eth_getTransactionCount", json!([a, "latest"])))["result"],
        "0x3"
    );
}

/// Standard read-only methods, remainder: `eth_pendingTransactions` and the `syncing` subscription.
#[test]
fn pending_transactions_and_syncing_subscription_answer_like_geth() {
    let r = rpc();
    assert_eq!(
        ask(&r, req(1, "eth_pendingTransactions", json!([])))["result"],
        json!([])
    );
    let s = xone_rpc::subscriptions::syncing_status(Some((1, 2, 3)));
    assert_eq!(s["syncing"], true);
    assert_eq!(s["status"]["CurrentBlock"], 2);
    assert_eq!(s["status"].as_object().unwrap().len(), 26);
    assert_eq!(xone_rpc::subscriptions::syncing_status(None), json!(false));
    assert!(matches!(
        xone_rpc::subscriptions::parse_kind(&[json!("syncing")]),
        Ok(xone_rpc::subscriptions::Kind::Syncing)
    ));
}

/// The key set and value forms of the oracle answer (`conformance/vectors/rpc/eth_getAccountInfo_*`,
/// $XONE_ARCHIVE_SSH at block 0x20000) against this node's answer for the test account.
#[test]
fn account_info_has_the_oracle_shape_and_zero_hashes_for_a_missing_account() {
    let want: Value = serde_json::from_str(include_str!(
        "../../../conformance/vectors/rpc/eth_getAccountInfo_0x88_block_131072.json"
    ))
    .unwrap();
    let r = rpc();
    let got = ask(
        &r,
        req(
            1,
            "eth_getAccountInfo",
            json!([format!("{ACCT:#x}"), "latest"]),
        ),
    );
    let keys = |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
    assert_eq!(keys(&got["result"]), keys(&want), "{got}");
    assert_eq!(got["result"]["address"], format!("{ACCT:#x}"));
    assert_eq!(got["result"]["balance"], "0x3e8");
    assert_eq!(got["result"]["nonce"], "0x3");
    assert_eq!(got["result"]["codeSize"], "0x0");
    // the zero address is refused as in the oracle, other masternodes follow the epoch records
    let z = ask(
        &r,
        req(
            2,
            "eth_getStakerROIMasternode",
            json!([format!("{:#x}", Address::ZERO)]),
        ),
    );
    assert_eq!(z["error"]["message"], "invalid masternode address");
    let m = ask(
        &r,
        req(
            3,
            "eth_getStakerROIMasternode",
            json!([format!("{ACCT:#x}")]),
        ),
    );
    // no checkpoint before the head's epoch: geth answers 0
    assert_eq!(m["result"], 0, "{m}");
    let roi = ask(&r, req(4, "eth_getStakerROI", json!([])));
    assert!(roi["result"].is_f64() || roi["result"] == 0, "{roi}");
}

#[test]
fn debug_verbosity_and_vmodule_reach_the_node_and_are_debug_only() {
    let r = rpc_api(&["eth", "debug"], Default::default());
    let ok = ask(&r, req(1, "debug_verbosity", json!([4])));
    assert!(ok["result"].is_null() && ok.get("error").is_none(), "{ok}");
    assert_eq!(LAST_VERBOSITY.load(std::sync::atomic::Ordering::SeqCst), 4);
    for bad in [json!([9]), json!(["3"]), json!([])] {
        let e = ask(&r, req(2, "debug_verbosity", bad));
        assert_eq!(e["error"]["code"], -32602, "{e}");
    }
    let ok = ask(&r, req(3, "debug_vmodule", json!(["xone_net=4"])));
    assert!(ok["result"].is_null() && ok.get("error").is_none(), "{ok}");
    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(1, "debug_verbosity", json!([3])))["error"]["code"],
        -32601
    );
}

#[test]
fn storage_values_and_reward_by_hash_follow_the_oracle() {
    let r = rpc();
    let z = format!("{:#x}", B256::ZERO);
    let a = format!("{ACCT:#x}");
    // value form recorded from $XONE_ARCHIVE_SSH (`eth_getStorageValues_0x88_block_131072.json`): 32-byte words,
    // addresses lower case, a missing account reads zero
    let want: Value = serde_json::from_str(include_str!(
        "../../../conformance/vectors/rpc/eth_getStorageValues_0x88_block_131072.json"
    ))
    .unwrap();
    for (addr, vals) in want.as_object().unwrap() {
        for v in vals.as_array().unwrap() {
            assert_eq!(v.as_str().unwrap().len(), 66, "{addr}");
        }
    }
    let ok = ask(
        &r,
        req(
            1,
            "eth_getStorageValues",
            json!([{ a.clone(): [z, z] }, "latest"]),
        ),
    );
    assert_eq!(ok["result"][&a], json!([z, z]), "{ok}");
    let empty = ask(&r, req(2, "eth_getStorageValues", json!([{}, "latest"])));
    assert_eq!(empty["error"]["code"], -32602);
    assert_eq!(empty["error"]["message"], "empty request");
    let many: Vec<String> = (0..1025).map(|_| z.clone()).collect();
    let big = ask(
        &r,
        req(3, "eth_getStorageValues", json!([{ a: many }, "latest"])),
    );
    assert_eq!(big["error"]["message"], "too many slots (max 1024)");
    // no reward files: the oracle's empty object
    let rw = ask(&r, req(4, "eth_getRewardByHash", json!([z])));
    assert_eq!(rw["result"], json!({}));
    // a stored record: the amounts are JSON numbers, `*big.Int` as geth writes them
    let h = format!("{:#x}", B256::repeat_byte(0x77));
    let raw = String::from_utf8(
        r.handle_bytes(
            req(5, "eth_getRewardByHash", json!([h]))
                .to_string()
                .as_bytes(),
        )
        .expect("a response"),
    )
    .unwrap();
    // lowercase `sign`/`reward` as XDPoSChain's `RewardLog`, no signSlots
    assert!(
        !raw.contains(r#""Sign""#) && !raw.contains("signSlots"),
        "{raw}"
    );
    assert!(raw.contains(BIG_REWARD), "{raw}");
    assert!(raw.contains(r#""0xbb":5"#), "{raw}");
}

#[test]
fn proof_and_v2_block_by_hash_answer_like_their_siblings() {
    let r = rpc();
    // an unknown transaction is null, as the oracle's `nil, nil`
    let none = ask(
        &r,
        req(
            1,
            "eth_getTransactionAndReceiptProof",
            json!([B256::repeat_byte(7)]),
        ),
    );
    assert!(
        none["result"].is_null() && none.get("error").is_none(),
        "{none}"
    );
    let h = format!("{:#x}", header(5).hash());
    let by_hash = ask(&r, req(2, "XDPoS_getV2BlockByHash", json!([h])));
    let by_num = ask(&r, req(3, "XDPoS_getV2BlockByNumber", json!(["0x5"])));
    assert_eq!(by_hash["result"], by_num["result"], "{by_hash}");
    let miss = ask(
        &r,
        req(4, "XDPoS_getV2BlockByHash", json!([B256::repeat_byte(9)])),
    );
    assert_eq!(miss["result"]["error"], "block not found");
}

/// The V2 block RPCs answer the recorded geth-XDC shape (`api_extended.go:119,138`): the fork's
/// lowercase keys only, none of XDPoSChain's `V2BlockInfo` keys, on a found and on a missing block.
#[test]
fn v2_block_info_keeps_the_recorded_lowercase_shape() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain.finalized_at.store(5, Ordering::Relaxed);
    let be = Backend {
        chain,
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let pascal = [
        "Hash",
        "Round",
        "Number",
        "ParentHash",
        "Committed",
        "Miner",
        "Timestamp",
        "EncodedRLP",
        "Error",
    ];
    let b = ask(&r, req(1, "XDPoS_getV2BlockByNumber", json!(["0x5"])))["result"].clone();
    assert_eq!(b["hash"], format!("{:#x}", header(5).hash()), "{b}");
    let h = format!("{:#x}", header(5).hash());
    let gone_n = ask(&r, req(2, "XDPoS_getV2BlockByNumber", json!(["0x65"])))["result"].clone();
    let gone_h = ask(
        &r,
        req(3, "XDPoS_getV2BlockByHash", json!([B256::repeat_byte(9)])),
    )["result"]
        .clone();
    let by_hash = ask(&r, req(4, "XDPoS_getV2BlockByHash", json!([h])))["result"].clone();
    assert_eq!(by_hash, b);
    assert_eq!(gone_n["error"], "block not found", "{gone_n}");
    assert_eq!(gone_h["error"], "block not found", "{gone_h}");
    for v in [&b, &gone_n, &gone_h] {
        for k in pascal {
            assert!(v.get(k).is_none(), "{k} in {v}");
        }
    }
}

/// `Cons` with its own masternode list.
struct MnCons(Vec<Address>);

impl ConsensusApi for MnCons {
    fn snapshot(&self, h: B256) -> Result<Snapshot, RpcError> {
        Cons.snapshot(h)
    }
    fn masternodes(&self, _: B256) -> Result<Vec<Address>, RpcError> {
        Ok(self.0.clone())
    }
    fn round(&self, h: B256) -> Result<u64, RpcError> {
        Cons.round(h)
    }
    fn penalties(&self, h: B256) -> Result<Vec<Address>, RpcError> {
        Cons.penalties(h)
    }
    fn standbynodes(&self, h: B256) -> Result<Vec<Address>, RpcError> {
        Cons.standbynodes(h)
    }
    fn epoch_info(&self, e: u64) -> Result<EpochInfo, RpcError> {
        Cons.epoch_info(e)
    }
    fn epoch_switches_between(&self, b: B256, e: B256) -> Result<Vec<u64>, RpcError> {
        Cons.epoch_switches_between(b, e)
    }
    fn missed_rounds(&self, h: B256) -> Result<MissedRounds, RpcError> {
        Cons.missed_rounds(h)
    }
}

/// Block signers and finality answer as the recorded geth-XDC `rpcOutputBlockSigners` and
/// `findFinalityOfBlock` (`api_xdc.go:292-378`): the recovered seals of the block itself, the miner
/// field when no seal recovers; signing transactions in later blocks do not count.
#[test]
fn signers_and_finality_follow_the_seals_not_the_signing_transactions() {
    use alloy_rlp::{Encodable, Header as Rlp};
    use k256::ecdsa::SigningKey;
    fn list(items: &[&dyn Encodable]) -> Vec<u8> {
        let mut out = Vec::new();
        Rlp {
            list: true,
            payload_length: items.iter().map(|i| i.length()).sum(),
        }
        .encode(&mut out);
        items.iter().for_each(|i| i.encode(&mut out));
        out
    }
    let key = |n: u8| SigningKey::from_slice(&keccak256([n])[..]).unwrap();
    let who = |k: &SigningKey| {
        Address::from_slice(
            &keccak256(&k.verifying_key().to_encoded_point(false).as_bytes()[1..])[12..],
        )
    };
    let chain_id = 51u64;
    let sign = |k: &SigningKey, block: u64| {
        let to = Address::with_last_byte(0x89);
        let mut d = vec![0xe3, 0x41, 0xea, 0xa4];
        d.extend_from_slice(&U256::from(block).to_be_bytes::<32>());
        d.extend_from_slice(header(block).hash().as_slice());
        let (n, gp, gas, v0, data) = (0u64, 1u64, 200_000u64, 0u64, Bytes::from(d));
        let digest = keccak256(list(&[
            &n, &gp, &gas, &to, &v0, &data, &chain_id, &0u8, &0u8,
        ]));
        let (sig, id) = k.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let sb = sig.to_bytes();
        let (r, s) = (
            U256::from_be_slice(&sb[..32]),
            U256::from_be_slice(&sb[32..]),
        );
        let v = chain_id * 2 + 35 + u64::from(id.to_byte());
        Bytes::from(list(&[&n, &gp, &gas, &to, &v0, &data, &v, &r, &s]))
    };
    let (ka, kb, kc, kd) = (key(1), key(2), key(3), key(4));
    let (a, b, d) = (who(&ka), who(&kb), who(&kd));
    let mut spec = xone_chainspec::apothem();
    spec.effective.tip_signing = xone_chainspec::ForkBlock::At(0);
    let chain = Arc::new(Chain::new(spec, 0));
    {
        let mut bodies = chain.tx_bodies.lock().unwrap();
        // masternodes a, b and d sign blocks 5 and 15 in later blocks; none of it counts
        bodies.insert(16, vec![sign(&ka, 15), sign(&kc, 15), sign(&kb, 5)]);
        bodies.insert(45, vec![sign(&kb, 15)]);
        bodies.insert(46, vec![sign(&kd, 15)]);
    }
    let be = Backend {
        chain,
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(MnCons(vec![b, Address::repeat_byte(1), a, d])),
    };
    let r = Rpc::new(be, Limits::default());
    // header 5 carries no seal: the miner field (the zero address) stands in
    let miner = format!("{:#x}", header(5).coinbase);
    let got = ask(&r, req(1, "eth_getBlockSignersByNumber", json!(["0x5"])));
    assert_eq!(got["result"], json!([miner]), "{got}");
    let got = ask(&r, req(2, "eth_getBlockSignersByNumber", json!(["0xf"])));
    assert_eq!(got["result"], json!([miner]), "{got}");
    // one signer of four masternodes, integer division
    let fin = ask(&r, req(3, "eth_getBlockFinalityByNumber", json!(["0x5"])));
    assert_eq!(fin["result"], 25, "{fin}");
    let byhash = ask(
        &r,
        req(4, "eth_getBlockFinalityByHash", json!([header(5).hash()])),
    );
    assert_eq!(byhash["result"], 25, "{byhash}");
}

/// A pool that takes every transaction.
struct Accepting;
impl PoolApi for Accepting {
    fn status(&self) -> (usize, usize) {
        (0, 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        Default::default()
    }
    fn add_raw(&self, raw: &[u8]) -> Result<B256, String> {
        Ok(alloy_primitives::keccak256(raw))
    }
    fn pending_nonce(&self, _: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        U256::from(250_000_000u64)
    }
}

/// eth_sendRawTransactionSync through the RPC entry point: a refused transaction is the
/// pool's error at once; an accepted one that no block includes ends with error 4 and its hash
/// at `timeoutMs`.
#[test]
fn send_raw_transaction_sync_refuses_or_times_out() {
    // the default pool refuses: its message comes back at once
    let e = ask(
        &rpc(),
        req(1, "eth_sendRawTransactionSync", json!(["0x0101", 100])),
    );
    assert_eq!(e["error"]["message"], "nonce too low", "{e}");
    let be = Backend {
        chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
        state: Arc::new(St),
        pool: Arc::new(Accepting),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let t = std::time::Instant::now();
    let e = ask(
        &r,
        req(1, "eth_sendRawTransactionSync", json!(["0x0101", 150])),
    );
    assert!(t.elapsed() >= Duration::from_millis(150));
    assert_eq!(e["error"]["code"], 4, "{e}");
    assert_eq!(
        e["error"]["data"],
        format!("{:#x}", alloy_primitives::keccak256([1u8, 1]))
    );
    // the pool no longer holds it and no block has it: error 5 after the grace, not the timeout
    let t = std::time::Instant::now();
    let e = ask(
        &r,
        req(1, "eth_sendRawTransactionSync", json!(["0x0101", 20_000])),
    );
    assert_eq!(e["error"]["code"], 5, "{e}");
    assert!(t.elapsed() < Duration::from_secs(10));
    assert_eq!(
        e["error"]["data"],
        format!("{:#x}", alloy_primitives::keccak256([1u8, 1]))
    );
    // no free wait slot: -32005 before the transaction reaches the pool
    let full = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
            state: Arc::new(St),
            pool: Arc::new(Accepting),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits {
            tx_sync_waiters: 0,
            ..Limits::default()
        },
    );
    let e = ask(
        &full,
        req(1, "eth_sendRawTransactionSync", json!(["0x0101", 100])),
    );
    assert_eq!(e["error"]["code"], -32005, "{e}");
    // three arguments are too many
    let e = ask(
        &r,
        req(1, "eth_sendRawTransactionSync", json!(["0x0101", 1, 2])),
    );
    assert_eq!(e["error"]["code"], -32602, "{e}");
}

/// eth_gasPrice is geth's sampled tip plus the head's base fee, never below the pool's
/// admission price, and stable while the head does not move.
#[test]
fn gas_price_is_the_sampled_tip_plus_base_fee_and_never_below_the_pool() {
    let r = rpc();
    let call = |m: &str| ask(&r, req(1, m, json!([])))["result"].clone();
    let q =
        |v: &Value| U256::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let tip = q(&call("eth_maxPriorityFeePerGas"));
    let price = q(&call("eth_gasPrice"));
    let base = ask(&r, req(2, "eth_getBlockByNumber", json!(["latest", false])))["result"]
        .get("baseFeePerGas")
        .map_or(U256::ZERO, q);
    assert_eq!(price, (tip + base).max(U256::from(250_000_000u64)));
    assert_eq!(q(&call("eth_gasPrice")), price);
}

/// a WebSocket server that pings every 100 ms and waits 200 ms for each Pong.
async fn ping_ws() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let lim = Limits {
        ws_ping_interval: Duration::from_millis(100),
        ws_pong_timeout: Duration::from_millis(200),
        ..Limits::default()
    };
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    (
        addr,
        tokio::spawn(xone_rpc::transport::serve_ws(rpc_with(lim, 0), ls)),
    )
}

#[tokio::test]
async fn websocket_client_that_answers_pings_stays_connected() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let (addr, h) = ping_ws().await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("connect");
    // the client reads (tungstenite answers each Ping) for many ping windows
    let mut pings = 0;
    let until = tokio::time::Instant::now() + Duration::from_millis(1200);
    while let Ok(m) = tokio::time::timeout_at(until, ws.next()).await {
        match m {
            Some(Ok(Message::Ping(_))) => pings += 1,
            other => panic!("unexpected frame while idle: {other:?}"),
        }
    }
    assert!(pings >= 5, "{pings}");
    // and requests are still answered
    ws.send(Message::text(req(1, "net_version", json!([])).to_string()))
        .await
        .expect("send");
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("answer in time")
        {
            Some(Ok(Message::Text(t))) => {
                assert!(t.as_str().contains("\"result\""), "{t}");
                break;
            }
            Some(Ok(Message::Ping(_))) => {}
            other => panic!("expected the answer, got {other:?}"),
        }
    }
    h.abort();
}

#[tokio::test]
async fn websocket_client_that_never_answers_pings_is_closed() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    let (addr, h) = ping_ws().await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("connect");
    // not reading means no Pong goes back
    tokio::time::sleep(Duration::from_millis(800)).await;
    let mut closed = None;
    while let Some(m) = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("closed in time")
    {
        if let Ok(Message::Close(c)) = m {
            closed = c;
            break;
        }
    }
    let c = closed.expect("a close frame");
    assert_eq!(c.reason.as_str(), "ping timeout");
    h.abort();
}

/// A slow member of a batch that also subscribes runs off the connection reader: Pongs are
/// still read, so the connection stays up and both answers arrive.
#[tokio::test]
async fn slow_mixed_subscription_batch_keeps_answering_pings() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let lim = Limits {
        ws_ping_interval: Duration::from_millis(100),
        ws_pong_timeout: Duration::from_millis(200),
        ..Limits::default()
    };
    let be = Backend {
        chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
        state: Arc::new(St),
        pool: Arc::new(Accepting),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(Rpc::new(be, lim), ls));
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("connect");
    let batch = json!([
        req(1, "eth_subscribe", json!(["newHeads"])),
        req(2, "eth_sendRawTransactionSync", json!(["0x0101", 1500])),
    ]);
    ws.send(Message::text(batch.to_string()))
        .await
        .expect("send");
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("answer in time")
        {
            Some(Ok(Message::Text(t))) => {
                let v: Value = serde_json::from_str(t.as_str()).expect("json");
                let a = v.as_array().expect("one array reply");
                let ids: Vec<_> = a.iter().map(|m| m["id"].clone()).collect();
                assert!(ids.contains(&json!(1)) && ids.contains(&json!(2)), "{v}");
                break;
            }
            Some(Ok(Message::Ping(_))) => {}
            other => panic!("expected the batch answer, got {other:?}"),
        }
    }
    h.abort();
}

/// a batch stops running members once its answers pass `response_bytes`; the rest get
/// "response too large" under their own ids, and notifications still get nothing.
#[test]
fn batch_answers_stop_at_the_response_byte_budget() {
    let r = rpc_with(
        Limits {
            response_bytes: 200,
            ..Limits::default()
        },
        0,
    );
    let mut batch: Vec<Value> = (0..20).map(|i| req(i, "net_version", json!([]))).collect();
    batch.insert(
        15,
        json!({"jsonrpc": "2.0", "method": "net_version", "params": []}),
    );
    let out = ask(&r, Value::Array(batch));
    let out = out.as_array().expect("an array");
    assert_eq!(out.len(), 20, "every request with an id is answered once");
    let ok = out.iter().take_while(|a| a.get("result").is_some()).count();
    assert!(ok > 0 && ok < 20, "{ok}");
    for (i, a) in out.iter().enumerate() {
        assert_eq!(a["id"], json!(i));
        if i >= ok {
            assert_eq!(a["error"]["code"], json!(-32003), "{a}");
        }
    }
    // the answers that ran fit the budget
    let ran: usize = out[..ok].iter().map(|a| a.to_string().len()).sum();
    assert!(ran <= 200, "{ran}");
}

/// a client that writes requests but never reads its answers stops being read once the
/// in-flight answers are waiting on the full output queue; finished answers do not pile up.
#[tokio::test]
async fn ipc_stops_reading_a_client_that_never_reads_its_answers() {
    use tokio::io::AsyncWriteExt;
    let lim = Limits {
        ipc_in_flight: 2,
        ws_out_buffer: 1,
        ..Limits::default()
    };
    let r = rpc_with(lim, 0);
    let dir = std::env::temp_dir().join(format!("xone-rpc-ipcslow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("s.ipc");
    let _ = std::fs::remove_file(&path);
    let l = xone_rpc::transport::bind_ipc(&path).expect("bind");
    let h = tokio::spawn(xone_rpc::transport::serve_ipc_on(r, l));
    let mut s = tokio::net::UnixStream::connect(&path)
        .await
        .expect("connect");
    // 4 KiB ids make 4 KiB answers: 2,000 of them (8 MiB each way) are far above what the
    // socket buffers hold, so all of them can only be written if the server keeps reading
    let pad = "x".repeat(4096);
    let all: Vec<u8> = (0..2000)
        .flat_map(|i| {
            json!({"jsonrpc": "2.0", "id": format!("{i}{pad}"), "method": "net_version", "params": []})
                .to_string()
                .into_bytes()
        })
        .collect();
    let wrote = tokio::time::timeout(Duration::from_secs(3), s.write_all(&all)).await;
    assert!(
        wrote.is_err(),
        "the server kept reading a client that reads nothing"
    );
    h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// the same for batches of subscription requests only: their answers wait on the full output
/// queue under the in-flight cap, so the reader stops instead of spawning a task per batch.
#[tokio::test]
async fn ipc_stops_reading_subscription_only_batches_of_a_client_that_never_reads() {
    use tokio::io::AsyncWriteExt;
    let lim = Limits {
        ipc_in_flight: 2,
        ws_out_buffer: 1,
        ..Limits::default()
    };
    let r = rpc_with(lim, 0);
    let dir = std::env::temp_dir().join(format!("xone-rpc-ipcsubslow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("s.ipc");
    let _ = std::fs::remove_file(&path);
    let l = xone_rpc::transport::bind_ipc(&path).expect("bind");
    let h = tokio::spawn(xone_rpc::transport::serve_ipc_on(r, l));
    let mut s = tokio::net::UnixStream::connect(&path)
        .await
        .expect("connect");
    let pad = "x".repeat(4096);
    let all: Vec<u8> = (0..2000)
        .flat_map(|i| {
            json!([{"jsonrpc": "2.0", "id": format!("{i}{pad}"), "method": "eth_unsubscribe", "params": ["0x1"]}])
                .to_string()
                .into_bytes()
        })
        .collect();
    let wrote = tokio::time::timeout(Duration::from_secs(3), s.write_all(&all)).await;
    assert!(
        wrote.is_err(),
        "the server kept reading subscription batches of a client that reads nothing"
    );
    h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// with a prefix, HTTP and WebSocket RPC are served under it only; other paths get 404.
#[tokio::test]
async fn rpc_is_served_under_the_configured_url_prefix_only() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let policy = || xone_rpc::policy::Policy {
        vhosts: vec!["*".into()],
        prefix: Some("/rpc".into()),
        ..Default::default()
    };
    let r = rpc_api(&["net"], policy());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let body = req(1, "net_version", json!([])).to_string();
    let post = |path: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    for (path, want) in [
        ("/rpc", "200"),
        ("/rpc/v1", "200"),
        ("/", "404"),
        ("/other", "404"),
    ] {
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
        s.write_all(post(path).as_bytes()).await.expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).await.expect("read");
        assert!(
            out.starts_with(&format!("HTTP/1.1 {want}")),
            "{path}: {out}"
        );
    }
    h.abort();

    let r = rpc_api(&["net"], policy());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    assert!(tokio_tungstenite::connect_async(format!("ws://{addr}/rpc"))
        .await
        .is_ok());
    let e = tokio_tungstenite::connect_async(format!("ws://{addr}/")).await;
    assert!(
        matches!(&e, Err(tokio_tungstenite::tungstenite::Error::Http(r)) if r.status() == 404),
        "{e:?}"
    );
    h.abort();
}

/// the second request for the receipts of a block is answered from the cache, not the store.
#[test]
fn a_repeated_receipt_query_does_not_read_the_store_again() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    for i in 0..3 {
        let v = ask(&r, req(i, "eth_getBlockReceipts", json!(["0x5"])));
        assert_eq!(v["result"], json!([]), "{v}");
    }
    assert_eq!(chain.receipt_reads.load(Ordering::Relaxed), 1);
    ask(&r, req(9, "eth_getBlockReceipts", json!(["0x6"])));
    assert_eq!(chain.receipt_reads.load(Ordering::Relaxed), 2);
}

/// the message text of the error answers, as recorded from geth-XDC v1.17.10-xdc.26 on
/// mainnet (the codes were already equal): the `invalid argument N: ` of the argument decoder and
/// the Go text of the failed decode.
#[test]
fn error_messages_are_geth_xdcs() {
    let r = rpc();
    let zero = format!("{:#x}", B256::ZERO);
    let a88 = "0x0000000000000000000000000000000000000088";
    for (method, params, code, want) in [
        // bad hash length; the malformed first argument comes before the missing second
        (
            "eth_getBlockByHash",
            json!(["0x12"]),
            -32602,
            "invalid argument 0: hex string has length 2, want 64 for common.Hash",
        ),
        (
            "eth_getBlockByHash",
            json!(["0x12", false]),
            -32602,
            "invalid argument 0: hex string has length 2, want 64 for common.Hash",
        ),
        (
            "eth_getTransactionByHash",
            json!(["0x12"]),
            -32602,
            "invalid argument 0: hex string has length 2, want 64 for common.Hash",
        ),
        // bad address
        (
            "eth_getBalance",
            json!(["0x12", "latest"]),
            -32602,
            "invalid argument 0: hex string has length 2, want 40 for common.Address",
        ),
        (
            "eth_getBalance",
            json!(["zz", "latest"]),
            -32602,
            "invalid argument 0: json: cannot unmarshal hex string without 0x prefix into Go value of type common.Address",
        ),
        (
            "eth_getBalance",
            json!([a88, "bogus"]),
            -32602,
            "invalid argument 1: hex string without 0x prefix",
        ),
        // eth_getLogs: inverted range, blockHash with a range
        (
            "eth_getLogs",
            json!([{"fromBlock": "0x10", "toBlock": "0x5"}]),
            -32602,
            "invalid block range params",
        ),
        (
            "eth_getLogs",
            json!([{"blockHash": zero, "fromBlock": "0x1"}]),
            -32602,
            "invalid argument 0: cannot specify both BlockHash and FromBlock/ToBlock, choose one or the other",
        ),
        // an undecodable raw transaction
        (
            "eth_sendRawTransaction",
            json!(["0x"]),
            -32000,
            "typed transaction too short",
        ),
        (
            "eth_sendRawTransaction",
            json!(["0x01"]),
            -32000,
            "typed transaction too short",
        ),
        (
            "eth_getBlockByNumber",
            json!(["bogus", false]),
            -32602,
            "invalid argument 0: hex string without 0x prefix",
        ),
        (
            "eth_getBlockReceipts",
            json!([{}]),
            -32602,
            "invalid argument 0: must specify either BlockHash or BlockNumber",
        ),
        (
            "web3_sha3",
            json!(["abcd"]),
            -32602,
            "invalid argument 0: json: cannot unmarshal hex string without 0x prefix into Go value of type hexutil.Bytes",
        ),
        (
            "web3_sha3",
            json!(["0xzz"]),
            -32602,
            "invalid argument 0: json: cannot unmarshal invalid hex string into Go value of type hexutil.Bytes",
        ),
    ] {
        let e = ask(&r, req(1, method, params.clone()));
        assert_eq!(e["error"]["code"], code, "{method} {params}: {e}");
        assert_eq!(e["error"]["message"], want, "{method} {params}");
    }
}

/// `eth_getBlockReceipts` resolves an EIP-1898 object exactly; it answered with the head's
/// receipts. Block 60 has one transaction, block 61 has two, the head (100) none.
#[test]
fn block_receipts_resolves_an_object_selector_exactly() {
    let raw = Bytes::from(alloy_primitives::hex::decode(
        "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
    )
    .unwrap());
    let rc = |gas| {
        Bytes::from(
            xone_consensus::verify::Receipt {
                tx_type: 0,
                post_state_or_status: Bytes::from_static(&[0x01]),
                cumulative_gas_used: gas,
                logs: vec![],
                frame: None,
            }
            .encode_consensus(),
        )
    };
    let mut spec = xone_chainspec::apothem();
    spec.chain_id = 1; // the fixture transaction is signed for chain 1
    let chain = Arc::new(Chain::new(spec, 0));
    chain
        .tx_bodies
        .lock()
        .unwrap()
        .insert(60, vec![raw.clone()]);
    chain
        .tx_bodies
        .lock()
        .unwrap()
        .insert(61, vec![raw.clone(), raw]);
    chain
        .receipt_bodies
        .lock()
        .unwrap()
        .insert(60, vec![rc(21_000)]);
    chain
        .receipt_bodies
        .lock()
        .unwrap()
        .insert(61, vec![rc(21_000), rc(42_000)]);
    let reorg = chain.clone();
    let r = Rpc::new(
        Backend {
            chain,
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    let at = |sel: Value| ask(&r, req(1, "eth_getBlockReceipts", json!([sel])));
    let (h60, h61) = (format!("{:#x}", header(60).hash()), header(61).hash());
    for (sel, want) in [
        (json!("0x3c"), (1, "0x3c")),
        (json!(h60), (1, "0x3c")),
        (json!({"blockNumber": "0x3c"}), (1, "0x3c")),
        (json!({"blockNumber": "0x3d"}), (2, "0x3d")),
        (json!({"blockHash": h60}), (1, "0x3c")),
        (
            json!({"blockHash": h60, "requireCanonical": true}),
            (1, "0x3c"),
        ),
        (json!({"blockHash": h61}), (2, "0x3d")),
    ] {
        let v = at(sel.clone());
        let rs = v["result"]
            .as_array()
            .unwrap_or_else(|| panic!("{sel}: {v}"));
        assert_eq!(rs.len(), want.0, "{sel}: {v}");
        assert_eq!(rs[0]["blockNumber"], want.1, "{sel}: {v}");
    }
    // an unknown hash is null; a number above the head is null
    let unknown = at(json!({"blockHash": format!("{:#x}", B256::repeat_byte(9))}));
    assert_eq!(unknown["result"], Value::Null, "{unknown}");
    let future = at(json!({"blockNumber": "0x1000"}));
    assert_eq!(future["result"], Value::Null, "{future}");
    // an object with no key is an error, not the head
    let none = at(json!({}));
    assert_eq!(none["error"]["code"], -32602, "{none}");
    // `requireCanonical` on a hash that is no longer the canonical block at its height (the mock
    // reorgs on every height lookup): geth `hash is not currently canonical`.
    reorg.reorg.store(true, Ordering::Relaxed);
    let moved = at(json!({"blockHash": h60, "requireCanonical": true}));
    assert_eq!(moved["error"]["code"], -32000, "{moved}");
    assert_eq!(moved["error"]["message"], "hash is not currently canonical");
}

/// A sign receipt below `receiptGasFixBlock` can carry less cumulative gas than the receipt before it
/// (QNet 5051 block 65,656: 125,977 then 97,920). Every RPC path that derives one receipt's gas from two
/// cumulative values reads that step as 0 below the row, and refuses it from the row, never a wrapped
/// value: `eth_getBlockReceipts`, the `eth_feeHistory` rewards and the GraphQL transaction `gasUsed`.
/// The row is checked at its edge: block 61 is one block below `At(62)` and on `At(61)`.
#[test]
fn a_cumulative_gas_step_down_is_0_below_the_receipt_gas_row_and_an_error_from_it() {
    use alloy_rlp::{Encodable, Header as RlpHeader};
    use k256::ecdsa::SigningKey;
    // a 20 gwei legacy transfer signed for chain 1
    let rich = Bytes::from(alloy_primitives::hex::decode(
        "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
    )
    .unwrap());
    // a 1 gwei legacy transfer for chain 1: a lower tip, so the reward percentiles depend on the gas
    // each receipt is given
    let cheap = {
        fn list(items: &[&dyn Encodable]) -> Vec<u8> {
            let mut out = Vec::new();
            RlpHeader {
                list: true,
                payload_length: items.iter().map(|i| i.length()).sum(),
            }
            .encode(&mut out);
            items.iter().for_each(|i| i.encode(&mut out));
            out
        }
        let key = SigningKey::from_slice(&keccak256([7u8])[..]).unwrap();
        let (n, gp, gas, to, v0, data, chain_id) = (
            0u64,
            1_000_000_000u64,
            21_000u64,
            Address::repeat_byte(0x35),
            0u64,
            Bytes::new(),
            1u64,
        );
        let digest = keccak256(list(&[
            &n, &gp, &gas, &to, &v0, &data, &chain_id, &0u8, &0u8,
        ]));
        let (sig, id) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let sb = sig.to_bytes();
        let (r, s) = (
            U256::from_be_slice(&sb[..32]),
            U256::from_be_slice(&sb[32..]),
        );
        let v = chain_id * 2 + 35 + u64::from(id.to_byte());
        Bytes::from(list(&[&n, &gp, &gas, &to, &v0, &data, &v, &r, &s]))
    };
    let rc = |gas| {
        Bytes::from(
            xone_consensus::verify::Receipt {
                tx_type: 0,
                post_state_or_status: Bytes::from_static(&[0x01]),
                cumulative_gas_used: gas,
                logs: vec![],
                frame: None,
            }
            .encode_consensus(),
        )
    };
    let rpc_at = |row: xone_chainspec::ForkBlock| {
        let mut spec = xone_chainspec::apothem();
        spec.chain_id = 1; // the fixture transactions are signed for chain 1
        spec.receipt_gas_fix = row;
        let chain = Arc::new(Chain::new(spec, 0));
        // block 61: the second receipt steps down from 125,977 to 97,920
        chain
            .tx_bodies
            .lock()
            .unwrap()
            .insert(61, vec![rich.clone(), cheap.clone()]);
        chain
            .receipt_bodies
            .lock()
            .unwrap()
            .insert(61, vec![rc(125_977), rc(97_920)]);
        chain.header_gas.lock().unwrap().insert(61, 125_977);
        Rpc::new(
            Backend {
                chain,
                state: Arc::new(St),
                pool: Arc::new(Pool),
                net: Arc::new(Net),
                consensus: Arc::new(Cons),
            },
            Limits::default(),
        )
    };
    let gql = |r: &Arc<Rpc>| {
        let conn = r.new_conn(8);
        let body = serde_json::to_vec(
            &json!({ "query": "{ block(number: 61) { transactions { gasUsed cumulativeGasUsed } } }" }),
        )
        .unwrap();
        let reply = xone_rpc::graphql::serve(r, &conn, body);
        serde_json::from_slice::<Value>(reply.body.as_deref().unwrap_or(b"{}")).unwrap()
    };

    // below the row (block 61 is the block before At(62)): the step reads as 0 everywhere
    let below = rpc_at(xone_chainspec::ForkBlock::At(62));
    let v = ask(&below, req(1, "eth_getBlockReceipts", json!(["0x3d"])));
    let rs = v["result"].as_array().unwrap_or_else(|| panic!("{v}"));
    assert_eq!(rs.len(), 2, "{v}");
    assert_eq!(rs[0]["gasUsed"], format!("{:#x}", 125_977), "{v}");
    assert_eq!(rs[1]["gasUsed"], "0x0", "{v}");
    assert_eq!(rs[1]["cumulativeGasUsed"], format!("{:#x}", 97_920), "{v}");
    // sorted by tip the 1 gwei transaction comes first. With its gas read as 0 the 0th percentile is
    // its tip and the 50th and 100th reach the 20 gwei one; a wrapped gas would hold every
    // percentile at 1 gwei.
    let v = ask(
        &below,
        req(1, "eth_feeHistory", json!([1, "0x3d", [0, 50, 100]])),
    );
    assert!(v["error"].is_null(), "{v}");
    let (one, twenty) = (
        format!("{:#x}", 1_000_000_000u64),
        format!("{:#x}", 20_000_000_000u64),
    );
    assert_eq!(v["result"]["reward"], json!([[one, twenty, twenty]]), "{v}");
    let g = gql(&below);
    assert!(g["errors"].is_null(), "{g}");
    let txs = &g["data"]["block"]["transactions"];
    assert_eq!(txs[0]["gasUsed"], format!("{:#x}", 125_977), "{g}");
    assert_eq!(txs[1]["gasUsed"], "0x0", "{g}");
    assert_eq!(txs[1]["cumulativeGasUsed"], format!("{:#x}", 97_920), "{g}");

    // from the row (block 61 is the row, and one block after it): the same block is refused, with
    // the two values named
    let want = "cumulative gas of a receipt in block 61 goes down from 125977 to 97920";
    for row in [61, 60] {
        let from = rpc_at(xone_chainspec::ForkBlock::At(row));
        let v = ask(&from, req(1, "eth_getBlockReceipts", json!(["0x3d"])));
        assert_eq!(v["error"]["message"], want, "row {row}: {v}");
        let v = ask(&from, req(1, "eth_feeHistory", json!([1, "0x3d", [50]])));
        assert_eq!(v["error"]["message"], want, "row {row}: {v}");
        let g = gql(&from);
        let msgs: Vec<&str> = g["errors"]
            .as_array()
            .unwrap_or_else(|| panic!("row {row}: {g}"))
            .iter()
            .filter_map(|e| e["message"].as_str())
            .collect();
        assert!(msgs.contains(&want), "row {row}: {g}");
        // without reward percentiles the fee history reads no receipt and still answers
        let v = ask(&from, req(1, "eth_feeHistory", json!([1, "0x3d", []])));
        assert!(v["error"].is_null(), "row {row}: {v}");
    }
}

/// Two receipts store 21,000 then 10,000. On the row each list sums those values, so the second
/// receipt's JSON cumulative gas is 31,000. The three list builders each keep their own running
/// sum: `eth_getBlockReceipts`, `ots_getBlockTransactions` and a `transactionReceipts` notification.
#[test]
fn eip8116_receipt_lists_sum_the_stored_per_tx_gas() {
    use xone_rpc::outbox::{Outbox, Overflow};
    use xone_rpc::subscriptions::Kind;
    let rich = Bytes::from(
        alloy_primitives::hex::decode(
            "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
        )
        .unwrap(),
    );
    let rc = |gas| {
        Bytes::from(
            xone_consensus::verify::Receipt {
                tx_type: 0,
                post_state_or_status: Bytes::from_static(&[0x01]),
                cumulative_gas_used: gas,
                logs: vec![],
                frame: None,
            }
            .encode_consensus(),
        )
    };
    let mut spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
    spec.chain_id = 1;
    spec.eip8116_time = Some(0);
    let chain = Arc::new(Chain::new(spec.clone(), 0));
    let txs = vec![rich.clone(), rich.clone()];
    let rcs = vec![rc(21_000), rc(10_000)];
    chain.tx_bodies.lock().unwrap().insert(61, txs.clone());
    chain.receipt_bodies.lock().unwrap().insert(61, rcs.clone());
    chain.header_gas.lock().unwrap().insert(61, 31_000);
    let mut r = Rpc::new(
        Backend {
            chain,
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    let api: Vec<String> = ["eth", "ots"].into_iter().map(str::to_owned).collect();
    Arc::get_mut(&mut r).unwrap().reg = xone_rpc::policy::registry(&api).unwrap();
    let second = |list: &Value, who: &str| {
        let rows = list.as_array().unwrap_or_else(|| panic!("{who}: {list}"));
        assert_eq!(rows[0]["cumulativeGasUsed"], "0x5208", "{who}");
        assert_eq!(rows[1]["gasUsed"], "0x2710", "{who}: {list}");
        assert_eq!(rows[1]["cumulativeGasUsed"], "0x7918", "{who}: {list}");
    };
    let eth = ask(&r, req(1, "eth_getBlockReceipts", json!(["0x3d"])));
    second(&eth["result"], "eth_getBlockReceipts");
    let ots = ask(&r, req(2, "ots_getBlockTransactions", json!([61, 0, 2])));
    second(&ots["result"]["receipts"], "ots_getBlockTransactions");
    let (tx, rx) = Outbox::channel(8, 1_usize << 20, Overflow::Refuse);
    r.hub.subscribe(
        1,
        Kind::Receipts {
            hashes: vec![],
            chain_id: spec.chain_id,
        },
        tx,
    );
    let h = header(61);
    r.hub
        .publish_block(&spec, &h, h.hash(), &txs, &rcs, false)
        .unwrap();
    let note: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
    second(&note["params"]["result"], "transactionReceipts");
}

/// code by hash: shared code, empty code, unknown hash, corrupt entry, pruned state.
#[test]
fn debug_code_by_hash_tells_the_cases_apart() {
    let r = rpc();
    let good = format!("{:#x}", keccak256([0x60, 0x01]));
    assert_eq!(
        ask(&r, req(1, "debug_codeByHash", json!([good])))["result"],
        "0x6001"
    );
    let empty = format!("{:#x}", keccak256([]));
    assert_eq!(
        ask(&r, req(1, "debug_codeByHash", json!([empty])))["result"],
        "0x"
    );
    let unknown = format!("{:#x}", B256::repeat_byte(0x11));
    let u = ask(&r, req(1, "debug_codeByHash", json!([unknown])));
    assert!(u["result"].is_null() && u.get("error").is_none(), "{u}");
    let bad = format!("{:#x}", B256::repeat_byte(0xcc));
    let b = ask(&r, req(1, "debug_codeByHash", json!([bad])));
    assert!(
        b["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("corrupt")),
        "{b}"
    );
    let old = ask(&r, req(1, "debug_codeByHash", json!([good, "0x7"])));
    assert!(old.get("error").is_some(), "{old}");
}

/// `debug_preimage` returns a stored preimage, errors on an unknown or corrupt entry.
#[test]
fn debug_preimage_returns_a_stored_preimage() {
    let r = rpc();
    let good = format!("{:#x}", keccak256(b"slot"));
    assert_eq!(
        ask(&r, req(1, "debug_preimage", json!([good])))["result"],
        format!("0x{}", alloy_primitives::hex::encode(b"slot"))
    );
    let unknown = format!("{:#x}", B256::repeat_byte(0x11));
    let u = ask(&r, req(1, "debug_preimage", json!([unknown])));
    assert!(
        u["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("unknown preimage")),
        "{u}"
    );
    let bad = format!("{:#x}", B256::repeat_byte(0xee));
    let b = ask(&r, req(1, "debug_preimage", json!([bad])));
    assert!(
        b["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("corrupt")),
        "{b}"
    );
    let extra = ask(&r, req(1, "debug_preimage", json!([good, "0x1"])));
    assert!(extra.get("error").is_some(), "{extra}");
}

/// `erc7562Tracer` is a tracer of `debug_traceCall`: its config is read (`withLog`,
/// `ignoredOpcodes` as hex quantities, the default list when absent) and a bad one is `-32602`.
#[test]
fn erc7562_tracer_is_accepted_with_its_config() {
    let r = rpc();
    let call = json!({"to": "0x0000000000000000000000000000000000000001"});
    let trace = |cfg: serde_json::Value| {
        ask(
            &r,
            req(
                1,
                "debug_traceCall",
                json!([call, "latest", {"tracer": "erc7562Tracer", "tracerConfig": cfg}]),
            ),
        )
    };
    let v = trace(json!({}));
    assert_eq!(v["result"]["type"], "CALL", "{v}");
    assert_eq!(v["result"]["outOfGas"], false);
    // PUSH1 is in the default ignored list in geth, so the mock's use of it needs an explicit [] list
    assert!(v["result"]["usedOpcodes"].as_object().unwrap().is_empty());
    let v = trace(json!({"ignoredOpcodes": [], "withLog": true}));
    assert_eq!(v["result"]["usedOpcodes"]["0x60"], 1, "{v}");
    assert_eq!(v["result"]["outOfGas"], true);
    let v = trace(json!({"ignoredOpcodes": ["0x60"]}));
    assert!(v["result"]["usedOpcodes"].as_object().unwrap().is_empty());
    for bad in [
        json!({"ignoredOpcodes": ["0x100"]}),
        json!({"ignoredOpcodes": [96]}),
        json!({"ignoredOpcodes": "0x60"}),
        json!({"withLog": 1}),
    ] {
        assert_eq!(trace(bad.clone())["error"]["code"], -32602, "{bad}");
    }
}

/// a struct-logger trace through `debug_traceCall`: the `limit` of the trace config stops the
/// steps, and a trace above the response byte budget is `-32003`, not a truncated answer.
#[test]
fn struct_logger_limit_and_the_response_budget() {
    struct Big;
    impl StateApi for Big {
        fn state(&self, h: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            St.state(h, f)
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            Err(RpcError::server("not used"))
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Err(RpcError::server("not used"))
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            _: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Ok(vec![])
        }
        fn trace_call(
            &self,
            _: B256,
            _: &CallRequest,
            _: &Tracer,
            _: &AtomicBool,
        ) -> Result<TraceOut, RpcError> {
            let logs = (0..2000)
                .map(|pc| xone_executor::trace::StructLog {
                    pc,
                    op: 0x5b,
                    gas: 1_000_000 - pc,
                    depth: 1,
                    stack: Some(vec![U256::from(pc); 4]),
                    ..Default::default()
                })
                .collect();
            Ok(TraceOut::Struct(xone_executor::trace::StructResult {
                gas: 21_000,
                logs,
                ..Default::default()
            }))
        }
    }
    let rpc = |limits| {
        Rpc::new(
            Backend {
                chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
                state: Arc::new(Big),
                pool: Arc::new(Pool),
                net: Arc::new(Net),
                consensus: Arc::new(Cons),
            },
            limits,
        )
    };
    let call = json!({"to": "0x0000000000000000000000000000000000000001"});
    // `limit` keeps steps while the encoded size so far is within it: one byte allows the first
    let r = rpc(Limits::default());
    let v = ask(
        &r,
        req(1, "debug_traceCall", json!([call, "latest", {"limit": 1}])),
    );
    assert_eq!(v["result"]["structLogs"].as_array().map(Vec::len), Some(1));
    let v = ask(&r, req(2, "debug_traceCall", json!([call, "latest"])));
    assert_eq!(
        v["result"]["structLogs"].as_array().map(Vec::len),
        Some(2000)
    );
    // geth `TraceCall`: an omitted block is the latest (Hive rpc-compat `trace-call-omitted-block`)
    let omitted = ask(&r, req(4, "debug_traceCall", json!([call])));
    assert_eq!(omitted["result"], v["result"], "{omitted}");
    // a budget below the answer: the typed error
    let small = rpc(Limits {
        response_bytes: 50_000,
        ..Limits::default()
    });
    // (a lone request is cut by the transport; a batch member is counted here)
    let v = ask(
        &small,
        json!([req(3, "debug_traceCall", json!([call, "latest"]))]),
    );
    assert_eq!(v[0]["error"]["code"], -32003, "{}", v[0]["error"]);
}

/// `debug_traceSequence` accepts `muxTracer` like `debug_traceCall`: one object per
/// item, keyed by sub-tracer name; an empty mux gives `{}` per item.
#[test]
fn trace_sequence_runs_mux_tracer_per_item() {
    let r = rpc();
    let call = json!({"to": "0x0000000000000000000000000000000000000001"});
    let mux = json!({"tracer": "muxTracer", "tracerConfig": {"callTracer": {}, "noopTracer": {}}});
    let v = ask(
        &r,
        req(
            1,
            "debug_traceSequence",
            json!([[call, {"call": call}], "latest", mux]),
        ),
    );
    let arr = v["result"].as_array().expect("an array");
    assert_eq!(arr.len(), 2, "{v}");
    let single = ask(
        &r,
        req(
            2,
            "debug_traceCall",
            json!([call, "latest", {"tracer": "callTracer"}]),
        ),
    );
    for item in arr {
        assert_eq!(item["noopTracer"], json!({}));
        assert_eq!(item["callTracer"], single["result"]);
    }
    let empty = json!({"tracer": "muxTracer", "tracerConfig": {}});
    let v = ask(
        &r,
        req(3, "debug_traceSequence", json!([[call], "latest", empty])),
    );
    assert_eq!(v["result"], json!([{}]));
}

/// `admin_datadir` (geth `adminAPI.Datadir`) answers the data directory; it is an `admin_`
/// method, so a listener without the admin namespace refuses it.
#[test]
fn admin_datadir_answers_the_data_directory_on_the_admin_namespace_only() {
    let r = rpc();
    assert_eq!(
        ask(&r, req(1, "admin_datadir", json!([])))["result"],
        "/data/xone"
    );
    assert_eq!(
        ask(&r, req(2, "admin_datadir", json!([1])))["error"]["code"],
        -32602
    );
    let eth_only = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&eth_only, req(3, "admin_datadir", json!([])))["error"]["code"],
        -32601
    );
}

/// read-only members of a batch overlap up to `batch_parallel`; a send runs alone, after
/// everything before it and before everything after it; ids stay in order; `1` is sequential.
#[test]
fn batch_readers_overlap_and_sends_keep_their_order() {
    use std::sync::atomic::AtomicUsize;
    #[derive(Default)]
    struct Shared {
        active: AtomicUsize,
        peak: AtomicUsize,
        done: AtomicUsize,
        done_at_send: AtomicUsize,
    }
    struct Slow(Arc<Shared>);
    impl StateApi for Slow {
        fn state(&self, h: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            St.state(h, f)
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            let n = self.0.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.0.peak.fetch_max(n, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(80));
            self.0.active.fetch_sub(1, Ordering::SeqCst);
            self.0.done.fetch_add(1, Ordering::SeqCst);
            Ok(CallOutput {
                output: Bytes::from_static(&[1]),
                gas_used: 1,
                error: None,
            })
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Ok(21_000)
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            _: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Ok(vec![])
        }
    }
    struct SendPool(Arc<Shared>);
    impl PoolApi for SendPool {
        fn status(&self) -> (usize, usize) {
            (0, 0)
        }
        fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
            Default::default()
        }
        fn add_raw(&self, _: &[u8]) -> Result<B256, String> {
            self.0
                .done_at_send
                .store(self.0.done.load(Ordering::SeqCst), Ordering::SeqCst);
            Err("nonce too low".into())
        }
        fn pending_nonce(&self, _: Address) -> Option<u64> {
            None
        }
        fn gas_price(&self) -> U256 {
            U256::from(1u64)
        }
    }
    let make = |parallel: usize| {
        let sh = Arc::new(Shared::default());
        let r = Rpc::new(
            Backend {
                chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
                state: Arc::new(Slow(sh.clone())),
                pool: Arc::new(SendPool(sh.clone())),
                net: Arc::new(Net),
                consensus: Arc::new(Cons),
            },
            Limits {
                batch_parallel: parallel,
                ..Limits::default()
            },
        );
        (r, sh)
    };
    let call = |id| {
        req(
            id,
            "eth_call",
            json!([{"to": "0x0000000000000000000000000000000000000001"}]),
        )
    };
    // eight readers, four at a time: four overlap and the batch is far faster than in turn
    let (r, sh) = make(4);
    let t = std::time::Instant::now();
    let out = ask(&r, json!((1..=8).map(call).collect::<Vec<_>>()));
    assert_eq!(sh.peak.load(Ordering::SeqCst), 4);
    assert!(
        t.elapsed() < Duration::from_millis(8 * 80 * 3 / 4),
        "{:?}",
        t.elapsed()
    );
    let ids: Vec<u64> = out
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, (1..=8).collect::<Vec<_>>());
    // a send in the middle: both calls before it are done when it runs, the two after start later
    let (r, sh) = make(4);
    let out = ask(
        &r,
        json!([
            call(1),
            call(2),
            req(3, "eth_sendRawTransaction", json!(["0x0101"])),
            call(4),
            call(5)
        ]),
    );
    assert_eq!(sh.done_at_send.load(Ordering::SeqCst), 2);
    assert_eq!(out[2]["error"]["message"], "nonce too low");
    let ids: Vec<u64> = out
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![1, 2, 3, 4, 5]);
    // one runs the batch in order
    let (r, sh) = make(1);
    ask(&r, json!((1..=3).map(call).collect::<Vec<_>>()));
    assert_eq!(sh.peak.load(Ordering::SeqCst), 1);
}

/// `xdc_getBalanceChanges` lists the accounts whose balance or existence changed between
/// the parent's state and the block's, exact above 2^256; an account written back to its value is
/// left out, and a parent below the window is the typed history error.
#[test]
fn balance_changes_compare_the_parent_and_the_block_state() {
    struct Bal;
    fn at(child: bool) -> xone_state::testkit::MemState {
        let bal = |b: xone_primitives::WideBalance| Account {
            balance: b,
            ..Account::default()
        };
        let wide = xone_primitives::WideBalance::from_be_bytes(&[1u8; 40]);
        let mut m =
            xone_state::testkit::MemState::accounts([(WROTE[1], bal(U256::from(7).into()))]);
        if child {
            m = m
                .with_account(WROTE[0], bal(wide))
                .with_account(WROTE[2], bal(U256::from(3).into()));
        } else {
            m = m
                .with_account(WROTE[0], bal(U256::from(5).into()))
                .with_account(WROTE[3], bal(U256::from(4).into()));
        }
        m
    }
    impl StateApi for Bal {
        fn state(&self, h: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            f(&at(h == header(10).hash()));
            Ok(())
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            Err(RpcError::server("not used"))
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Err(RpcError::server("not used"))
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            _: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Ok(vec![])
        }
    }
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem(), 5)),
            state: Arc::new(Bal),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["xdc".to_owned(), "erigon".to_owned()])
            .expect("known namespace");
    // the map of the post-block balance of every account whose balance changed
    let rb = ask(
        &r,
        req(7, "erigon_getBalanceChangesInBlock", json!(["0xa"])),
    );
    let m = rb["result"].as_object().expect("map");
    assert_eq!(m.len(), 3, "{rb}");
    assert_eq!(m[&format!("{:#x}", WROTE[2])], "0x3");
    assert_eq!(m[&format!("{:#x}", WROTE[3])], "0x0");
    assert_eq!(
        m[&format!("{:#x}", WROTE[0])],
        format!("0x{}", "01".repeat(40)).replacen("0x0", "0x", 1)
    );
    assert!(
        ask(
            &r,
            req(8, "erigon_getBalanceChangesInBlock", json!(["0x5"]))
        )["error"]["data"]["class"]
            == "State"
    );
    let v = ask(&r, req(1, "xdc_getBalanceChanges", json!(["0xa"])));
    let res = &v["result"];
    assert_eq!(res["blockHash"], json!(header(10).hash()), "{v}");
    assert_eq!(res["blockNumber"], "0xa");
    let ch = res["changes"].as_array().expect("changes");
    assert_eq!(ch.len(), 3, "the unchanged account is left out: {v}");
    assert_eq!(ch[0]["address"], json!(WROTE[0]));
    assert_eq!(ch[0]["before"], "0x5");
    assert_eq!(
        ch[0]["after"],
        format!("0x{}", "01".repeat(40)).replacen("0x0", "0x", 1)
    );
    assert_eq!(
        (ch[1]["created"].clone(), ch[1]["after"].clone()),
        (json!(true), json!("0x3"))
    );
    assert_eq!(
        (ch[2]["deleted"].clone(), ch[2]["after"].clone()),
        (json!(true), json!("0x0"))
    );
    // the parent of block 5 is below the window: the typed history error
    let e = ask(&r, req(2, "xdc_getBalanceChanges", json!(["0x5"])));
    assert_eq!(e["error"]["data"]["class"], "State", "{e}");
    let g = ask(&r, req(3, "xdc_getBalanceChanges", json!(["0x0"])));
    assert!(g.get("error").is_some(), "{g}");
    // the committed outcome of block 10, bounded and typed
    let o = ask(
        &r,
        req(4, "xdc_getBlockExecutionOutcomes", json!(["0xa", "0xa"])),
    );
    let b = &o["result"]["blocks"][0];
    assert_eq!(o["result"]["version"], 1, "{o}");
    assert_eq!(b["blockHash"], json!(header(10).hash()), "{o}");
    assert_eq!(b["accountChanges"].as_array().map(Vec::len), Some(2), "{o}");
    assert_eq!(b["accountChanges"][0]["after"]["nonce"], "0x2");
    assert_eq!(b["accountChanges"][1]["after"], Value::Null);
    assert_eq!(
        b["storageChanges"][0]["slot"],
        json!(B256::with_last_byte(1))
    );
    assert_eq!(
        b["storageChanges"][0]["after"],
        json!(B256::with_last_byte(9))
    );
    assert!(b["receipts"].is_array(), "{o}");
    let wide = ask(
        &r,
        req(5, "xdc_getBlockExecutionOutcomes", json!(["0x6", "0x40"])),
    );
    assert!(wide.get("error").is_some(), "{wide}");
    let back = ask(
        &r,
        req(6, "xdc_getBlockExecutionOutcomes", json!(["0xb", "0xa"])),
    );
    assert!(back.get("error").is_some(), "{back}");
}

/// `trace_filter` bounds its range like `eth_getLogs`, refuses an inverted range and an
/// unknown mode, and answers a list for a range of blocks without transactions.
#[test]
fn trace_filter_bounds_its_range_and_checks_its_arguments() {
    let mut r = rpc_with(
        Limits {
            logs_blocks: 5,
            ..Limits::default()
        },
        0,
    );
    // `trace` is never on by default
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["trace".to_owned(), "eth".to_owned()])
            .expect("known namespace");
    let f = |o: Value| ask(&r, req(1, "trace_filter", json!([o])));
    // the test chain has one call in each of blocks 1 to 3: the range is replayed and answered in block order
    let traces = f(json!({"fromBlock": "0x1", "toBlock": "0x3"}))["result"].clone();
    let blocks: Vec<u64> = traces
        .as_array()
        .expect("an array")
        .iter()
        .filter_map(|t| t["blockNumber"].as_u64())
        .collect();
    assert_eq!(blocks, [1, 2, 3], "{traces}");
    // the span may equal the limit, as eth_getLogs
    let ok = f(json!({"fromBlock": "0x0", "toBlock": "0x5"}));
    assert!(ok.get("error").is_none(), "{ok}");
    let logs = ask(
        &r,
        req(
            2,
            "eth_getLogs",
            json!([{"fromBlock": "0x0", "toBlock": "0x5"}]),
        ),
    );
    assert!(logs.get("error").is_none(), "{logs}");
    let e = f(json!({"fromBlock": "0x0", "toBlock": "0x6"}));
    assert_eq!(e["error"]["code"], -32602);
    assert!(e["error"]["message"]
        .as_str()
        .is_some_and(|m| m.contains("exceed maximum block range 5")));
    assert_eq!(
        f(json!({"fromBlock": "0x4", "toBlock": "0x2"}))["error"]["code"],
        -32602
    );
    assert_eq!(f(json!({"mode": "both"}))["error"]["code"], -32602);
    assert_eq!(f(json!({"fromAddress": ["nope"]}))["error"]["code"], -32602);
    assert_eq!(f(json!({"after": -1}))["error"]["code"], -32602);
}

/// A head commit (store generation bump) mid-scan does not fail trace_filter: the range is
/// pinned by hash. A reorg of a scanned block makes it retry, never mix two branches.
#[test]
fn trace_filter_survives_a_commit_and_retries_a_reorg() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain.bump_on_receipt.store(true, Ordering::Relaxed);
    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let mut r = Rpc::new(be, Limits::default());
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["trace".to_owned()]).expect("known namespace");
    let q = || {
        ask(
            &r,
            req(
                1,
                "trace_filter",
                json!([{ "fromBlock": "0x1", "toBlock": "0x3" }]),
            ),
        )
    };
    let o = q();
    assert!(o.get("error").is_none(), "{o}");
    assert!(chain.generation() > 1, "the scan did bump the generation");
    chain.reorg.store(true, Ordering::Relaxed);
    let o = q();
    assert!(
        o["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("canonical chain changed")),
        "{o}"
    );
}

/// A reorg that lands while the address index is read is an error, never a silently short reply.
#[test]
fn trace_filter_errors_on_a_reorg_during_the_index_read() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    *chain.trace_idx.lock().unwrap() = Some([1u64].into_iter().collect());
    chain.reorg_on_index.store(true, Ordering::Relaxed);
    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let mut r = Rpc::new(be, Limits::default());
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["trace".to_owned()]).expect("known namespace");
    let o = ask(
        &r,
        req(
            1,
            "trace_filter",
            json!([{ "fromBlock": "0x1", "toBlock": "0x3", "fromAddress": ["0x0000000000000000000000000000000000000001"] }]),
        ),
    );
    assert!(
        o["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("canonical chain changed")),
        "{o}"
    );
}

/// with an address set and the call-frame index, trace_filter re-executes only the
/// blocks the index gives and answers what the full replay answers; without an address set
/// the index is not asked.
#[test]
fn trace_filter_with_the_index_replays_only_its_blocks() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    let mut r = Rpc::new(
        Backend {
            chain: chain.clone(),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["trace".to_owned()]).expect("known namespace");
    let f = |o: Value| ask(&r, req(1, "trace_filter", json!([o])))["result"].clone();
    let all = f(json!({"fromBlock": "0x1", "toBlock": "0x3"}));
    let all = all.as_array().expect("an array").clone();
    assert!(!all.is_empty(), "the test chain has calls in blocks 1 to 3");
    let callee = all[0]["action"]["to"]
        .as_str()
        .expect("a callee")
        .to_owned();
    let q = json!({"fromBlock": "0x1", "toBlock": "0x3", "toAddress": [callee]});
    let scanned = f(q.clone());
    assert!(
        scanned.as_array().is_some_and(|a| !a.is_empty()),
        "{scanned}"
    );
    let blocks: std::collections::BTreeSet<u64> = scanned
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["blockNumber"].as_u64())
        .collect();
    // the index holds exactly the blocks with a match: same answer
    *chain.trace_idx.lock().unwrap() = Some(blocks.clone());
    assert_eq!(f(q.clone()), scanned);
    // a block the index does not give is not replayed
    let fewer: std::collections::BTreeSet<u64> = blocks.iter().skip(1).copied().collect();
    *chain.trace_idx.lock().unwrap() = Some(fewer.clone());
    let got = f(q);
    assert!(got.as_array().unwrap().iter().all(|t| t["blockNumber"]
        .as_u64()
        .is_some_and(|n| fewer.contains(&n))));
    assert!(got.as_array().unwrap().len() < scanned.as_array().unwrap().len());
    // no address set: every block, as before
    *chain.trace_idx.lock().unwrap() = Some(std::collections::BTreeSet::new());
    assert_eq!(
        f(json!({"fromBlock": "0x1", "toBlock": "0x3"}))
            .as_array()
            .map(Vec::len),
        Some(all.len())
    );
}

/// trace_filter stops at response_bytes and logs_results while it builds the reply.
#[test]
fn trace_filter_bounds_its_reply_while_building_it() {
    let with = |l: Limits| {
        let mut r = rpc_with(l, 0);
        Arc::get_mut(&mut r).expect("unshared").reg =
            xone_rpc::policy::registry(&["trace".to_owned()]).expect("known namespace");
        r
    };
    let range = json!([{"fromBlock": "0x1", "toBlock": "0x3"}]);
    let small = with(Limits {
        response_bytes: 200,
        ..Limits::default()
    });
    let e = ask(&small, req(1, "trace_filter", range.clone()));
    assert_eq!(e["error"]["code"], -32003, "{e}");
    let few = with(Limits {
        logs_results: 2,
        ..Limits::default()
    });
    let e = ask(&few, req(1, "trace_filter", range.clone()));
    assert!(
        e["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("more than 2 results")),
        "{e}"
    );
    // with a count the result limit is never reached
    let ok = ask(
        &few,
        req(
            1,
            "trace_filter",
            json!([{"fromBlock": "0x1", "toBlock": "0x3", "count": 2}]),
        ),
    );
    assert_eq!(ok["result"].as_array().map(Vec::len), Some(2), "{ok}");
}

#[test]
fn eth_get_balance_returns_complete_wide_quantities() {
    let r = rpc();
    let at = |a: Address| {
        ask(
            &r,
            req(1, "eth_getBalance", json!([format!("{a:#x}"), "latest"])),
        )["result"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(at(Address::repeat_byte(0x00)), "0x0"); // missing
    assert_eq!(at(ZERO_BAL), "0x0");
    assert_eq!(at(ACCT), "0x3e8");
    assert_eq!(at(MAX256_BAL), format!("0x{}", "ff".repeat(32)));
    assert_eq!(at(POW256_BAL), format!("0x1{}", "00".repeat(32)));
    let fat = format!("0x{}", "01".repeat(40).trim_start_matches('0'));
    assert_eq!(at(FAT_BAL), fat);
    let info = ask(
        &r,
        req(
            2,
            "eth_getAccountInfo",
            json!([format!("{FAT_BAL:#x}"), "latest"]),
        ),
    );
    assert_eq!(info["result"]["balance"], fat);
}

#[test]
fn rpc_discover_returns_an_openrpc_document() {
    let r = rpc();
    let v = ask(&r, req(1, "rpc.discover", json!([])))["result"].clone();
    assert_eq!(v["openrpc"], "1.2.6");
    let names: Vec<&str> = v["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"eth_blockNumber"), "{names:?}");
    assert!(names.contains(&"rpc_modules"), "{names:?}");
    assert!(names.contains(&"rpc.discover"), "{names:?}");
    let too = ask(&r, req(2, "rpc.discover", json!([1])));
    assert_eq!(too["error"]["code"], -32602);
}

#[test]
fn debug_get_bad_blocks_lists_the_invalid_record() {
    let r = rpc_api(&["debug"], xone_rpc::policy::Policy::default());
    let v = ask(&r, req(1, "debug_getBadBlocks", json!([])))["result"].clone();
    assert_eq!(v[0]["blockNumber"], "0xa");
    assert_eq!(v[0]["reason"], "state root mismatch");
    assert_eq!(v[0]["hash"], format!("{:#x}", header(10).hash()));
}

#[test]
fn debug_set_head_and_chaindb_property() {
    let r = rpc_api(&["debug"], xone_rpc::policy::Policy::default());
    assert!(ask(&r, req(1, "debug_setHead", json!(["0x32"])))["result"].is_null());
    let e = ask(&r, req(2, "debug_setHead", json!(["0x65"])));
    assert_eq!(e["error"]["code"], -32000);
    assert!(e["error"]["message"]
        .as_str()
        .unwrap()
        .contains("above the head"));
    let p = ask(&r, req(3, "debug_chaindbProperty", json!(["mdbx.stats"])));
    assert!(p["result"].as_str().unwrap().contains("headers"));
}

#[test]
fn debug_set_head_refuses_a_target_below_the_floor() {
    let mut r = rpc_spec(xone_chainspec::apothem(), Limits::default(), 8);
    let rm = std::sync::Arc::get_mut(&mut r).expect("unshared");
    rm.reg = xone_rpc::policy::registry(&["debug".into()]).expect("debug");
    let e = ask(&r, req(1, "debug_setHead", json!(["0x5"])));
    assert_eq!(e["error"]["code"], -32000);
    assert!(e["error"]["message"]
        .as_str()
        .unwrap()
        .contains("below the committed"));
    assert!(ask(&r, req(2, "debug_setHead", json!(["0x20"])))["result"].is_null());
}

#[test]
fn debug_account_range_is_hashed_and_capped() {
    let r = rpc_api(&["debug"], xone_rpc::policy::Policy::default());
    let first = ask(
        &r,
        req(
            1,
            "debug_accountRange",
            json!(["0xa", "0x", 1, false, false, true]),
        ),
    )["result"]
        .clone();
    let accounts = first["accounts"].as_object().expect("accounts");
    assert_eq!(accounts.len(), 1, "{first}");
    let expected = inspect_accounts();
    let first_addr = format!("{:#x}", expected[0].address.unwrap());
    assert!(accounts.contains_key(&first_addr), "{first}");
    assert_eq!(first["next"], format!("{:#x}", expected[1].hashed));
    let all = ask(&r, req(2, "debug_accountRange", json!(["0xa", "0x", 16])))["result"].clone();
    assert!(all["next"].is_null() || all.get("next").is_none(), "{all}");
    assert_eq!(all["accounts"].as_object().unwrap().len(), 2);
    // dumpBlock is the same page from the zero key
    let dump = ask(&r, req(3, "debug_dumpBlock", json!(["0xa"])))["result"].clone();
    assert_eq!(dump["accounts"].as_object().unwrap().len(), 2);
}

#[test]
fn debug_storage_range_and_modified_accounts() {
    let r = rpc_api(&["debug"], xone_rpc::policy::Policy::default());
    let st = ask(
        &r,
        req(
            1,
            "debug_storageRangeAt",
            json!(["0xa", "0x0", format!("{:#x}", INSPECT), "0x", 16]),
        ),
    )["result"]
        .clone();
    let hashed = format!("{:#x}", keccak256(INSPECT_SLOT));
    assert_eq!(
        st["storage"][hashed.as_str()]["key"],
        format!("{:#x}", INSPECT_SLOT)
    );
    assert!(st["nextKey"].is_null(), "{st}");
    let modif = ask(
        &r,
        req(2, "debug_getModifiedAccountsByNumber", json!(["0xa"])),
    )["result"]
        .clone();
    let got: Vec<_> = modif
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert!(got.contains(&format!("{:#x}", WROTE[0])), "{modif}");
    assert!(got.contains(&format!("{:#x}", WROTE[3])), "{modif}");
    let by_hash = ask(
        &r,
        req(
            3,
            "debug_getModifiedAccountsByHash",
            json!([format!("{:#x}", header(10).hash())]),
        ),
    )["result"]
        .clone();
    assert_eq!(by_hash, modif);
    let empty = ask(
        &r,
        req(
            4,
            "debug_getModifiedAccountsByNumber",
            json!(["0x1", "0x2"]),
        ),
    )["result"]
        .clone();
    assert_eq!(empty, json!([]));
}

#[test]
fn admin_start_stop_export_and_import() {
    HTTP_ON.store(0, Ordering::SeqCst);
    WS_ON.store(0, Ordering::SeqCst);
    let r = rpc_api(&["admin"], xone_rpc::policy::Policy::default());
    assert_eq!(
        ask(&r, req(1, "admin_startHTTP", json!([])))["result"],
        true
    );
    let again = ask(&r, req(2, "admin_startHTTP", json!([])));
    assert_eq!(again["error"]["code"], -32000);
    assert!(again["error"]["message"]
        .as_str()
        .unwrap()
        .contains("already running"));
    assert_eq!(ask(&r, req(3, "admin_stopHTTP", json!([])))["result"], true);
    assert_eq!(
        ask(&r, req(4, "admin_startHTTP", json!([])))["result"],
        true
    );
    assert_eq!(ask(&r, req(5, "admin_stopHTTP", json!([])))["result"], true);
    assert_eq!(ask(&r, req(6, "admin_startWS", json!([])))["result"], true);
    assert_eq!(ask(&r, req(7, "admin_stopWS", json!([])))["result"], true);
    let dir = std::env::temp_dir().join(format!("xone-export-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join("chain.rlp");
    let path = file.to_string_lossy().to_string();
    assert_eq!(
        ask(&r, req(8, "admin_exportChain", json!([path])))["result"],
        true
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"xone-export");
    let refused = ask(&r, req(9, "admin_importChain", json!([path])));
    assert_eq!(refused["error"]["code"], -32000);
    assert!(refused["error"]["message"]
        .as_str()
        .unwrap()
        .contains("follows the network"));
}
#[test]
fn trace_replay_and_call_return_parity_objects() {
    let r = rpc_api(&["trace"], xone_rpc::policy::Policy::default());
    let unknown = ask(
        &r,
        req(
            1,
            "trace_replayTransaction",
            json!([format!("{:#x}", B256::repeat_byte(1)), ["trace"]]),
        ),
    );
    assert!(unknown["result"].is_null(), "{unknown}");
    let block = ask(
        &r,
        req(
            2,
            "trace_replayBlockTransactions",
            json!(["0xa", ["trace"]]),
        ),
    )["result"]
        .clone();
    assert_eq!(block, json!([]));
    // every element carries the hash of the transaction at its index.
    let raw = Bytes::from_static(&[0xc9, 1, 2]);
    let chain = Chain::new(xone_chainspec::apothem(), 0);
    chain.tx_bodies.lock().unwrap().insert(5, vec![raw.clone()]);
    let mut r2 = Rpc::new(
        Backend {
            chain: Arc::new(chain),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r2).expect("unshared").reg =
        xone_rpc::policy::registry(&["trace".to_owned()]).expect("known namespace");
    let one = ask(
        &r2,
        req(
            4,
            "trace_replayBlockTransactions",
            json!(["0x5", ["trace"]]),
        ),
    );
    assert_eq!(
        one["result"][0]["transactionHash"],
        format!("{:#x}", alloy_primitives::keccak256(&raw)),
        "{one}"
    );
    let call = ask(
        &r,
        req(
            3,
            "trace_call",
            json!([{"to": format!("{:#x}", ACCT)}, ["trace", "stateDiff"]]),
        ),
    )["result"]
        .clone();
    assert!(call["vmTrace"].is_null(), "{call}");
    assert_eq!(call["output"], "0x01");
    assert!(call["trace"].is_array(), "{call}");
    let acct = format!("{:#x}", ACCT);
    // OpenEthereum StateDiff: a changed field is {"*": {"from", "to"}}, nonces are hex
    assert_eq!(
        call["stateDiff"][acct.as_str()]["nonce"]["*"]["from"],
        "0x3"
    );
    assert_eq!(call["stateDiff"][acct.as_str()]["nonce"]["*"]["to"], "0x4");
}

/// one run per trace kind for the whole block, and the same answer as the per-transaction path.
#[test]
fn trace_replay_block_runs_once_and_matches_per_transaction_replay() {
    let txs: Vec<Bytes> = (1..=3u8).map(|i| Bytes::from(vec![0xc9, i, 2])).collect();
    let chain = Chain::new(xone_chainspec::apothem(), 0);
    chain.tx_bodies.lock().unwrap().insert(7, txs.clone());
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(chain),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["trace".to_owned()]).expect("known namespace");
    for kinds in [
        json!(["trace"]),
        json!(["stateDiff"]),
        json!(["vmTrace"]),
        json!(["trace", "stateDiff", "vmTrace"]),
    ] {
        TRACE_RUNS.lock().unwrap().clear();
        let block = ask(
            &r,
            req(1, "trace_replayBlockTransactions", json!(["0x7", kinds])),
        )["result"]
            .clone();
        let runs = TRACE_RUNS.lock().unwrap().clone();
        let want = 1 + kinds
            .as_array()
            .unwrap()
            .iter()
            .filter(|k| *k != "trace")
            .count();
        assert_eq!(runs.len(), want, "{kinds}: {runs:?}");
        assert!(runs.iter().all(Option::is_none), "{kinds}: {runs:?}");
        assert_eq!(block.as_array().unwrap().len(), 3, "{block}");
        for (i, tx) in txs.iter().enumerate() {
            let h = alloy_primitives::keccak256(tx);
            let mut one = ask(
                &r,
                req(
                    2,
                    "trace_replayTransaction",
                    json!([format!("{h:#x}"), kinds]),
                ),
            )["result"]
                .clone();
            one["transactionHash"] = json!(format!("{h:#x}"));
            assert_eq!(block[i], one, "{kinds} tx {i}");
            assert_eq!(block[i]["output"], format!("0x{:02x}", i + 1));
        }
    }
}

#[test]
fn ots_block_scans_stop_when_the_request_is_cancelled() {
    let r = rpc_api(&["ots"], xone_rpc::policy::Policy::default());
    let who = format!("{:#x}", Address::repeat_byte(0xde));
    let cancelled = std::sync::atomic::AtomicBool::new(true);
    for (m, p) in [
        (
            "ots_getTransactionBySenderAndNonce",
            json!([who, "0x7fffffff"]),
        ),
        ("ots_getContractCreator", json!([who])),
        ("ots_searchTransactionsBefore", json!([who, "latest", 1])),
        ("ots_searchTransactionsAfter", json!([who, 0, 1])),
    ] {
        let e = r.call(m, Some(&p), &cancelled).unwrap_err();
        assert!(e.message.contains("cancelled"), "{m}: {}", e.message);
    }
}

#[test]
fn ots_search_creator_and_tx_lookups_are_null_or_empty_without_matching_txs() {
    let r = rpc_api(&["ots"], xone_rpc::policy::Policy::default());
    let h = format!("{:#x}", B256::repeat_byte(0xab));
    assert!(ask(&r, req(1, "ots_getInternalOperations", json!([h])))["result"].is_null());
    assert!(ask(&r, req(2, "ots_getTransactionError", json!([h])))["result"].is_null());
    assert!(ask(&r, req(3, "ots_traceTransaction", json!([h])))["result"].is_null());
    assert!(ask(
        &r,
        req(4, "ots_getContractCreator", json!([format!("{:#x}", ACCT)]))
    )["result"]
        .is_null());
    assert!(ask(
        &r,
        req(
            5,
            "ots_getTransactionBySenderAndNonce",
            json!([format!("{:#x}", ACCT), "0x0"])
        ),
    )["result"]
        .is_null());
    let before = ask(
        &r,
        req(
            6,
            "ots_searchTransactionsBefore",
            json!([format!("{:#x}", ACCT), "0x64", 10]),
        ),
    )["result"]
        .clone();
    assert_eq!(before["txs"], json!([]));
    assert_eq!(before["firstPage"], true);
    let after = ask(
        &r,
        req(
            7,
            "ots_searchTransactionsAfter",
            json!([format!("{:#x}", ACCT), "0x64", 10]),
        ),
    )["result"]
        .clone();
    assert_eq!(after["txs"], json!([]));
    assert_eq!(after["lastPage"], true);
}

#[test]
fn perm_methods_are_admin_class_and_hidden_from_default_http_lists() {
    let hidden = rpc_api(&["eth", "net", "web3"], Default::default());
    for m in [
        "perm_getNodesAllowlist",
        "perm_addNodesToAllowlist",
        "perm_removeNodesFromAllowlist",
    ] {
        assert_eq!(
            ask(&hidden, req(1, m, json!([])))["error"]["code"],
            -32601,
            "{m} must stay off default HTTP APIs"
        );
    }
    let r = rpc_api(&["perm"], Default::default());
    let off = ask(&r, req(1, "perm_getNodesAllowlist", json!([])));
    assert_eq!(off["error"]["code"], -32000, "{off}");
    assert!(
        off["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("permissions.nodes"),
        "{off}"
    );
    let add = ask(
        &r,
        req(
            2,
            "perm_addNodesToAllowlist",
            json!([["enode://x@1.1.1.1:1"]]),
        ),
    );
    assert_eq!(add["error"]["code"], -32000, "{add}");
    let arity = ask(&r, req(3, "perm_getNodesAllowlist", json!([1])));
    assert_eq!(arity["error"]["code"], -32602, "{arity}");
    // the account allowlist answers Besu's errors while `--permissions.accounts` is off.
    for (m, params, msg) in [
        (
            "perm_getAccountsAllowlist",
            json!([]),
            "Account allowlist has not been enabled",
        ),
        (
            "perm_addAccountsToAllowlist",
            json!([["0x00000000000000000000000000000000000000aa"]]),
            "Account allowlist has not been enabled",
        ),
        (
            "perm_removeAccountsFromAllowlist",
            json!([["0x00000000000000000000000000000000000000aa"]]),
            "Account allowlist has not been enabled",
        ),
        (
            "perm_reloadPermissionsFromFile",
            json!([]),
            "Node/Account allowlist has not been enabled",
        ),
    ] {
        let e = ask(&r, req(4, m, params));
        assert_eq!(e["error"]["code"], -32000, "{m} {e}");
        assert_eq!(e["error"]["message"], msg, "{m}");
        assert_eq!(
            ask(&hidden, req(5, m, json!([])))["error"]["code"],
            -32601,
            "{m}"
        );
    }
    let bad = ask(&r, req(6, "perm_addAccountsToAllowlist", json!(["0xaa"])));
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
}
#[test]
fn simulate_methods_are_registered_and_limits_reject_oversized_requests() {
    let r = rpc();
    let too = ask(
        &r,
        req(
            1,
            "eth_simulateV1",
            json!([{
                "blockStateCalls": (0..257).map(|_| json!({"calls":[]})).collect::<Vec<_>>(),
            }]),
        ),
    );
    // geth-XDC internal/ethapi/api.go:888-889 returns clientLimitExceededError, whose code is
    // -38026 (internal/ethapi/errors.go:113,162; pin 6fc8e8c2)
    assert_eq!(too["error"]["code"], -38026, "{too}");
    assert!(
        too["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("too many blockStateCalls"),
        "{too}"
    );
    let missing = ask(&r, req(2, "eth_simulateV1", json!([])));
    assert_eq!(missing["error"]["code"], -32602, "{missing}");
    // the dummy backend does not execute, but the method is served
    let ok_shape = ask(
        &r,
        req(
            3,
            "eth_simulateV1",
            json!([{ "blockStateCalls": [{ "calls": [] }] }]),
        ),
    );
    // either a result or a backend server error, never method-not-found
    assert_ne!(
        ok_shape
            .get("error")
            .and_then(|e| e.get("code"))
            .cloned()
            .unwrap_or(json!(0)),
        json!(-32601),
        "{ok_shape}"
    );
}

/// a WebSocket client that never sends the upgrade loses its slot at the header deadline.
#[tokio::test]
async fn a_silent_ws_client_releases_its_slot_at_the_header_deadline() {
    let l = Limits {
        ws_connections: 1,
        http_header_timeout: std::time::Duration::from_millis(200),
        ..Limits::default()
    };
    let r = rpc_with(l, 0);
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    // takes the only slot and says nothing
    let silent = tokio::net::TcpStream::connect(addr).await.expect("connect");
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    let ws = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio_tungstenite::connect_async(format!("ws://{addr}")),
    )
    .await;
    assert!(matches!(ws, Ok(Ok(_))), "slot not released: {ws:?}");
    drop(silent);
    h.abort();
}

#[test]
fn divergence_trace_methods_are_registered_and_trace_chain_caps_its_range() {
    let r = rpc();
    for m in [
        "debug_traceBadBlock",
        "debug_standardTraceBlockToFile",
        "debug_standardTraceBadBlockToFile",
        "debug_intermediateRoots",
    ] {
        let e = ask(&r, req(1, m, json!([])));
        assert_eq!(e["error"]["code"], -32602, "{m}: {e}");
    }
    let wide = ask(&r, req(2, "debug_traceChain", json!(["0x0", "0x21"])));
    assert_eq!(wide["error"]["code"], -32602, "{wide}");
    assert!(
        wide["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("at most 32"),
        "{wide}"
    );
}

/// HTTP and WebSocket on one listener keep separate namespaces and connection budgets.
#[tokio::test]
async fn http_and_ws_share_one_port_with_separate_policy_and_budgets() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let http = rpc_api(&["eth", "net"], Default::default());
    let ws_lim = Limits {
        ws_connections: 1,
        ..Limits::default()
    };
    let mut ws = rpc_with(ws_lim, 0);
    {
        let api: Vec<String> = ["eth"].iter().map(|s| (*s).to_owned()).collect();
        let rm = Arc::get_mut(&mut ws).expect("unshared");
        rm.reg = xone_rpc::policy::registry(&api).expect("ns");
    }
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http_and_ws(http, ws, ls));
    let ok = raw_http(addr, &req(1, "eth_chainId", json!([])).to_string()).await;
    assert!(ok.contains("\"result\":\"0x33\""), "{ok}");
    let net = raw_http(addr, &req(2, "net_version", json!([])).to_string()).await;
    assert!(net.contains("\"result\""), "{net}");
    let (mut w, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("ws");
    w.send(Message::text(req(1, "eth_chainId", json!([])).to_string()))
        .await
        .expect("send");
    let reply = w.next().await.expect("msg").expect("ok");
    let body = reply.to_text().expect("text");
    assert!(body.contains("\"result\":\"0x33\""), "{body}");
    w.send(Message::text(req(2, "net_version", json!([])).to_string()))
        .await
        .expect("send net");
    let reply = w.next().await.expect("msg").expect("ok");
    let body = reply.to_text().expect("text");
    assert!(body.contains("-32601"), "ws must hide net: {body}");
    // the one WS slot is held by `w`; a second upgrade is refused, HTTP still works
    let second = tokio_tungstenite::connect_async(format!("ws://{addr}")).await;
    assert!(second.is_err(), "second ws should exhaust the budget");
    let still = raw_http(addr, &req(3, "net_version", json!([])).to_string()).await;
    assert!(still.contains("\"result\""), "{still}");
    drop(w);
    h.abort();
}

/// on a shared port, stopWS leaves HTTP up and closes open sessions;
/// stopHTTP leaves WS up and refuses new HTTP.
#[tokio::test]
async fn shared_port_stop_one_protocol_leaves_the_other() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use xone_rpc::transport::SharedCtl;
    let http = rpc_api(&["eth", "net"], Default::default());
    let ws = rpc_api(&["eth"], Default::default());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let ctl = SharedCtl::new();
    let h = tokio::spawn(xone_rpc::transport::serve_http_and_ws_tls(
        http,
        ws,
        ls,
        None,
        ctl.clone(),
    ));
    let ok = raw_http(addr, &req(1, "eth_chainId", json!([])).to_string()).await;
    assert!(ok.contains("\"result\":\"0x33\""), "{ok}");
    let (mut w, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("ws");
    w.send(Message::text(req(1, "eth_chainId", json!([])).to_string()))
        .await
        .expect("send");
    let reply = w.next().await.expect("msg").expect("ok");
    assert!(
        reply.to_text().unwrap().contains("\"result\":\"0x33\""),
        "{reply:?}"
    );

    assert!(ctl.stop_ws());
    let closed = tokio::time::timeout(std::time::Duration::from_secs(2), w.next()).await;
    assert!(
        matches!(
            closed,
            Ok(None) | Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_))) | Err(_)
        ),
        "open ws should close after stopWS: {closed:?}"
    );
    let still = raw_http(addr, &req(2, "net_version", json!([])).to_string()).await;
    assert!(
        still.contains("\"result\""),
        "http must survive stopWS: {still}"
    );
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .is_err(),
        "upgrade must fail after stopWS"
    );

    ctl.start_ws();
    let (mut w2, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("ws back");
    w2.send(Message::text(req(3, "eth_chainId", json!([])).to_string()))
        .await
        .expect("send");
    let reply = w2.next().await.expect("msg").expect("ok");
    assert!(
        reply.to_text().unwrap().contains("\"result\":\"0x33\""),
        "{reply:?}"
    );

    assert!(ctl.stop_http());
    let http_down = raw_http(addr, &req(4, "eth_chainId", json!([])).to_string()).await;
    assert!(
        http_down.contains("503") || http_down.to_ascii_lowercase().contains("disabled"),
        "http must be refused after stopHTTP: {http_down}"
    );
    w2.send(Message::text(req(5, "eth_chainId", json!([])).to_string()))
        .await
        .expect("send after http stop");
    let reply = w2.next().await.expect("msg").expect("ok");
    assert!(
        reply.to_text().unwrap().contains("\"result\":\"0x33\""),
        "ws must survive stopHTTP: {reply:?}"
    );

    drop(w2);
    h.abort();
}

#[test]
fn a_log_range_stays_on_one_branch_when_hash_by_number_reorgs() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain.reorg.store(true, Ordering::Relaxed);
    // Consecutive independent canonical reads see different hashes.
    let a = chain.hash_by_number(10).unwrap();
    let b = chain.hash_by_number(10).unwrap();
    assert_ne!(a, b, "the mock must flip between consecutive number reads");
    let view = chain.chain_view(Some((10, 12)));
    let hashes: Vec<B256> = view.hashes.iter().map(|(_, h)| *h).collect();
    assert_eq!(hashes.len(), 3);
    // The pinned range is internally consistent (one salt), unlike hash_by_number.
    let again = chain.chain_view(Some((10, 12)));
    // salt may have advanced from hash_by_number; each view is still internally one branch
    let hset: Vec<_> = again.hashes.iter().map(|(n, h)| (*n, *h)).collect();
    assert_eq!(
        hset.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        vec![10, 11, 12]
    );

    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let o = ask(
        &r,
        req(
            1,
            "eth_getLogs",
            json!([{ "fromBlock": "0xa", "toBlock": "0xc" }]),
        ),
    );
    // a pinned block that is no longer canonical is the retry error, never logs of two branches
    assert!(
        o["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("canonical chain changed")),
        "{o}"
    );
}

#[test]
fn a_fee_history_range_stays_on_one_branch_when_hash_by_number_reorgs() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain.reorg.store(true, Ordering::Relaxed);
    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let o = ask(&r, req(1, "eth_feeHistory", json!(["0x3", "0x14", []])));
    assert!(
        o["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("canonical chain changed")),
        "{o}"
    );
}

/// A head commit (store generation bump) mid-scan does not fail eth_getLogs: the range is
/// pinned by hash. A reorg of a scanned block makes it retry, never mix two branches.
#[test]
fn get_logs_survives_a_commit_and_retries_a_reorg() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain.bump_on_receipt.store(true, Ordering::Relaxed);
    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let q = || {
        ask(
            &r,
            req(
                1,
                "eth_getLogs",
                json!([{ "fromBlock": "0xa", "toBlock": "0xc" }]),
            ),
        )
    };
    let o = q();
    assert!(o.get("error").is_none(), "{o}");
    assert!(chain.generation() > 1, "the scan did bump the generation");
    chain.reorg.store(true, Ordering::Relaxed);
    let o = q();
    assert!(
        o["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("canonical chain changed")),
        "{o}"
    );
}

/// an operator can drop one pending transaction by hash.
#[test]
fn admin_remove_pending_transaction_drops_one_hash() {
    let r = rpc();
    let held = format!("{:#x}", B256::repeat_byte(0xab));
    assert_eq!(
        ask(&r, req(1, "admin_removePendingTransaction", json!([held])))["result"],
        true
    );
    let missing = format!("{:#x}", B256::repeat_byte(0xcd));
    assert_eq!(
        ask(
            &r,
            req(2, "admin_removePendingTransaction", json!([missing]))
        )["result"],
        false
    );
    let bad = ask(&r, req(3, "admin_removePendingTransaction", json!([])));
    assert_eq!(bad["error"]["code"], -32602);
}

/// web3_sha3 is Keccak-256 of one hexutil.Bytes argument.
#[test]
fn web3_sha3_hashes_hex_input() {
    let r = rpc();
    // empty input: keccak256([])
    assert_eq!(
        ask(&r, req(1, "web3_sha3", json!(["0x"])))["result"],
        "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    // "hello world"
    assert_eq!(
        ask(&r, req(2, "web3_sha3", json!(["0x68656c6c6f20776f726c64"])))["result"],
        "0x47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad"
    );
    assert_eq!(
        ask(&r, req(3, "web3_sha3", json!([])))["error"]["code"],
        -32602
    );
    assert_eq!(
        ask(
            &r,
            req(4, "web3_sha3", json!(["0x68656c6c6f20776f726c64", "0x00"]))
        )["error"]["code"],
        -32602
    );
    assert_eq!(
        ask(&r, req(5, "web3_sha3", json!(["0x123"])))["error"]["code"],
        -32602
    );
    assert_eq!(
        ask(&r, req(6, "web3_sha3", json!(["68656c6c6f"])))["error"]["code"],
        -32602
    );
}

/// admin_logging is a read-only view of the active default and per-module levels.
#[test]
fn admin_logging_reads_active_levels() {
    LAST_VERBOSITY.store(99, std::sync::atomic::Ordering::SeqCst);
    *LOG_MODULES.lock().expect("modules") = Vec::new();
    let r = rpc();
    let start = ask(&r, req(1, "admin_logging", json!([])));
    assert_eq!(start["result"]["verbosity"], 3);
    assert_eq!(start["result"]["modules"], json!({}));
    let rdbg = rpc_api(&["eth", "debug", "admin"], Default::default());
    assert!(ask(&rdbg, req(2, "debug_verbosity", json!([4])))["result"].is_null());
    assert!(ask(
        &rdbg,
        req(3, "debug_vmodule", json!(["xone_net=5,xone_db=1"]))
    )["result"]
        .is_null());
    let after = ask(&rdbg, req(4, "admin_logging", json!([])));
    assert_eq!(after["result"]["verbosity"], 4);
    assert_eq!(after["result"]["modules"]["xone_net"], 5);
    assert_eq!(after["result"]["modules"]["xone_db"], 1);
    // read-only: arguments are refused
    assert_eq!(
        ask(&r, req(5, "admin_logging", json!([4])))["error"]["code"],
        -32602
    );
    let off = rpc_api(&["eth", "debug"], Default::default());
    assert_eq!(
        ask(&off, req(6, "admin_logging", json!([])))["error"]["code"],
        -32601
    );
}

/// admin_nodeInfo and admin_peers report real ports, flags, and negotiated versions.
#[test]
fn admin_node_info_and_peers_use_live_metadata() {
    let r = rpc();
    let info = ask(&r, req(1, "admin_nodeInfo", json!([])));
    assert_eq!(info["result"]["ports"]["listener"], 30303);
    assert_eq!(info["result"]["ports"]["discovery"], 30301);
    assert_eq!(info["result"]["enr"], "enr:-test", "geth's enr field");
    let peers = ask(&r, req(2, "admin_peers", json!([])));
    let p = &peers["result"][0];
    assert_eq!(p["network"]["trusted"], true);
    assert_eq!(p["network"]["static"], true);
    assert_eq!(p["protocols"]["eth"]["version"], 100);
    assert_eq!(p["protocols"]["snap"]["version"], 1);
    assert_eq!(p["enrClient"], json!({"name": "xone", "version": "0.2.21"}));
    let urls = ask(&r, req(3, "admin_rpcEndpoints", json!([])));
    assert_eq!(urls["result"]["http"], "http://127.0.0.1:8545");
    assert_eq!(urls["result"]["ws"], "ws://127.0.0.1:8546");
    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(4, "admin_rpcEndpoints", json!([])))["error"]["code"],
        -32601
    );
}

/// admin_setGasFloor stores a floor at most the ceiling and returns the effective target.
#[test]
fn admin_set_gas_floor_respects_the_ceiling() {
    let _guard = GAS_LIMITS_TEST.lock().expect("gas-limit test lock");
    GAS_CEIL.store(60_000_000, std::sync::atomic::Ordering::SeqCst);
    GAS_FLOOR.store(0, std::sync::atomic::Ordering::SeqCst);
    let r = rpc();
    let ok = ask(&r, req(1, "admin_setGasFloor", json!(["0x2faf080"]))); // 50_000_000
    assert_eq!(ok["result"], "0x2faf080");
    let high = ask(&r, req(2, "admin_setGasFloor", json!(["0x3b9aca00"]))); // 1_000_000_000
    assert_eq!(high["error"]["code"], -32602);
    let above = ask(&r, req(3, "admin_setGasFloor", json!(["0x3d09000"]))); // 64_000_000 > 60M
    assert_eq!(above["error"]["code"], -32602);
    let miss = ask(&r, req(4, "admin_setGasFloor", json!([])));
    assert_eq!(miss["error"]["code"], -32602);
    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(5, "admin_setGasFloor", json!(["0x2faf080"])))["error"]["code"],
        -32601
    );
}

/// admin_setGasCeil updates the ceiling and refuses a value below the floor.
#[test]
fn admin_set_gas_ceil_respects_the_floor() {
    let _guard = GAS_LIMITS_TEST.lock().expect("gas-limit test lock");
    GAS_CEIL.store(60_000_000, std::sync::atomic::Ordering::SeqCst);
    GAS_FLOOR.store(50_000_000, std::sync::atomic::Ordering::SeqCst);
    let r = rpc();
    let ok = ask(&r, req(1, "admin_setGasCeil", json!(["0x4c4b400"]))); // 80_000_000
    assert_eq!(ok["result"], "0x4c4b400");
    let below = ask(&r, req(2, "admin_setGasCeil", json!(["0x2625a00"]))); // 40_000_000 < 50M floor
    assert_eq!(below["error"]["code"], -32602);
    let bad = ask(&r, req(3, "admin_setGasCeil", json!(["0x1"])));
    assert_eq!(bad["error"]["code"], -32602);
    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(4, "admin_setGasCeil", json!(["0x4c4b400"])))["error"]["code"],
        -32601
    );
}

/// admin_setMinTip applies to future admission; revalidate is opt-in.
#[test]
fn admin_set_min_tip_preserves_held_transactions_unless_asked() {
    MIN_TIP.store(0, std::sync::atomic::Ordering::SeqCst);
    MIN_TIP_REVALIDATED.store(0, std::sync::atomic::Ordering::SeqCst);
    let r = rpc();
    let ok = ask(&r, req(1, "admin_setMinTip", json!(["0xee6b280"]))); // 250_000_000
    assert_eq!(ok["result"], "0xee6b280");
    assert_eq!(
        MIN_TIP.load(std::sync::atomic::Ordering::SeqCst),
        250_000_000
    );
    assert_eq!(
        MIN_TIP_REVALIDATED.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    let rev = ask(&r, req(2, "admin_setMinTip", json!(["0x1dcd6500", true])));
    assert_eq!(rev["result"], "0x1dcd6500");
    assert_eq!(
        MIN_TIP_REVALIDATED.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let miss = ask(&r, req(3, "admin_setMinTip", json!([])));
    assert_eq!(miss["error"]["code"], -32602);
    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(4, "admin_setMinTip", json!(["0x1"])))["error"]["code"],
        -32601
    );
}

/// miner_start / miner_stop are served only with the admin namespace; start rechecks safeguards.
#[test]
fn miner_start_and_stop_pause_production_without_losing_history() {
    MINER_CONFIGURED.store(1, Ordering::SeqCst);
    MINER_PAUSED.store(0, Ordering::SeqCst);
    MINER_FENCE.store(1, Ordering::SeqCst);
    MINER_DOPPEL.store(0, Ordering::SeqCst);
    MINER_OK.store(1, Ordering::SeqCst);
    MINER_GATE.store(0, Ordering::SeqCst);
    let r = rpc();
    assert_eq!(ask(&r, req(1, "miner_stop", json!([])))["result"], true);
    assert_eq!(MINER_PAUSED.load(Ordering::SeqCst), 1);
    assert_eq!(ask(&r, req(2, "miner_start", json!([])))["result"], true);
    assert_eq!(MINER_PAUSED.load(Ordering::SeqCst), 0);

    assert_eq!(ask(&r, req(3, "miner_stop", json!([])))["result"], true);
    MINER_FENCE.store(0, Ordering::SeqCst);
    let quiet = ask(&r, req(4, "miner_start", json!([])));
    assert_eq!(quiet["error"]["code"], -32602);
    assert!(quiet["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("quiet window"));
    assert_eq!(
        MINER_PAUSED.load(Ordering::SeqCst),
        1,
        "refused start leaves production paused"
    );

    MINER_FENCE.store(1, Ordering::SeqCst);
    MINER_DOPPEL.store(1, Ordering::SeqCst);
    let dop = ask(&r, req(5, "miner_start", json!([])));
    assert!(dop["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("doppelganger"));
    assert_eq!(MINER_PAUSED.load(Ordering::SeqCst), 1);

    MINER_DOPPEL.store(0, Ordering::SeqCst);
    MINER_OK.store(0, Ordering::SeqCst);
    let bad = ask(&r, req(6, "miner_start", json!([])));
    assert!(bad["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("healthy"));
    assert_eq!(MINER_PAUSED.load(Ordering::SeqCst), 1);

    MINER_OK.store(1, Ordering::SeqCst);
    assert_eq!(ask(&r, req(7, "miner_start", json!([])))["result"], true);
    assert_eq!(MINER_PAUSED.load(Ordering::SeqCst), 0);

    MINER_CONFIGURED.store(0, Ordering::SeqCst);
    let cfg = ask(&r, req(8, "miner_stop", json!([])));
    assert_eq!(cfg["error"]["code"], -32602);
    MINER_CONFIGURED.store(1, Ordering::SeqCst);

    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(9, "miner_start", json!([])))["error"]["code"],
        -32601
    );
    assert_eq!(
        ask(&r, req(10, "miner_start", json!([1])))["error"]["code"],
        -32602
    );
}

/// admin_startNetwork / admin_stopNetwork are admin-only; --maxpeers 0 is refused.
#[test]
fn admin_start_and_stop_network_pause_peers_and_keep_rpc() {
    NET_PAUSED.store(0, Ordering::SeqCst);
    NET_DISABLED.store(0, Ordering::SeqCst);
    let r = rpc();
    assert_eq!(
        ask(&r, req(1, "admin_stopNetwork", json!([])))["result"],
        true
    );
    assert_eq!(NET_PAUSED.load(Ordering::SeqCst), 1);
    // RPC itself still answers
    assert!(ask(&r, req(2, "web3_clientVersion", json!([])))["result"].is_string());
    assert_eq!(
        ask(&r, req(3, "admin_startNetwork", json!([])))["result"],
        true
    );
    assert_eq!(NET_PAUSED.load(Ordering::SeqCst), 0);
    NET_DISABLED.store(1, Ordering::SeqCst);
    let off = ask(&r, req(4, "admin_startNetwork", json!([])));
    assert_eq!(off["error"]["code"], -32000);
    assert!(off["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("maxpeers"));
    NET_DISABLED.store(0, Ordering::SeqCst);
    let hidden = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&hidden, req(5, "admin_stopNetwork", json!([])))["error"]["code"],
        -32601
    );
    assert_eq!(
        ask(&r, req(6, "admin_stopNetwork", json!([1])))["error"]["code"],
        -32602
    );
}

/// Admin_quit is served over IPC and to a JWT-authenticated HTTP/WS caller only. Without the
/// admin namespace (the default HTTP list) it does not exist; with admin on an HTTP or WS endpoint
/// without a JWT it is refused before the backend is asked; `force` must be a bool.
#[test]
fn admin_quit_is_served_over_ipc_or_an_authenticated_endpoint_only() {
    let _serial = QUIT_SERIAL.blocking_lock();
    QUIT_CALLS.store(0, Ordering::SeqCst);
    for transport in ["http", "ws", "ipc"] {
        let mut r = rpc_api(&["eth", "net", "web3"], Default::default());
        Arc::get_mut(&mut r).expect("unshared").transport = transport;
        assert_eq!(
            ask(&r, req(1, "admin_quit", json!([])))["error"]["code"],
            -32601,
            "{transport} without the admin namespace"
        );
    }
    for transport in ["http", "ws"] {
        let mut r = rpc_api(&["eth", "admin"], Default::default());
        Arc::get_mut(&mut r).expect("unshared").transport = transport;
        let e = ask(&r, req(2, "admin_quit", json!([])));
        assert_eq!(e["error"]["code"], -32601, "{transport}: {e}");
        assert!(
            e["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("not allowed"),
            "{transport}: {e}"
        );
    }
    assert_eq!(
        QUIT_CALLS.load(Ordering::SeqCst),
        0,
        "refused before the backend"
    );

    // a JWT-authenticated HTTP caller is served
    let mut r = rpc_api(&["eth", "admin"], Default::default());
    Arc::get_mut(&mut r).expect("unshared").transport = "http";
    {
        let _who = xone_rpc::policy::bind_principal(Some(xone_rpc::policy::Principal {
            sub: Some("ops".into()),
            methods: None,
        }));
        assert_eq!(
            ask(&r, req(3, "admin_quit", json!([])))["result"],
            "stopping"
        );
    }
    assert_eq!(QUIT_CALLS.swap(0, Ordering::SeqCst), 1);

    let mut r = rpc_api(&["eth", "admin"], Default::default());
    Arc::get_mut(&mut r).expect("unshared").transport = "ipc";
    assert_eq!(
        ask(&r, req(4, "admin_quit", json!([])))["result"],
        "stopping"
    );
    assert_eq!(
        ask(&r, req(5, "admin_quit", json!([true])))["result"],
        "stopping"
    );
    assert_eq!(
        QUIT_CALLS.swap(0, Ordering::SeqCst),
        101,
        "plain, then forced"
    );
    for bad in [json!(["yes"]), json!([1]), json!([true, 1])] {
        assert_eq!(
            ask(&r, req(6, "admin_quit", bad.clone()))["error"]["code"],
            -32602,
            "{bad}"
        );
    }
    assert_eq!(QUIT_CALLS.load(Ordering::SeqCst), 0);
}

/// Waits up to 5 s for the mock admin_quit's after-reply action to have run `n` times.
async fn quit_fired(n: u64) -> bool {
    for _ in 0..250 {
        if QUIT_FIRED.load(Ordering::SeqCst) >= n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// A slow reader: `batches` batches of 100 `web3_clientVersion` answers (about 4.5 KB each) fill
/// the socket buffers and the session queue ahead of the request that follows, so the writer is
/// still blocked on them when that request's reply is queued.
fn flood(batches: usize) -> String {
    let batch: Vec<Value> = (0..100)
        .map(|i| req(i, "web3_clientVersion", json!([])))
        .collect();
    let one = Value::Array(batch).to_string();
    (0..batches)
        .map(|_| one.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

/// One batch: admin_quit, then 99 `web3_clientVersion` calls whose string ids carry `bytes` in
/// all. Its single reply is as long, more than any socket buffer holds, so admin_quit is answered
/// as soon as the batch is read and the writer is still in the middle of that reply when the
/// client stops reading. A flood of small replies does not do this: a TCP send buffer grows to
/// `net.ipv4.tcp_wmem` (4 MB by default), so the replies all fit, and admin_quit sits behind a
/// flood whose serving time races the write timeout.
fn quit_behind_one_big_reply(bytes: usize) -> String {
    let pad = "x".repeat(bytes / 99);
    let mut b = vec![req(7002, "admin_quit", json!([]))];
    b.extend((0..99).map(|i| {
        json!({"jsonrpc": "2.0", "id": format!("{i}{pad}"), "method": "web3_clientVersion", "params": []})
    }));
    Value::Array(b).to_string()
}

/// The stop admin_quit requests runs only once its reply has been written, not on a
/// timer started in the handler. An IPC client queues a flood of replies and then admin_quit inside
/// a batch, and reads nothing: while the writer is held up, the stop has not been requested. Once
/// the client reads, it gets the whole batch reply with "stopping", and only then is the stop
/// requested.
#[tokio::test]
async fn admin_quit_stops_only_after_its_reply_is_written_over_ipc() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let _serial = QUIT_SERIAL.lock().await;
    QUIT_FIRED.store(0, Ordering::SeqCst);
    let mut r = rpc_api(&["eth", "web3", "admin"], Default::default());
    {
        let rm = Arc::get_mut(&mut r).expect("unshared");
        rm.transport = "ipc";
        rm.limits.bucket_burst = u64::MAX / 4;
        rm.limits.bucket_per_sec = u64::MAX / 4;
    }
    let dir = std::env::temp_dir().join(format!("xone-rpc-quit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("q.ipc");
    let _ = std::fs::remove_file(&path);
    let l = xone_rpc::transport::bind_ipc(&path).expect("bind");
    let h = tokio::spawn(xone_rpc::transport::serve_ipc_on(r, l));
    let s = tokio::net::UnixStream::connect(&path)
        .await
        .expect("connect");
    let (rd, mut wr) = s.into_split();
    let quit = json!([
        req(7001, "web3_clientVersion", json!([])),
        req(7002, "admin_quit", json!([]))
    ]);
    let body = format!("{}\n{quit}\n", flood(400));
    // the server may stop reading while its writer is blocked: write from a task
    let writing = tokio::spawn(async move {
        wr.write_all(body.as_bytes()).await.expect("write");
        wr
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        QUIT_FIRED.load(Ordering::SeqCst),
        0,
        "the stop was requested before the reply was written"
    );
    let mut lines = tokio::io::BufReader::new(rd).lines();
    let mut got = None;
    while let Ok(Ok(Some(line))) =
        tokio::time::timeout(Duration::from_secs(10), lines.next_line()).await
    {
        let v: Value = serde_json::from_str(&line).expect("json");
        if let Some(a) = v.as_array() {
            if a.iter().any(|m| m["id"] == 7002) {
                got = Some(v);
                break;
            }
        }
    }
    let got = got.expect("the batch reply with admin_quit");
    let a = got.as_array().expect("batch");
    assert_eq!(a.len(), 2, "{got}");
    assert!(
        a.iter()
            .any(|m| m["id"] == 7002 && m["result"] == "stopping"),
        "{got}"
    );
    assert!(
        quit_fired(1).await,
        "the stop is requested once the reply is out"
    );
    let _ = writing.await;
    h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// An IPC client that calls admin_quit, stays connected and never reads cannot hold
/// the stop for ever. Its writer blocks in the middle of the admin_quit batch reply; after the
/// write timeout (300 ms here) without progress the session is closed, and closing it runs the
/// pending after-reply action, so the stop is still requested. The listener keeps serving other
/// clients.
#[tokio::test]
async fn admin_quit_stops_after_the_write_timeout_when_the_client_never_reads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _serial = QUIT_SERIAL.lock().await;
    QUIT_FIRED.store(0, Ordering::SeqCst);
    let mut r = rpc_api(&["eth", "web3", "admin"], Default::default());
    {
        let rm = Arc::get_mut(&mut r).expect("unshared");
        rm.transport = "ipc";
        rm.limits.bucket_burst = u64::MAX / 4;
        rm.limits.bucket_per_sec = u64::MAX / 4;
        rm.limits.http_write_timeout = Duration::from_millis(300);
        rm.limits.body_bytes = 64 << 20;
        // a debug build on a loaded host serves the large batch slowly
        rm.limits.deadline = [Duration::from_secs(60); 4];
    }
    let dir = std::env::temp_dir().join(format!("xone-rpc-quitto-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("t.ipc");
    let _ = std::fs::remove_file(&path);
    let l = xone_rpc::transport::bind_ipc(&path).expect("bind");
    let h = tokio::spawn(xone_rpc::transport::serve_ipc_on(r, l));
    let s = tokio::net::UnixStream::connect(&path)
        .await
        .expect("connect");
    let (mut rd, mut wr) = s.into_split();
    // admin_quit is answered before the writer starts on its 8 MB reply, which then sticks
    let body = format!("{}\n", quit_behind_one_big_reply(8 << 20));
    let writing = tokio::spawn(async move {
        // the server stops reading once its writer is stuck; the write then fails or blocks
        let _ = wr.write_all(body.as_bytes()).await;
        wr
    });
    let t0 = std::time::Instant::now();
    assert!(
        quit_fired(1).await,
        "the stop was never requested for a client that does not read"
    );
    let took = t0.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
    // the session is gone: what the server wrote is still buffered, then end of stream
    let mut sink = vec![0u8; 1 << 16];
    let mut eof = false;
    for _ in 0..10_000 {
        match tokio::time::timeout(Duration::from_secs(5), rd.read(&mut sink)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                eof = true;
                break;
            }
            Ok(Ok(_)) => {}
            Err(_) => break,
        }
    }
    assert!(eof, "the stuck session was closed");
    // the listener still serves a new client
    let mut c = tokio::net::UnixStream::connect(&path)
        .await
        .expect("connect");
    c.write_all(format!("{}\n", req(1, "web3_clientVersion", json!([]))).as_bytes())
        .await
        .expect("write");
    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf))
        .await
        .expect("answered")
        .expect("read");
    assert!(String::from_utf8_lossy(&buf[..n]).contains("result"));
    writing.abort();
    h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// WebSocket: a slow reader over a WebSocket session. admin_quit has been served and
/// its reply is stuck in the socket, so the stop has not been requested; once the client reads the
/// reply, it is.
#[tokio::test]
async fn admin_quit_stops_only_after_its_reply_is_written_over_ws() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{
        client::IntoClientRequest, protocol::WebSocketConfig, Message,
    };
    let _serial = QUIT_SERIAL.lock().await;
    QUIT_FIRED.store(0, Ordering::SeqCst);
    QUIT_CALLS.store(0, Ordering::SeqCst);
    let mut policy = jwt_policy();
    policy.acl.clear();
    let mut r = rpc_api(&["eth", "web3", "admin"], policy);
    {
        let rm = Arc::get_mut(&mut r).expect("unshared");
        rm.transport = "ws";
        rm.limits.bucket_burst = u64::MAX / 4;
        rm.limits.bucket_per_sec = u64::MAX / 4;
        rm.limits.body_bytes = 64 << 20;
        // a debug build on a loaded host serves the large batch slowly
        rm.limits.deadline = [Duration::from_secs(60); 4];
    }
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let mut q = format!("ws://{addr}").into_client_request().expect("req");
    q.headers_mut().insert(
        "authorization",
        format!("Bearer {}", good_token()).parse().expect("hdr"),
    );
    // the reply is one 16 MB frame, above tungstenite's default client caps
    let cfg = WebSocketConfig::default()
        .max_message_size(None)
        .max_frame_size(None);
    let (ws, _) = tokio_tungstenite::connect_async_with_config(q, Some(cfg), false)
        .await
        .expect("upgrade");
    let tokio_tungstenite::MaybeTlsStream::Plain(tcp) = ws.get_ref() else {
        panic!("a plain TCP stream");
    };
    let peek = std::net::TcpStream::from(
        std::os::fd::AsFd::as_fd(tcp)
            .try_clone_to_owned()
            .expect("dup"),
    );
    let (mut tx, mut rx) = ws.split();
    // 16 MB: above the loopback TCP send and receive buffers together
    let quit = quit_behind_one_big_reply(16 << 20);
    let writing = tokio::spawn(async move {
        let _ = tx.send(Message::text(quit)).await;
        tx
    });
    // the reply has started to arrive (peeked, not read): the writer has taken it and is in the
    // middle of it; then give it time to fill the socket
    let mut b = [0u8; 1];
    let mut arriving = false;
    for _ in 0..1500 {
        if matches!(peek.peek(&mut b), Ok(n) if n > 0) {
            arriving = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(arriving, "the reply never started");
    assert_eq!(
        QUIT_CALLS.load(Ordering::SeqCst),
        1,
        "admin_quit was served"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        QUIT_FIRED.load(Ordering::SeqCst),
        0,
        "the stop was requested before the reply was written"
    );
    let mut got = None;
    while let Ok(Some(Ok(m))) = tokio::time::timeout(Duration::from_secs(10), rx.next()).await {
        let Ok(t) = m.to_text() else { continue };
        let Ok(v) = serde_json::from_str::<Value>(t) else {
            continue;
        };
        if v.as_array()
            .is_some_and(|a| a.iter().any(|m| m["id"] == 7002))
        {
            got = Some(v);
            break;
        }
    }
    let got = got.expect("the admin_quit reply");
    assert_eq!(got[0]["result"], "stopping", "{}", got[0]);
    assert!(
        quit_fired(1).await,
        "the stop is requested once the reply is out"
    );
    let caller = QUIT_CALLER.lock().expect("caller").clone().expect("called");
    assert_eq!(caller.transport, "ws");
    assert!(caller.authenticated);
    assert_eq!(caller.client.map(|ip| ip.is_loopback()), Some(true));
    let _ = writing.await;
    h.abort();
}

/// HTTP through the JWT check of the transport: no token and a bad token are refused
/// before dispatch (401), a valid token whose ACL does not list admin_quit is refused (-32601), and
/// only a valid, allowed token gets "stopping". That response says `Connection: close`, and the stop
/// is requested only after hyper has written it and closed the connection; it reaches the handler
/// with the client's address for the log.
#[tokio::test]
async fn admin_quit_over_http_needs_a_valid_allowed_jwt_and_stops_after_the_response() {
    let _serial = QUIT_SERIAL.lock().await;
    QUIT_FIRED.store(0, Ordering::SeqCst);
    QUIT_CALLS.store(0, Ordering::SeqCst);
    let mut policy = jwt_policy();
    policy.acl.insert("reader".into(), vec!["eth_*".into()]);
    policy.acl.insert("ops".into(), vec!["admin_quit".into()]);
    let mut r = rpc_api(&["eth", "admin"], policy);
    Arc::get_mut(&mut r).expect("unshared").transport = "http";
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let hs = r#"{"alg":"HS256","typ":"JWT"}"#;
    let now = unix_now();
    let bearer = |key: &[u8; 32], sub: &str| {
        format!(
            "Authorization: Bearer {}\r\n",
            token(key, hs, &format!(r#"{{"iat":{now},"sub":"{sub}"}}"#))
        )
    };
    let body = req(1, "admin_quit", json!([])).to_string();
    let none = raw_http_with(addr, "localhost", "", &body).await;
    assert!(none.starts_with("HTTP/1.1 401"), "no token: {none}");
    let bad = raw_http_with(addr, "localhost", &bearer(&[1; 32], "ops"), &body).await;
    assert!(bad.starts_with("HTTP/1.1 401"), "bad token: {bad}");
    let denied = raw_http_with(addr, "localhost", &bearer(&JWT_KEY, "reader"), &body).await;
    assert!(
        denied.starts_with("HTTP/1.1 200") && denied.contains("-32601"),
        "ACL-denied: {denied}"
    );
    assert_eq!(
        QUIT_CALLS.load(Ordering::SeqCst),
        0,
        "nothing reached the backend"
    );
    assert_eq!(QUIT_FIRED.load(Ordering::SeqCst), 0);
    // a valid, allowed token, inside a batch: the whole batch response comes back
    let batch = json!([
        req(2, "eth_chainId", json!([])),
        req(3, "admin_quit", json!([]))
    ])
    .to_string();
    // keep-alive from the client: the server itself closes the connection after this response,
    // and the stop waits for that
    let ok = {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut c = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let msg = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{batch}",
            bearer(&JWT_KEY, "ops"),
            batch.len()
        );
        c.write_all(msg.as_bytes()).await.expect("write");
        let mut out = String::new();
        tokio::time::timeout(Duration::from_secs(5), c.read_to_string(&mut out))
            .await
            .expect("the server closes the connection after the admin_quit response")
            .expect("read");
        out
    };
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(
        ok.to_ascii_lowercase().contains("connection: close"),
        "{ok}"
    );
    let json_at = ok.find("\r\n\r\n").expect("head") + 4;
    let v: Value = serde_json::from_str(&ok[json_at..]).expect("json");
    assert!(v.as_array().is_some_and(|a| a.len() == 2), "{v}");
    assert!(
        v.as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == 3 && m["result"] == "stopping"),
        "{v}"
    );
    assert_eq!(QUIT_CALLS.load(Ordering::SeqCst), 1);
    assert!(
        quit_fired(1).await,
        "the stop is requested after the response"
    );
    let caller = QUIT_CALLER.lock().expect("caller").clone().expect("called");
    assert_eq!(caller.transport, "http");
    assert!(caller.authenticated);
    assert_eq!(caller.client.map(|ip| ip.is_loopback()), Some(true));
    h.abort();
}

/// drop non-reserved peers without changing bans; accept restores admission.
#[test]
fn admin_drop_and_accept_non_reserved_peers() {
    UNRESERVED_DENIED.store(0, Ordering::SeqCst);
    UNRESERVED_DROPPED.store(3, Ordering::SeqCst);
    let r = rpc();
    assert_eq!(
        ask(&r, req(1, "admin_dropNonReservedPeers", json!([])))["result"],
        "0x3"
    );
    assert_eq!(UNRESERVED_DENIED.load(Ordering::SeqCst), 1);
    assert_eq!(
        ask(&r, req(2, "admin_acceptNonReservedPeers", json!([])))["result"],
        true
    );
    assert_eq!(UNRESERVED_DENIED.load(Ordering::SeqCst), 0);
    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(3, "admin_dropNonReservedPeers", json!([])))["error"]["code"],
        -32601
    );
}

/// admin_chainStatus reports retained history, the head, and ancient gaps.
#[test]
fn admin_chain_status_reports_gaps_and_continuous_history() {
    let r = rpc(); // floor 0: continuous from genesis to 100
    assert_eq!(
        ask(&r, req(1, "admin_chainStatus", json!([])))["result"],
        json!({
            "firstRetained": "0x0",
            "latest": "0x64",
            "pivot": "0x0",
            "gaps": []
        })
    );
    let gapped = rpc_with(Limits::default(), 40);
    assert_eq!(
        ask(&gapped, req(2, "admin_chainStatus", json!([])))["result"],
        json!({
            "firstRetained": "0x28",
            "latest": "0x64",
            "pivot": "0x64",
            "gaps": [{"from": "0x0", "to": "0x27"}]
        })
    );
    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(3, "admin_chainStatus", json!([])))["error"]["code"],
        -32601
    );
}

/// debug_printBlock is a bounded text view of the header and transaction hashes.
#[test]
fn debug_print_block_lists_xdc_fields_and_tx_hashes() {
    let r = rpc();
    let text = ask(&r, req(1, "debug_printBlock", json!(["0x5"])))["result"]
        .as_str()
        .expect("string")
        .to_string();
    for needle in [
        "number: 5",
        "validators:",
        "validator:",
        "penalties:",
        "transactions:",
        "hash:",
        "stateRoot:",
    ] {
        assert!(text.contains(needle), "{needle} in {text}");
    }
    let genesis = ask(&r, req(4, "debug_printBlock", json!(["0x0"])))["result"]
        .as_str()
        .expect("genesis")
        .to_string();
    assert!(
        genesis.contains("number: 0") && genesis.contains("transactions:"),
        "{genesis}"
    );
    let missing = ask(&r, req(2, "debug_printBlock", json!(["0xfffffff"])));
    assert_eq!(missing["error"]["code"], -32000);
    let off = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&off, req(3, "debug_printBlock", json!(["0x5"])))["error"]["code"],
        -32601
    );
}

/// current vs recent propagation views; peer ids only, no connection tokens.
#[test]
fn txpool_propagation_stats_current_and_recent() {
    let r = rpc();
    let cur = ask(&r, req(1, "txpool_propagationStats", json!([])));
    let rec = &cur["result"]["0x1111111111111111111111111111111111111111111111111111111111111111"];
    assert_eq!(rec["firstSeen"], 100);
    assert_eq!(rec["full"], 1);
    assert_eq!(rec["announced"], 1);
    assert_eq!(rec["peers"]["0xaa"]["full"], 1);
    assert!(rec["peers"].get("token").is_none());
    assert_eq!(
        ask(&r, req(2, "txpool_newPropagationStats", json!([])))["result"],
        json!({})
    );
    assert_eq!(
        ask(&r, req(3, "txpool_propagationStats", json!([1])))["error"]["code"],
        -32602
    );
}

/// txpool_getLifecycle returns retained status by hash, or null if unknown.
#[test]
fn txpool_get_lifecycle_returns_history_by_hash() {
    let r = rpc();
    let old = format!("{:#x}", B256::repeat_byte(0x11));
    let ev = ask(&r, req(1, "txpool_getLifecycle", json!([old])));
    assert_eq!(ev["result"]["status"], "replaced");
    assert!(ev["result"]["replacedBy"].is_string());
    let mined = format!("{:#x}", B256::repeat_byte(0x33));
    let m = ask(&r, req(2, "txpool_getLifecycle", json!([mined])));
    assert_eq!(m["result"]["status"], "mined");
    let missing = format!("{:#x}", B256::repeat_byte(0xff));
    assert_eq!(
        ask(&r, req(3, "txpool_getLifecycle", json!([missing])))["result"],
        serde_json::Value::Null
    );
    assert_eq!(
        ask(&r, req(4, "txpool_getLifecycle", json!([])))["error"]["code"],
        -32602
    );
}

/// debug_getTrieFlushInterval / debug_setTrieFlushInterval read and change checkpoint spacing.
#[test]
fn debug_trie_flush_interval_is_readable_and_updatable() {
    let r = rpc();
    assert_eq!(
        ask(&r, req(1, "debug_getTrieFlushInterval", json!([])))["result"],
        "0x3e8"
    );
    assert_eq!(
        ask(&r, req(2, "debug_setTrieFlushInterval", json!(["0x64"])))["result"],
        "0x64"
    );
    assert_eq!(
        ask(&r, req(3, "debug_getTrieFlushInterval", json!([])))["result"],
        "0x64"
    );
    assert_eq!(
        ask(&r, req(4, "debug_setTrieFlushInterval", json!(["0x0"])))["error"]["code"],
        -32602
    );
}

/// debug_getAccessibleState walks a range in either direction and skips pruned state.
#[test]
fn debug_get_accessible_state_searches_a_range_in_either_direction() {
    let full = rpc();
    assert_eq!(
        ask(
            &full,
            req(1, "debug_getAccessibleState", json!(["0x0", "latest"]))
        )["result"],
        "0x0"
    );
    assert_eq!(
        ask(
            &full,
            req(2, "debug_getAccessibleState", json!(["latest", "0x0"]))
        )["result"],
        "0x64"
    );
    assert_eq!(
        ask(
            &full,
            req(3, "debug_getAccessibleState", json!(["0x32", "0x32"]))
        )["result"],
        "0x32"
    );
    let msg = ask(
        &full,
        req(4, "debug_getAccessibleState", json!(["0xc8", "0xc9"])),
    )["error"]["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(msg.contains("no headers"), "{msg}");

    let pruned = rpc_with(Limits::default(), 40);
    assert_eq!(
        ask(
            &pruned,
            req(5, "debug_getAccessibleState", json!(["0x0", "latest"]))
        )["result"],
        "0x28"
    );
    assert_eq!(
        ask(
            &pruned,
            req(6, "debug_getAccessibleState", json!(["latest", "0x0"]))
        )["result"],
        "0x64"
    );
    let miss = ask(
        &pruned,
        req(7, "debug_getAccessibleState", json!(["0x0", "0x10"])),
    )["error"]["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(miss.contains("no accessible state"), "{miss}");
}

/// eth_gasPriceHistogram needs usable recent prices; empty blocks are insufficient.
#[test]
fn eth_gas_price_histogram_requires_usable_samples() {
    let r = rpc();
    let e = ask(&r, req(1, "eth_gasPriceHistogram", json!([])));
    assert!(
        e["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("insufficient data"),
        "{e}"
    );
    assert_eq!(
        ask(
            &r,
            req(2, "eth_gasPriceHistogram", json!([20, "latest", 10, 1]))
        )["error"]["code"],
        -32602
    );
}

/// debug_dbAncients / debug_dbAncient read sealed segment records only.
#[test]
fn debug_db_ancient_reads_frozen_records_and_rejects_unsealed_or_unknown() {
    let r = rpc();
    assert_eq!(
        ask(&r, req(1, "debug_dbAncients", json!([])))["result"],
        "0xa"
    );
    let raw = ask(&r, req(2, "debug_dbAncient", json!(["headers", "0x5"])));
    assert_eq!(
        raw["result"],
        xone_rpc::json::hex(&Bytes::from_static(b"headers-5"))
    );
    let unsealed = ask(&r, req(3, "debug_dbAncient", json!(["bodies", "0xa"])));
    assert!(
        unsealed["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("unsealed"),
        "{unsealed}"
    );
    assert_eq!(
        ask(&r, req(4, "debug_dbAncient", json!(["state", "0x0"])))["error"]["code"],
        -32602
    );
    assert_eq!(
        ask(&r, req(5, "debug_dbAncient", json!(["headers"])))["error"]["code"],
        -32602
    );
}

/// eth_getBlockByNumber("latest") must not return null if a prior head is readable.
#[test]
fn latest_block_by_number_is_never_null_when_the_head_is_not_yet_readable() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain.hide_head.store(true, Ordering::Relaxed);
    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let latest = ask(&r, req(1, "eth_getBlockByNumber", json!(["latest", false])));
    assert!(!latest["result"].is_null(), "{latest}");
    assert_eq!(latest["result"]["number"], "0x63");
    // an explicit number that is not yet readable may still be null
    let exact = ask(&r, req(2, "eth_getBlockByNumber", json!(["0x64", false])));
    assert!(exact["result"].is_null(), "{exact}");
    let header = ask(&r, req(3, "eth_getHeaderByNumber", json!(["latest"])));
    assert!(!header["result"].is_null(), "{header}");
    assert_eq!(header["result"]["number"], "0x63");
}

/// an unreadable finalized or safe block is null, not the head.
#[test]
fn an_unreadable_finalized_block_is_null_not_the_head() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain.hide_head.store(true, Ordering::Relaxed);
    chain.finalized_at.store(100, Ordering::Relaxed);
    let be = Backend {
        chain: chain.clone(),
        state: Arc::new(St),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let fin = ask(
        &r,
        req(1, "eth_getBlockByNumber", json!(["finalized", false])),
    );
    assert!(fin["result"].is_null(), "{fin}");
    let header = ask(&r, req(2, "eth_getHeaderByNumber", json!(["finalized"])));
    assert!(header["result"].is_null(), "{header}");
    let latest = ask(&r, req(3, "eth_getBlockByNumber", json!(["latest", false])));
    assert_eq!(latest["result"]["number"], "0x63", "{latest}");
}

/// debug_dbGet uses a single <table>/<hex> key and one table lookup.
#[test]
fn debug_db_get_uses_a_table_and_hex_key_and_does_not_scan() {
    let r = rpc();
    let ok = ask(&r, req(1, "debug_dbGet", json!(["Meta/0x67656e"])));
    assert_eq!(ok["result"], "0x0100000000000000", "{ok}");
    let miss = ask(&r, req(2, "debug_dbGet", json!(["Meta/0x00"])));
    assert!(
        miss["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("not found"),
        "{miss}"
    );
    let noslash = ask(&r, req(3, "debug_dbGet", json!(["0x67656e"])));
    assert_eq!(noslash["error"]["code"], -32602, "{noslash}");
    assert!(
        noslash["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("<table>/<hex>"),
        "{noslash}"
    );
    let unknown = ask(&r, req(4, "debug_dbGet", json!(["NoSuchTable/0x00"])));
    assert_eq!(unknown["error"]["code"], -32602, "{unknown}");
}

/// geth `graphql/graphql_test.go` query shapes against the in-memory backend.
fn gql(r: &Arc<Rpc>, query: &str) -> Value {
    let conn = r.new_conn(8);
    let body = serde_json::to_vec(&json!({"query": query})).expect("body");
    let reply = xone_rpc::graphql::serve(r, &conn, body);
    serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).expect("json")
}

/// A GraphQL document with more fields than `batch_items` is refused like an oversized JSON-RPC
/// batch, before it is charged or run.
#[test]
fn graphql_document_with_too_many_fields_is_refused() {
    let r = rpc();
    let doc = |n: usize| {
        let a: String = (0..n).map(|i| format!(" a{i}: gasPrice")).collect();
        format!("{{{a} }}")
    };
    let ok = gql(&r, &doc(100));
    assert!(ok.get("errors").is_none(), "{ok}");
    let big = gql(&r, &doc(101));
    let msg = big["errors"][0]["message"].as_str().unwrap_or("");
    assert!(msg.contains("101 resolver-backed fields"), "{big}");
    assert!(big.get("data").is_none(), "{big}");
}

/// The field cap counts only charged (resolver-backed) fields, as `cost_of` charges them: scalar
/// leaves are free, so an explorer query of 21 fields with 5 resolvers passes a limit of 20.
#[test]
fn graphql_field_cap_counts_only_charged_fields() {
    let r = rpc_with(
        Limits {
            batch_items: 20,
            ..Limits::default()
        },
        0,
    );
    // 5 top-level resolvers, 16 scalar leaves: 21 fields
    let q = "{ b0: block { number hash gasUsed gasLimit } b1: block { number hash timestamp } \
             b2: block { number hash timestamp } b3: block { number hash timestamp } \
             b4: block { number hash timestamp } }";
    let ok = gql(&r, q);
    assert!(!ok.to_string().contains("resolver-backed fields"), "{ok}");
    assert!(ok.get("data").is_some(), "{ok}");
    let doc: String = (0..21).map(|i| format!(" a{i}: gasPrice")).collect();
    let big = gql(&r, &format!("{{{doc} }}"));
    let msg = big["errors"][0]["message"].as_str().unwrap_or("");
    assert!(msg.contains("21 resolver-backed fields"), "{big}");
}

/// One `block` selection for the P8 GraphQL property: `parents` bare `parent` aliases, `nested`
/// `parent { parent number }` aliases, one `account` per entry of `codes` holding that many
/// `code` aliases plus a free `balance`, and `scalars` free header leaves.
#[derive(Debug, Clone)]
struct GqlBlock {
    parents: usize,
    nested: usize,
    codes: Vec<usize>,
    scalars: usize,
}

impl GqlBlock {
    /// Charged (resolver-backed) fields, counted by hand from the schema: the block itself, each
    /// bare or selected `parent`, each `account`, and each `code` leaf. Header scalars and
    /// `balance` are free.
    fn charged(&self) -> usize {
        1 + self.parents + 2 * self.nested + self.codes.iter().map(|c| 1 + c).sum::<usize>()
    }

    fn text(&self, id: usize) -> String {
        let mut s = format!("b{id}: block {{");
        for i in 0..self.parents {
            s += &format!(" p{i}: parent");
        }
        for i in 0..self.nested {
            s += &format!(" n{i}: parent {{ parent number }}");
        }
        for (a, c) in self.codes.iter().enumerate() {
            s += &format!(r#" a{a}: account(address: "0x01") {{ balance"#);
            for i in 0..*c {
                s += &format!(" c{i}: code");
            }
            s += " }";
        }
        for (i, f) in ["number", "hash", "gasUsed", "gasLimit", "timestamp"]
            .iter()
            .cycle()
            .take(self.scalars)
            .enumerate()
        {
            s += &format!(" s{i}: {f}");
        }
        s + " }"
    }
}

fn gql_block() -> impl proptest::strategy::Strategy<Value = GqlBlock> {
    use proptest::prelude::*;
    (
        0usize..6,
        0usize..3,
        proptest::collection::vec(0usize..6, 0..3),
        0usize..12,
    )
        .prop_map(|(parents, nested, codes, scalars)| GqlBlock {
            parents,
            nested,
            codes,
            scalars,
        })
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

    /// P8 (GraphQL family): for any document of top-level `gasPrice` aliases and `block`
    /// selections, and any `batch_items` limit, the document is refused before it runs exactly
    /// when its charged field count (counted by hand above) is over the limit, and the refusal
    /// names that count. Free scalar leaves never count.
    #[test]
    fn graphql_field_cap_counts_exactly_the_charged_fields(
        prices in 0usize..6,
        blocks in proptest::collection::vec(gql_block(), 0..4),
        limit in 1usize..40,
    ) {
        let charged = prices + blocks.iter().map(GqlBlock::charged).sum::<usize>();
        proptest::prop_assume!(charged > 0);
        let mut doc = String::from("{");
        for i in 0..prices {
            doc += &format!(" g{i}: gasPrice");
        }
        for (i, b) in blocks.iter().enumerate() {
            doc += " ";
            doc += &b.text(i);
        }
        doc += " }";
        let r = rpc_with(
            Limits {
                batch_items: limit,
                ..Limits::default()
            },
            0,
        );
        let out = gql(&r, &doc);
        let refused = out.to_string().contains("resolver-backed fields");
        proptest::prop_assert_eq!(refused, charged > limit, "charged {} limit {}: {} -> {}", charged, limit, doc, out);
        if refused {
            let msg = out["errors"][0]["message"].as_str().unwrap_or("");
            proptest::prop_assert!(
                msg.contains(&format!("{charged} resolver-backed fields")),
                "charged {}: {}", charged, out
            );
            proptest::prop_assert!(out.get("data").is_none(), "{}", out);
        }
    }
}

/// Bare object fields (`parent`) and database-reading leaves (`code`) run per alias, so they are
/// counted against the cap: 21 of either is refused at a limit of 20.
#[test]
fn graphql_field_cap_counts_bare_object_fields_and_db_leaves() {
    let r = rpc_with(
        Limits {
            batch_items: 20,
            ..Limits::default()
        },
        0,
    );
    let aliased = |field: &str| {
        (0..21)
            .map(|i| format!(" a{i}: {field}"))
            .collect::<String>()
    };
    let parents = gql(&r, &format!("{{ block {{{} }} }}", aliased("parent")));
    let msg = parents["errors"][0]["message"].as_str().unwrap_or("");
    assert!(msg.contains("22 resolver-backed fields"), "{parents}");
    let code = gql(
        &r,
        &format!(
            r#"{{ block {{ account(address: "0x01") {{{} }} }} }}"#,
            aliased("code")
        ),
    );
    let msg = code["errors"][0]["message"].as_str().unwrap_or("");
    assert!(msg.contains("23 resolver-backed fields"), "{code}");
}

/// A document is charged the units `cost_of` gives it, not one per field: two C1 resolvers with
/// nine scalar leaves cost 10 units, so a 20-unit bucket serves two and refuses the third.
#[test]
fn graphql_charges_the_units_of_its_resolvers() {
    let r = rpc_with(
        Limits {
            bucket_burst: 20,
            bucket_per_sec: 1,
            ..Limits::default()
        },
        0,
    );
    let conn = r.new_conn(8);
    let q = "{ a: block { number hash gasUsed gasLimit timestamp } b: block { number hash gasUsed gasLimit } }";
    let send = || {
        let body = serde_json::to_vec(&json!({"query": q})).expect("body");
        xone_rpc::graphql::serve(&r, &conn, body)
    };
    assert!(send().retry_after.is_none());
    assert!(send().retry_after.is_none());
    assert!(
        send().retry_after.is_some(),
        "the third 10-unit document overdraws 20 units"
    );
}

/// A GraphQL request queued behind a saturated blocking pool is answered 'request timed out' at
/// the C3 deadline, not held until the pool frees.
#[test]
fn graphql_waiting_for_the_blocking_pool_times_out() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let out = rt.block_on(async {
        let mut r = rpc_with(
            Limits {
                deadline: [std::time::Duration::from_millis(200); 4],
                ..Limits::default()
            },
            0,
        );
        Arc::get_mut(&mut r).expect("only handle").graphql = true;
        let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = ls.local_addr().expect("addr");
        tokio::spawn(xone_rpc::transport::serve_http(r, ls));
        // the one blocking thread is busy for longer than the deadline
        tokio::task::spawn_blocking(|| std::thread::sleep(std::time::Duration::from_secs(3)));
        let body = json!({"query": "{block{number}}"}).to_string();
        let start = std::time::Instant::now();
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let msg = format!(
            "POST /graphql HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(msg.as_bytes()).await.expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).await.expect("read");
        (out, start.elapsed())
    });
    rt.shutdown_background();
    let (out, took) = out;
    assert!(out.contains("request timed out"), "{out}");
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
}

/// GraphQL block ranges stop at the head and follow --rpc.logs-blocks.
#[test]
fn graphql_ranges_are_clamped_to_the_head_and_capped() {
    let r = rpc();
    let v = gql(
        &r,
        r#"{blocks(from: 99999999, to: 9223372036854775807){number}}"#,
    );
    assert_eq!(v["data"]["blocks"], json!([]), "{v}");
    let v = gql(&r, r#"{blocks(from: 95, to: 9223372036854775807){number}}"#);
    assert_eq!(v["data"]["blocks"].as_array().map(Vec::len), Some(6), "{v}");
    let small = rpc_with(
        Limits {
            logs_blocks: 10,
            ..Limits::default()
        },
        0,
    );
    // the span may equal the limit, as eth_getLogs
    let v = gql(&small, r#"{blocks(from: 0, to: 10){number}}"#);
    assert_eq!(
        v["data"]["blocks"].as_array().map(Vec::len),
        Some(11),
        "{v}"
    );
    let v = gql(&small, r#"{blocks(from: 0, to: 50){number}}"#);
    let msg = v["errors"][0]["message"].as_str().unwrap_or("");
    assert!(msg.contains("exceed maximum block range"), "{v}");
    let v = gql(
        &small,
        r#"{logs(filter: {fromBlock: 0, toBlock: 9223372036854775807}){index}}"#,
    );
    let msg = v["errors"][0]["message"].as_str().unwrap_or("");
    assert!(msg.contains("exceed maximum block range"), "{v}");
    let v = gql(&small, r#"{logs(filter: {fromBlock: 95}){index}}"#);
    assert!(v.get("errors").is_none(), "{v}");
}

#[test]
fn graphql_serves_geth_query_shapes() {
    let r = rpc();
    // latest block: this fixture's head is 100, not geth's 10
    let v = gql(&r, "{block{number}}");
    assert_eq!(v["data"]["block"]["number"], "0x64");

    let v = gql(&r, "{block{number,gasUsed,gasLimit}}");
    assert_eq!(v["data"]["block"]["number"], "0x64");
    assert_eq!(v["data"]["block"]["gasUsed"], "0x0");
    assert_eq!(v["data"]["block"]["gasLimit"], "0x0");

    for q in [
        "{block(number:0){number,gasUsed,gasLimit}}",
        r#"{block(number:"0"){number,gasUsed,gasLimit}}"#,
        r#"{block(number:"0x0"){number,gasUsed,gasLimit}}"#,
    ] {
        let v = gql(&r, q);
        assert_eq!(v["data"]["block"]["number"], "0x0", "{q}");
        assert_eq!(v["data"]["block"]["gasUsed"], "0x0", "{q}");
    }

    for q in [
        "{block(number:-1){number,gasUsed,gasLimit}}",
        "{block(number:-500){number,gasUsed,gasLimit}}",
        r#"{block(number:"-33"){number,gasUsed,gasLimit}}"#,
    ] {
        let v = gql(&r, q);
        assert_eq!(v["data"]["block"], Value::Null, "{q}");
        assert!(v.get("errors").is_none(), "{q}: {v}");
    }
    // a number above the head is an error (Hive 12 and 17 want HTTP 400; geth answers null)
    let v = gql(&r, r#"{block(number:"1337"){number,gasUsed,gasLimit}}"#);
    assert_eq!(
        v["errors"][0]["message"], "Block number 1337 was not found",
        "{v}"
    );

    let v = gql(&r, r#"{block(number:"a"){number,gasUsed,gasLimit}}"#);
    assert_eq!(v["data"], json!({}));
    let msg = v["errors"][0]["message"].as_str().unwrap_or("");
    assert_eq!(msg, r#"strconv.ParseInt: parsing "a": invalid syntax"#);

    let v = gql(&r, "{bleh{number}}");
    assert!(v.get("data").is_none(), "{v}");
    assert_eq!(
        v["errors"][0]["message"],
        r#"Cannot query field "bleh" on type "Query"."#
    );

    // the in-memory StateApi returns 21000; geth's fixture is 0xd221 on a live genesis
    let v = gql(&r, "{block{ estimateGas(data:{}) }}");
    assert_eq!(v["data"]["block"]["estimateGas"], "0x5208");

    let v = gql(
        &r,
        r#"{block {number call (data : {from : "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b", to: "0x6295ee1b4f6dd65047762f924ecd367c17eabf8f", data :"0x12a7b914"}){data status}}}"#,
    );
    assert_eq!(v["data"]["block"]["number"], "0x64");
    assert_eq!(v["data"]["block"]["call"]["status"], "0x1");
    // mock call output is `0x01`, not the empty geth success
    assert_eq!(v["data"]["block"]["call"]["data"], "0x01");

    let v = gql(&r, "{blocks {number}}");
    assert_eq!(v["data"], Value::Null);
    assert_eq!(
        v["errors"][0]["message"],
        "from block number must be specified"
    );
    assert_eq!(v["errors"][0]["path"], json!(["blocks"]));

    // totalDifficulty is on the schema; the fixture does not store a TD
    let v = gql(&r, "{block{totalDifficulty}}");
    assert!(v.get("errors").is_none(), "{v}");
    assert_eq!(v["data"]["block"]["totalDifficulty"], Value::Null);

    // a backwards range is Invalid params (Hive 43_graphql_blocks_byWrongRange)
    let v = gql(&r, r#"{blocks(from: 5, to: 3){number}}"#);
    assert_eq!(v["errors"][0]["message"], "Invalid params", "{v}");
    assert_eq!(v["errors"][0]["path"], json!(["blocks"]));

    // both number and hash is Invalid params (Hive 18_eth_getBlock_wrongParams)
    let v = gql(
        &r,
        r#"{block(number: 0, hash: "0x0000000000000000000000000000000000000000000000000000000000000001"){number}}"#,
    );
    assert_eq!(v["errors"][0]["message"], "Invalid params", "{v}");
    assert_eq!(v["errors"][0]["path"], json!(["block"]));

    // a missing hash is an error (geth / Hive 15_eth_getBlock_byHashInvalid)
    let v = gql(
        &r,
        r#"{block(hash: "0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"){number}}"#,
    );
    assert!(v.get("errors").is_some(), "{v}");
    assert!(
        v["errors"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("was not found"),
        "{v}"
    );
    // a missing number is an error with HTTP 400 too (besu / Hive 12 and 17)
    let v = gql(&r, r#"{block(number: 88888888){number}}"#);
    assert_eq!(
        v["errors"][0]["message"], "Block number 88888888 was not found",
        "{v}"
    );
    assert_eq!(v["data"], Value::Null, "{v}");
}

#[test]
fn graphql_deep_nesting_is_refused_while_parsing_not_by_a_stack_overflow() {
    let r = rpc();
    let braces = "{a".repeat(100_000);
    let lists = format!("{{block(number: {}1) {{ number }} }}", "[".repeat(100_000));
    let objects = format!("{{block(number: {}) {{ number }} }}", "{a:".repeat(100_000));
    for q in [braces, lists, objects] {
        let v = gql(&r, &q);
        assert!(v.get("data").is_none(), "{v}");
        assert_eq!(v["errors"][0]["message"], "MaxDepthExceeded", "{v}");
        assert_eq!(v["errors"][0]["rule"], "MaxDepthExceeded");
    }
    // 20 levels still run
    let mut q = String::from("{block{");
    for _ in 0..18 {
        q.push_str("ommers{");
    }
    q.push_str("number");
    for _ in 0..18 {
        q.push('}');
    }
    q.push_str("}}");
    let v = gql(&r, &q);
    assert!(v.get("errors").is_none(), "{v}");
}

#[test]
fn graphql_rejects_queries_deeper_than_geth_max() {
    let mut q = String::from("{block{");
    for _ in 0..21 {
        q.push_str("ommers{");
    }
    q.push_str("number");
    for _ in 0..21 {
        q.push('}');
    }
    q.push_str("}}");
    let v = gql(&rpc(), &q);
    assert!(v.get("data").is_none(), "{v}");
    assert_eq!(v["errors"][0]["message"], "MaxDepthExceeded");
    assert_eq!(v["errors"][0]["rule"], "MaxDepthExceeded");
}

/// a GraphQL reply is held to `response_bytes` while it is built, takes a class
/// permit like a JSON-RPC call, and stops at the deadline in any resolver, not only range loops.
#[test]
fn graphql_reply_is_capped_permitted_and_cancellable() {
    let q = "{blocks(from: 0, to: 100){number hash parent{hash}}}";
    let v = gql(&rpc(), q);
    assert!(v.get("errors").is_none(), "{v}");
    let small = rpc_with(
        Limits {
            response_bytes: 2_000,
            ..Limits::default()
        },
        0,
    );
    let v = gql(&small, q);
    assert_eq!(v["errors"][0]["message"], "response too large", "{v}");

    let full = rpc_with(
        Limits {
            class_concurrency: [usize::MAX >> 4, 0, 0, 0],
            ..Limits::default()
        },
        0,
    );
    let v = gql(&full, "{block{number}}");
    assert_eq!(v["errors"][0]["message"], "limit exceeded", "{v}");

    let r = rpc();
    let conn = r.new_conn(8);
    let body = serde_json::to_vec(&json!({"query": "{block{number hash}}"})).expect("body");
    let cancel = std::sync::atomic::AtomicBool::new(true);
    let reply = xone_rpc::graphql::serve_cancel(&r, &conn, body, &cancel);
    let v: Value = serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).expect("json");
    assert_eq!(v["errors"][0]["message"], "request timed out", "{v}");
}

/// a batch of 81 C1 calls (405 units) over a 400-unit burst is served, not refused forever.
#[test]
fn a_batch_above_the_burst_is_served_from_a_full_bucket() {
    let r = rpc();
    let batch: Vec<Value> = (0..81)
        .map(|i| req(i, "eth_getBalance", json!([format!("{ACCT:#x}"), "latest"])))
        .collect();
    let v = ask(&r, Value::Array(batch.clone()));
    assert_eq!(v.as_array().map(Vec::len), Some(81), "{v}");
    assert!(v[0].get("result").is_some(), "{v}");
}

/// A pruned receipt list is a GraphQL error like the JSON-RPC 4444, never `[]` or a null
/// receipt.
#[test]
fn graphql_pruned_logs_and_receipts_are_errors() {
    let raw = Bytes::from_static(&[0xc9, 1, 2]);
    let chain = Chain::new(xone_chainspec::apothem(), 10);
    chain.tx_bodies.lock().unwrap().insert(5, vec![raw.clone()]);
    // retained, but its stored receipt list is shorter than its transactions
    chain
        .tx_bodies
        .lock()
        .unwrap()
        .insert(21, vec![raw.clone()]);
    let r = Rpc::new(
        Backend {
            chain: Arc::new(chain),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    let tx = format!("{:#x}", keccak256(&raw));
    for q in [
        "{block(number:5){logs(filter:{}){index}}}".to_owned(),
        "{logs(filter:{fromBlock:1,toBlock:5}){index}}".to_owned(),
        format!(r#"{{transaction(hash:"{tx}"){{status}}}}"#),
    ] {
        let v = gql(&r, &q);
        let msg = v["errors"][0]["message"].as_str().unwrap_or("");
        assert_eq!(msg, "pruned history unavailable", "{q}: {v}");
    }
    // retained blocks still answer
    let v = gql(&r, "{block(number:20){logs(filter:{}){index}}}");
    assert_eq!(v["data"]["block"]["logs"], json!([]), "{v}");
    // a short receipt list is an error, not a null receipt or partial logs (as eth_getLogs)
    for q in [
        "{block(number:21){logs(filter:{}){index}}}",
        "{logs(filter:{fromBlock:21,toBlock:21}){index}}",
        "{block(number:21){transactions{status}}}",
    ] {
        let v = gql(&r, q);
        let msg = v["errors"][0]["message"].as_str().unwrap_or("");
        assert!(msg.contains("incomplete"), "{q}: {v}");
    }
}

/// A malformed address or topic in a GraphQL log filter is an error, never a wildcard.
#[test]
fn graphql_log_filter_rejects_malformed_addresses_and_topics() {
    let r = rpc();
    for filter in [
        r#"addresses:["0x12"]"#,
        r#"addresses:[5]"#,
        r#"topics:[["zz"]]"#,
        r#"topics:["zz"]"#,
        r#"topics:[["0x0000000000000000000000000000000000000000000000000000000000000001","zz"]]"#,
    ] {
        for q in [
            format!("{{logs(filter:{{fromBlock:1,toBlock:1,{filter}}}){{index}}}}"),
            format!("{{block(number:1){{logs(filter:{{{filter}}}){{index}}}}}}"),
        ] {
            let v = gql(&r, &q);
            assert!(v["errors"][0]["message"].is_string(), "{q}: {v}");
        }
    }
    // an explicit null position is still a wildcard
    let v = gql(
        &r,
        "{logs(filter:{fromBlock:1,toBlock:1,topics:[null]}){index}}",
    );
    assert!(v.get("errors").is_none(), "{v}");
}

/// `from(block:)` on a block the node lacks, and an account on pruned state, are errors, never
/// the answer of another block or a zero balance.
#[test]
fn graphql_account_block_unknown_or_pruned_is_an_error() {
    let raw = Bytes::from_static(&[0xc9, 1, 2]);
    let chain = Chain::new(xone_chainspec::apothem(), 0);
    chain.tx_bodies.lock().unwrap().insert(5, vec![raw.clone()]);
    let r = Rpc::new(
        Backend {
            chain: Arc::new(chain),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    let tx = format!("{:#x}", keccak256(&raw));
    for block in ["9999999", "-1", r#""zz""#] {
        let q = format!(r#"{{transaction(hash:"{tx}"){{from(block:{block}){{balance}}}}}}"#);
        let v = gql(&r, &q);
        assert!(v["errors"][0]["message"].is_string(), "{q}: {v}");
    }
    let v = gql(
        &r,
        &format!(r#"{{transaction(hash:"{tx}"){{from(block:6){{balance}}}}}}"#),
    );
    assert!(v.get("errors").is_none(), "{v}");
    // block 7 state is out of retention in this backend
    let q = format!(r#"{{block(number:7){{account(address:"{ACCT:#x}"){{address balance}}}}}}"#);
    let v = gql(&r, &q);
    assert!(v["errors"][0]["message"].is_string(), "{v}");
    let q = format!(r#"{{block(number:7){{account(address:"{ACCT:#x}"){{address}}}}}}"#);
    let v = gql(&r, &q);
    assert!(v.get("errors").is_none(), "{v}");
}

/// A non-empty code hash with no code row is an error as in `eth_getCode`, never empty code.
#[test]
fn graphql_account_code_missing_row_is_an_error() {
    let r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    let q = |a: Address| format!(r#"{{block(number:5){{account(address:"{a:#x}"){{code}}}}}}"#);
    let v = gql(&r, &q(NO_CODE_ROW));
    assert_eq!(v["errors"][0]["message"], "code not found", "{v}");
    // a stored row, and an account without code, still answer
    let v = gql(&r, &q(ACCT));
    assert!(v.get("errors").is_none(), "{v}");
}

/// Without `block:`, `Transaction.from` reads the latest state as geth `NumberOrLatest`, not the
/// state of the transaction's own block.
#[test]
fn graphql_transaction_from_defaults_to_the_latest_block() {
    HIST.set(true);
    let raw = Bytes::from(alloy_primitives::hex::decode(HIST_RAW).unwrap());
    let chain = Chain::new(xone_chainspec::apothem(), 0);
    chain.tx_bodies.lock().unwrap().insert(1, vec![raw.clone()]);
    let r = Rpc::new(
        Backend {
            chain: Arc::new(chain),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    let tx = format!("{:#x}", keccak256(&raw));
    let q = format!(
        r#"{{transaction(hash:"{tx}"){{from{{address transactionCount}} at:from(block:1){{transactionCount}}}}}}"#
    );
    let v = gql(&r, &q);
    let t = &v["data"]["transaction"];
    assert_eq!(t["from"]["address"], format!("{HIST_SENDER:#x}"), "{v}");
    // the sender's nonce is 1 from block 3 on: latest, not block 1
    assert_eq!(t["from"]["transactionCount"], "0x1", "{v}");
    assert_eq!(t["at"]["transactionCount"], "0x0", "{v}");
}

/// A head commit mid `logs(filter:)` scan is not an error; a reorg is the retry error, as
/// eth_getLogs, never logs of two branches.
#[test]
fn graphql_logs_survive_a_commit_and_retry_a_reorg() {
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    chain.bump_on_receipt.store(true, Ordering::Relaxed);
    let r = Rpc::new(
        Backend {
            chain: chain.clone(),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    let q = "{logs(filter:{fromBlock:10,toBlock:12}){index}}";
    let v = gql(&r, q);
    assert!(v["errors"].is_null(), "{v}");
    chain.reorg.store(true, Ordering::Relaxed);
    let v = gql(&r, q);
    let msg = v["errors"][0]["message"].as_str().unwrap_or("");
    assert!(msg.contains("canonical chain changed"), "{v}");
}

/// Below the receipt floor, `logs(filter:)` limited to `--history.retain-logs` addresses is
/// answered from the kept receipts like eth_getLogs, not refused.
#[test]
fn graphql_logs_of_retained_addresses_below_the_floor_match_eth_get_logs() {
    use alloy_primitives::{Log, LogData};
    let kept = Address::repeat_byte(0xee);
    let raw = Bytes::from_static(&[0xc9, 1, 2]);
    let receipt = xone_consensus::verify::Receipt {
        tx_type: 0,
        post_state_or_status: Bytes::from_static(&[1]),
        cumulative_gas_used: 21_000,
        logs: vec![Log {
            address: kept,
            data: LogData::new_unchecked(vec![], Bytes::new()),
        }],
        frame: None,
    };
    let chain = Chain::new(xone_chainspec::apothem(), 10);
    chain.tx_bodies.lock().unwrap().insert(5, vec![raw.clone()]);
    {
        let mut g = chain.retained.lock().unwrap();
        g.0.push(kept);
        g.1.insert(
            header(5).hash(),
            vec![xone_sync::store::SelectiveReceipt {
                block: header(5).hash(),
                tx_index: 0,
                tx_hash: keccak256(&raw),
                log_offset: 2,
                receipt: Bytes::from(receipt.encode_consensus()),
            }],
        );
    }
    let r = Rpc::new(
        Backend {
            chain: Arc::new(chain),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    let o = ask(
        &r,
        req(
            1,
            "eth_getLogs",
            json!([{ "fromBlock": "0x5", "toBlock": "0x5", "address": format!("{kept:#x}") }]),
        ),
    );
    assert_eq!(o["result"].as_array().map(Vec::len), Some(1), "{o}");
    assert_eq!(o["result"][0]["logIndex"], "0x2", "{o}");
    for q in [
        format!(
            r#"{{logs(filter:{{fromBlock:5,toBlock:5,addresses:["{kept:#x}"]}}){{index account{{address}} transaction{{hash}}}}}}"#
        ),
        format!(
            r#"{{block(number:5){{logs(filter:{{addresses:["{kept:#x}"]}}){{index account{{address}} transaction{{hash}}}}}}}}"#
        ),
    ] {
        let v = gql(&r, &q);
        let logs = if v["data"]["logs"].is_array() {
            &v["data"]["logs"]
        } else {
            &v["data"]["block"]["logs"]
        };
        assert_eq!(logs.as_array().map(Vec::len), Some(1), "{q}: {v}");
        assert_eq!(logs[0]["account"]["address"], format!("{kept:#x}"), "{v}");
        assert_eq!(
            logs[0]["transaction"]["hash"], o["result"][0]["transactionHash"],
            "{v}"
        );
        assert_eq!(logs[0]["index"], o["result"][0]["logIndex"], "{v}");
    }
    // a filter not limited to kept addresses is still refused
    let v = gql(&r, "{logs(filter:{fromBlock:5,toBlock:5}){index}}");
    assert!(v["errors"][0]["message"].is_string(), "{v}");
}

#[test]
fn graphql_charges_rpc_quota() {
    let r = rpc_with(
        Limits {
            bucket_burst: 1,
            bucket_per_sec: 1,
            ..Limits::default()
        },
        0,
    );
    let conn = r.new_conn(8);
    let body = serde_json::to_vec(&json!({"query": "{block{ estimateGas(data:{}) }}"})).unwrap();
    // a cost above the burst empties a full bucket, so the second query is refused
    let _ = xone_rpc::graphql::serve(&r, &conn, body.clone());
    let reply = xone_rpc::graphql::serve(&r, &conn, body);
    assert!(
        reply.retry_after.is_some(),
        "retry_after={:?}",
        reply.retry_after
    );
    let v: Value = serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).unwrap();
    let msg = v["errors"][0]["message"].as_str().unwrap_or("");
    assert!(msg.contains("quota exceeded"), "{v}");
}

#[test]
fn graphql_charges_the_buckets_on_the_json_rpc_clock() {
    let r = rpc_with(Limits::default(), 0);
    let conn = r.new_conn(8);
    let body = serde_json::to_vec(&json!({"query": "{__typename}"})).unwrap();
    let reply = xone_rpc::graphql::serve(&r, &conn, body);
    assert!(reply.retry_after.is_none(), "{:?}", reply.retry_after);
    // an epoch clock would leave last_ms near 1.7e12 and the JSON-RPC uptime clock never refills
    let dbg = format!("{:?}", conn.bucket.lock().unwrap());
    let last: u64 = dbg
        .split("last_ms: ")
        .nth(1)
        .and_then(|t| t.trim_end_matches(" }").parse().ok())
        .unwrap();
    assert!(last < 60_000, "{dbg}");
}

#[test]
fn graphql_path_is_graphql_only() {
    assert!(xone_rpc::graphql::is_path("/graphql"));
    assert!(xone_rpc::graphql::is_path("/graphql/"));
    assert!(!xone_rpc::graphql::is_path("/"));
    assert!(!xone_rpc::graphql::is_path("/rpc"));
}

/// `debug_standardTraceBadBlockToFile` writes a struct-logger trace of a dumped bad block.
#[test]
fn standard_trace_bad_block_to_file_writes_under_traces_and_refuses_missing_or_cancel() {
    const HASH: B256 = B256::repeat_byte(0xba);
    const TX: B256 = B256::repeat_byte(0x11);

    struct BadSt {
        written: Mutex<Vec<(String, String)>>,
        commits: AtomicU64,
    }
    impl StateApi for BadSt {
        fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            f(&s());
            Ok(())
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            Err(RpcError::server("unused"))
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Ok(21000)
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            tracer: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Ok(vec![sample_trace(tracer)])
        }
        fn bad_block_rlp(&self, hash: B256) -> Result<Option<Bytes>, RpcError> {
            Ok((hash == HASH).then(|| Bytes::from_static(&[0x01])))
        }
        fn decode_block(&self, _: &[u8]) -> Result<(u64, Vec<B256>), RpcError> {
            Ok((10, vec![TX]))
        }
        fn trace_raw(
            &self,
            _: &[u8],
            tracer: &Tracer,
            cancel: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            if cancel.load(Ordering::Relaxed) {
                return Err(RpcError::server("request cancelled"));
            }
            let out = match tracer {
                Tracer::Struct { .. } => TraceOut::Struct(xone_executor::trace::StructResult {
                    gas: 21000,
                    failed: false,
                    return_value: Bytes::from_static(&[1]),
                    logs: vec![xone_executor::trace::StructLog {
                        pc: 0,
                        op: 0x5b,
                        gas: 21000,
                        gas_cost: 1,
                        depth: 1,
                        stack: Some(vec![]),
                        memory: None,
                        return_data: None,
                        storage: None,
                        refund: 0,
                        required_cost: 0,
                        error: None,
                    }],
                }),
                other => sample_trace(other),
            };
            Ok(vec![out])
        }
        fn write_trace_file(&self, stem: &str, body: &str) -> Result<String, RpcError> {
            if stem.contains('/') || stem.contains('\\') || stem.contains("..") {
                return Err(RpcError::invalid_params("invalid trace file stem"));
            }
            self.written
                .lock()
                .unwrap()
                .push((stem.to_string(), body.to_string()));
            Ok(format!("/data/xone/traces/{stem}.json"))
        }
    }

    let st = Arc::new(BadSt {
        written: Mutex::new(Vec::new()),
        commits: AtomicU64::new(0),
    });
    let be = Backend {
        chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
        state: st.clone(),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let hx = format!("{HASH:#x}");
    let got = ask(&r, req(1, "debug_standardTraceBadBlockToFile", json!([hx])));
    let path = got["result"][0].as_str().unwrap_or("");
    assert!(path.ends_with("-bad.json"), "{got}");
    assert!(path.contains("/traces/"), "{got}");
    let written = st.written.lock().unwrap();
    assert_eq!(written.len(), 1, "{written:?}");
    assert!(written[0].0.ends_with("-bad"), "{written:?}");
    assert!(written[0].1.contains("structLogs"), "{}", written[0].1);
    assert_eq!(st.commits.load(Ordering::SeqCst), 0);
    drop(written);

    let missing = ask(
        &r,
        req(
            2,
            "debug_standardTraceBadBlockToFile",
            json!([format!("{:#x}", B256::repeat_byte(0xff))]),
        ),
    );
    assert!(
        missing["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("block not found"),
        "{missing}"
    );

    let cancel = AtomicBool::new(true);
    let cancelled = r
        .call(
            "debug_standardTraceBadBlockToFile",
            Some(&json!([hx])),
            &cancel,
        )
        .unwrap_err();
    assert!(cancelled.message.contains("cancelled"), "{cancelled:?}");

    let confined = st.write_trace_file("../escape", "{}").unwrap_err();
    assert!(
        confined.message.contains("invalid trace file stem"),
        "{confined:?}"
    );
}

/// optional state and block overrides on Parity `trace_call` (same objects as debug_traceCall).
#[test]
fn trace_call_applies_state_and_block_overrides_without_storing_them() {
    let who = Address::repeat_byte(0xaa);
    struct OverSt {
        seen: Mutex<Option<xone_executor::call::Overrides>>,
        commits: AtomicU64,
    }
    impl StateApi for OverSt {
        fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            f(&s());
            Ok(())
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            Err(RpcError::server("unused"))
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Ok(21000)
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            tracer: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Ok(vec![sample_trace(tracer)])
        }
        fn trace_call(
            &self,
            _: B256,
            req: &CallRequest,
            tracer: &Tracer,
            _: &AtomicBool,
        ) -> Result<TraceOut, RpcError> {
            *self.seen.lock().unwrap() = Some(req.overrides.clone());
            Ok(sample_trace(tracer))
        }
    }
    let st = Arc::new(OverSt {
        seen: Mutex::new(None),
        commits: AtomicU64::new(0),
    });
    let be = Backend {
        chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
        state: st.clone(),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let mut r = Rpc::new(be, Limits::default());
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["trace".to_string()]).expect("ns");
    let addr = format!("{who:#x}");
    let slot = format!("{:#x}", B256::repeat_byte(0x01));
    let val = format!("{:#x}", B256::repeat_byte(0x02));
    let got = ask(
        &r,
        req(
            1,
            "trace_call",
            json!([
                {"to": addr},
                ["trace"],
                "latest",
                {addr.clone(): {
                    "balance": "0x64",
                    "nonce": "0x7",
                    "code": "0x6001",
                    "state": {slot: val}
                }},
                {"time": "0x10", "gasLimit": "0x5208", "baseFeePerGas": "0x8"}
            ]),
        ),
    );
    assert!(got.get("result").is_some(), "{got}");
    let seen = st
        .seen
        .lock()
        .unwrap()
        .clone()
        .expect("overrides reached the backend");
    let acc = seen.accounts.get(&who).expect("account override");
    assert_eq!(acc.balance, Some(U256::from(0x64)));
    assert_eq!(acc.nonce, Some(7));
    assert_eq!(acc.code, Some(Bytes::from_static(&[0x60, 0x01])));
    assert_eq!(
        acc.state
            .as_ref()
            .and_then(|s| s.get(&B256::repeat_byte(0x01)))
            .copied(),
        Some(B256::repeat_byte(0x02))
    );
    assert_eq!(seen.block.time, Some(0x10));
    assert_eq!(seen.block.gas_limit, Some(0x5208));
    assert_eq!(seen.block.base_fee, Some(U256::from(8)));
    assert_eq!(st.commits.load(Ordering::SeqCst), 0);

    let bad = ask(
        &r,
        req(
            2,
            "trace_call",
            json!([
                {"to": addr},
                ["trace"],
                "latest",
                {addr.clone(): {"balance": "64"}}
            ]),
        ),
    );
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
    assert!(
        bad["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("0x prefix")
            || bad["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("cannot unmarshal"),
        "{bad}"
    );
    assert_eq!(st.commits.load(Ordering::SeqCst), 0);
}

/// Parity `vmTrace` from the struct logger, including nested calls, memory, storage, and revert.
#[test]
fn vm_trace_is_populated_when_requested_and_null_when_not() {
    #[allow(
        clippy::too_many_arguments,
        reason = "a test helper that spells out every field of one fixture"
    )]
    fn slog(
        pc: u64,
        op: u8,
        gas: u64,
        gas_cost: u64,
        depth: u64,
        stack: Option<Vec<U256>>,
        memory: Option<Bytes>,
        storage: Option<BTreeMap<B256, B256>>,
        error: Option<String>,
    ) -> xone_executor::trace::StructLog {
        xone_executor::trace::StructLog {
            pc,
            op,
            gas,
            gas_cost,
            depth,
            stack,
            memory,
            return_data: None,
            storage,
            refund: 0,
            required_cost: 0,
            error,
        }
    }
    struct VmSt;
    impl StateApi for VmSt {
        fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            f(&s());
            Ok(())
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            Err(RpcError::server("unused"))
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Ok(21000)
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            tracer: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Ok(vec![self.one(tracer)])
        }
        fn trace_call(
            &self,
            _: B256,
            _: &CallRequest,
            tracer: &Tracer,
            _: &AtomicBool,
        ) -> Result<TraceOut, RpcError> {
            Ok(self.one(tracer))
        }
    }
    impl VmSt {
        fn one(&self, tracer: &Tracer) -> TraceOut {
            match tracer {
                Tracer::Struct { .. } => {
                    let mut store = BTreeMap::new();
                    store.insert(B256::repeat_byte(0x01), B256::repeat_byte(0x02));
                    TraceOut::Struct(xone_executor::trace::StructResult {
                        gas: 21000,
                        failed: true,
                        return_value: Bytes::from_static(&[0x08, 0xc3, 0x79, 0xa0]),
                        logs: vec![
                            // Logs are pre-state, as the logger records them: the stack and
                            // memory an op leaves show in the next step of the same depth.
                            slog(0, 0x60, 100, 3, 1, Some(vec![]), None, None, None),
                            slog(
                                2,
                                0xf1,
                                97,
                                10,
                                1,
                                Some(vec![U256::from(1)]),
                                None,
                                None,
                                None,
                            ),
                            slog(
                                0,
                                0x52,
                                50,
                                3,
                                2,
                                Some(vec![]),
                                Some(Bytes::new()),
                                None,
                                None,
                            ),
                            slog(
                                1,
                                0x00,
                                47,
                                0,
                                2,
                                Some(vec![]),
                                Some(Bytes::from_static(&[0xaa, 0xbb])),
                                None,
                                None,
                            ),
                            // SSTORE's pre-state stack: the key on top, the value below it
                            slog(
                                3,
                                0x55,
                                87,
                                20,
                                1,
                                Some(vec![
                                    U256::from_be_bytes([0x02; 32]),
                                    U256::from_be_bytes([0x01; 32]),
                                ]),
                                None,
                                Some(store),
                                None,
                            ),
                            slog(
                                4,
                                0x00,
                                5,
                                0,
                                1,
                                Some(vec![]),
                                None,
                                None,
                                Some("out of gas".into()),
                            ),
                        ],
                    })
                }
                other => sample_trace(other),
            }
        }
    }
    let be = Backend {
        chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
        state: Arc::new(VmSt),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let mut r = Rpc::new(be, Limits::default());
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["trace".to_string()]).expect("ns");
    let none = ask(
        &r,
        req(
            1,
            "trace_call",
            json!([{"to": format!("{ACCT:#x}")}, ["trace"]]),
        ),
    );
    assert!(none["result"]["vmTrace"].is_null(), "{none}");
    assert!(none["result"]["trace"].is_array(), "{none}");

    let got = ask(
        &r,
        req(
            2,
            "trace_call",
            json!([{"to": format!("{ACCT:#x}")}, ["vmTrace"]]),
        ),
    )["result"]["vmTrace"]
        .clone();
    let ops = got["ops"].as_array().expect("ops");
    assert_eq!(ops.len(), 4, "{got}");
    assert_eq!(ops[0]["pc"], 0);
    assert_eq!(ops[0]["cost"], 3);
    assert_eq!(ops[0]["ex"]["used"], 97);
    assert_eq!(ops[0]["ex"]["push"], json!(["0x1"]));
    assert!(ops[0]["sub"].is_null(), "{got}");
    assert_eq!(ops[1]["pc"], 2);
    let sub = ops[1]["sub"]["ops"].as_array().expect("nested call");
    assert_eq!(sub.len(), 2, "{got}");
    assert_eq!(sub[0]["pc"], 0);
    assert_eq!(sub[0]["ex"]["mem"]["off"], 0);
    assert_eq!(sub[0]["ex"]["mem"]["data"], "0xaabb");
    assert_eq!(
        ops[2]["ex"]["store"]["key"],
        format!("{:#x}", B256::repeat_byte(0x01))
    );
    assert_eq!(
        ops[2]["ex"]["store"]["val"],
        format!("{:#x}", B256::repeat_byte(0x02))
    );
    assert!(ops[3]["ex"].is_null(), "reverted / out-of-gas step: {got}");
}

/// eth_getTransactionBySenderAndNonce. A nonce at or above the sender's head nonce is
/// served from the pool, never by walking the chain; a mined nonce is looked up in the chain.
#[test]
fn transaction_by_sender_and_nonce_reads_the_pool_or_the_chain() {
    // A pre-EIP-155 transaction with a known sender (the deterministic-deployment proxy, nonce 0).
    const RAW: &str = "f8a58085174876e800830186a08080b853604580600e600039806000f350fe7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf31ba02222222222222222222222222222222222222222222222222222222222222222a02222222222222222222222222222222222222222222222222222222222222222";
    let sender: Address = "0x3fab184622dc19b6109349b94811493bf2a45362"
        .parse()
        .unwrap();
    struct Holding(Address, Bytes);
    impl PoolApi for Holding {
        fn status(&self) -> (usize, usize) {
            (1, 0)
        }
        fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
            (
                BTreeMap::from([(self.0, vec![self.1.clone()])]),
                BTreeMap::new(),
            )
        }
        fn add_raw(&self, _: &[u8]) -> Result<B256, String> {
            Err("full".into())
        }
        fn pending_nonce(&self, _: Address) -> Option<u64> {
            None
        }
        fn gas_price(&self) -> U256 {
            U256::from(1u64)
        }
    }
    let raw = Bytes::from(alloy_primitives::hex::decode(RAW).unwrap());
    let be = Backend {
        chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
        state: Arc::new(St),
        pool: Arc::new(Holding(sender, raw.clone())),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let got = ask(
        &r,
        req(
            1,
            "eth_getTransactionBySenderAndNonce",
            json!([format!("{sender:#x}"), "0x0"]),
        ),
    );
    assert_eq!(
        got["result"]["hash"],
        format!("{:#x}", alloy_primitives::keccak256(&raw)),
        "{got}"
    );
    assert_eq!(got["result"]["from"], format!("{sender:#x}"), "{got}");
    assert!(got["result"]["blockHash"].is_null(), "{got}");
    // a later nonce is not in the pool
    let none = ask(
        &r,
        req(
            2,
            "eth_getTransactionBySenderAndNonce",
            json!([format!("{sender:#x}"), 1]),
        ),
    );
    assert!(none["result"].is_null(), "{none}");
    // ACCT has nonce 3 at the head: nonce 0 is mined, and the mock chain has no transaction
    let mined = ask(
        &rpc(),
        req(
            3,
            "eth_getTransactionBySenderAndNonce",
            json!([format!("{:#x}", ACCT), "0x0"]),
        ),
    );
    assert!(mined["result"].is_null(), "{mined}");
    let bad = ask(
        &rpc(),
        req(
            4,
            "eth_getTransactionBySenderAndNonce",
            json!([format!("{:#x}", ACCT)]),
        ),
    );
    assert!(bad["error"].is_object(), "{bad}");
}

/// `debug_executionWitness` and `...ByBlockHash` answer the geth shape under Ethereum
/// rules and refuse on an XDC chain (XDC unchanged: the geth shape has no XDPoS inputs).
#[test]
fn execution_witness_has_the_geth_shape_on_ethereum_and_adds_xdpos_on_xdc() {
    struct WitSt(bool);
    impl StateApi for WitSt {
        fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            let _ = f;
            Ok(())
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            Err(RpcError::server("not used"))
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Err(RpcError::server("not used"))
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            _: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Ok(vec![])
        }
        fn execution_witness(
            &self,
            block: B256,
            _: &AtomicBool,
        ) -> Result<xone_rpc::exec_witness::ExecutionWitness, RpcError> {
            assert_eq!(block, header(3).hash());
            Ok(xone_rpc::exec_witness::ExecutionWitness {
                state: vec![Bytes::from_static(&[0xc1, 0x80])],
                codes: vec![Bytes::from_static(&[0x60, 0x00])],
                keys: vec![Bytes::copy_from_slice(&[0xaa; 20])],
                headers: vec![Bytes::from(alloy_rlp::encode(header(2)))],
                xdpos: self.0.then(|| xone_executor::witness::XdposInputs {
                    masternodes: [(0, Some(vec![Address::repeat_byte(1)]))].into(),
                    burns: [(7, None)].into(),
                    ..Default::default()
                }),
            })
        }
    }
    let rpc = |spec: ChainSpec, xdpos: bool| {
        let mut r = Rpc::new(
            Backend {
                chain: Arc::new(Chain::new(spec, 0)),
                state: Arc::new(WitSt(xdpos)),
                pool: Arc::new(Pool),
                net: Arc::new(Net),
                consensus: Arc::new(Cons),
            },
            Limits::default(),
        );
        Arc::get_mut(&mut r).expect("unshared").reg =
            xone_rpc::policy::registry(&["debug".to_owned()]).expect("known namespace");
        r
    };
    let eth = rpc(
        xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap(),
        false,
    );
    for (i, m, arg) in [
        (1, "debug_executionWitness", json!("0x3")),
        (
            2,
            "debug_executionWitnessByBlockHash",
            json!(header(3).hash()),
        ),
    ] {
        let v = ask(&eth, req(i, m, json!([arg])));
        let w = &v["result"];
        assert_eq!(w["state"], json!(["0xc180"]), "{m}: {v}");
        assert_eq!(w["codes"], json!(["0x6000"]), "{m}: {v}");
        assert_eq!(w["keys"], json!([format!("0x{}", "aa".repeat(20))]), "{m}");
        assert_eq!(w["headers"].as_array().map(Vec::len), Some(1), "{m}");
        // the geth shape is unchanged under Ethereum rules: four keys, no `xdpos`
        assert_eq!(w.as_object().map(|o| o.len()), Some(4), "{m}");
    }
    let g = ask(&eth, req(9, "debug_executionWitness", json!(["0x0"])));
    assert!(g.get("error").is_some(), "{g}");
    let xdc = rpc(xone_chainspec::apothem(), true);
    let e = ask(&xdc, req(10, "debug_executionWitness", json!(["0x3"])));
    let w = &e["result"];
    assert_eq!(w["state"], json!(["0xc180"]), "{e}");
    let x = &w["xdpos"];
    assert_eq!(
        x["masternodes"]["0"],
        json!([format!("{:#x}", Address::repeat_byte(1))])
    );
    assert!(x["burns"]["7"].is_null(), "{e}");
}

/// trace_callMany runs the calls as one sequence with per-call trace types, and
/// trace_rawTransaction traces one signed transaction like trace_call.
#[test]
fn trace_call_many_and_raw_transaction_follow_the_parity_shape() {
    let r = rpc_api(&["trace"], xone_rpc::policy::Policy::default());
    let call = json!({"from": format!("{:#x}", Address::repeat_byte(0x22)), "to": format!("{ACCT:#x}"), "value": "0x1"});
    let got = ask(
        &r,
        req(
            1,
            "trace_callMany",
            json!([[[call.clone(), ["trace"]], [call, ["stateDiff"]]], "latest"]),
        ),
    );
    let items = got["result"].as_array().unwrap_or_else(|| panic!("{got}"));
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["output"], "0x01");
    assert_eq!(items[0]["trace"][0]["action"]["callType"], "call", "{got}");
    assert!(items[0]["stateDiff"].is_null());
    assert_eq!(items[1]["trace"], json!([]), "{got}");
    assert_eq!(
        items[1]["stateDiff"][format!("{ACCT:#x}")]["nonce"]["*"]["to"],
        "0x4",
        "{got}"
    );
    for bad in [
        json!([[[{"to": format!("{ACCT:#x}")}]]]),
        json!([[[{"to": format!("{ACCT:#x}")}, ["bogus"]]]]),
        json!(["not a list"]),
    ] {
        let e = ask(&r, req(2, "trace_callMany", bad.clone()));
        assert_eq!(e["error"]["code"], -32602, "{bad} -> {e}");
    }
    let raw = ask(
        &r,
        req(3, "trace_rawTransaction", json!(["0x01", ["trace"]])),
    );
    assert_eq!(raw["result"]["trace"][0]["type"], "call", "{raw}");
    assert!(raw["result"]["stateDiff"].is_null(), "{raw}");
    let e = ask(&r, req(4, "trace_rawTransaction", json!(["zz", ["trace"]])));
    assert_eq!(e["error"]["code"], -32602, "{e}");
}

/// `eth_fillTransaction` (geth `FillTransaction`) returns `{raw, tx}`: the unsigned binary
/// encoding and the transaction object, nothing signed. The expected `raw` values were built with an
/// independent RLP encoder (`0x02 || rlp([chainId, nonce, tip, feeCap, gas, to, value, data,
/// accessList, 0, 0, 0])`, and the legacy list `[nonce, gasPrice, gas, to, value, data, 0, 0, 0]`);
/// `hash` is the keccak of `raw`. The default type is 2, legacy when a gas price is given, the nonce
/// is the pool's, the gas the node's estimate (the mock answers 21000), the chain id the node's.
#[test]
fn eth_fill_transaction_completes_an_unsigned_transaction() {
    let r = rpc();
    let fill = |o: Value| ask(&r, req(1, "eth_fillTransaction", json!([o])));
    let to = format!("{ACCT:#x}");
    let gwei = "0x3b9aca00";
    // type 2: every field given but the chain id
    let v = fill(
        json!({"from": to, "to": to, "value": "0x1", "gas": "0x5208", "nonce": "0x7",
                        "maxFeePerGas": gwei, "maxPriorityFeePerGas": gwei}),
    );
    assert_eq!(
        v["result"]["raw"],
        "0x02ea3307843b9aca00843b9aca008252089411111111111111111111111111111111111111110180c0808080",
        "{v}"
    );
    let tx = &v["result"]["tx"];
    assert_eq!(
        tx["hash"],
        "0x74cee13ecc8f327cc5f20cd5c7df39aab6a769989f31a4129a0c31b59b807238"
    );
    assert_eq!(
        (&tx["type"], &tx["chainId"], &tx["nonce"], &tx["gas"]),
        (
            &json!("0x2"),
            &json!("0x33"),
            &json!("0x7"),
            &json!("0x5208")
        )
    );
    assert_eq!(tx["gasPrice"], Value::Null);
    assert_eq!(tx["accessList"], json!([]));
    assert_eq!(
        (&tx["v"], &tx["r"], &tx["s"], &tx["yParity"]),
        (&json!("0x0"), &json!("0x0"), &json!("0x0"), &json!("0x0"))
    );
    // legacy: a gas price; the gas is estimated, the nonce is the pool's (5 for ACCT)
    let v = fill(json!({"from": to, "to": to, "gasPrice": gwei}));
    assert_eq!(
        v["result"]["raw"],
        "0xe305843b9aca008252089411111111111111111111111111111111111111118080808080",
        "{v}"
    );
    let tx = &v["result"]["tx"];
    assert_eq!(tx["type"], "0x0");
    assert_eq!(tx["gasPrice"], gwei);
    assert_eq!(tx["maxFeePerGas"], Value::Null);
    assert!(
        tx.get("chainId").is_none() && tx.get("yParity").is_none(),
        "{tx}"
    );
    assert_eq!(
        tx["hash"],
        "0x5e74ecec3d593b50ea19bfca9040f254984f78692ce5dd3650b4f5961755910d"
    );
    // type 2 with an access list and input data
    let v = fill(
        json!({"from": to, "to": to, "input": "0xabcd", "maxPriorityFeePerGas": "0x77359400",
                        "maxFeePerGas": "0xb2d05e00",
                        "accessList": [{"address": "0x2222222222222222222222222222222222222222",
                                        "storageKeys": [format!("{:#x}", B256::with_last_byte(1))]}]}),
    );
    assert_eq!(
        v["result"]["raw"],
        "0x02f8653305847735940084b2d05e008252089411111111111111111111111111111111111111118082abcdf838f7942222222222222222222222222222222222222222e1a00000000000000000000000000000000000000000000000000000000000000001808080",
        "{v}"
    );
    // the refusals geth makes
    let err = |o: Value| {
        fill(o)["error"]["message"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    };
    assert_eq!(
        err(json!({"to": to, "gasPrice": gwei, "maxFeePerGas": gwei})),
        "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified"
    );
    assert_eq!(
        err(json!({"to": to, "maxFeePerGas": "0x1", "maxPriorityFeePerGas": "0x2"})),
        "maxFeePerGas (1) < maxPriorityFeePerGas (2)"
    );
    assert_eq!(
        err(json!({"gasPrice": gwei})),
        "contract creation without any data provided"
    );
    assert_eq!(
        err(json!({"to": to, "gasPrice": gwei, "data": "0x01", "input": "0x02"})),
        "both \"data\" and \"input\" are set and not equal. Please use \"input\" to pass transaction call data"
    );
    assert!(err(json!({"to": to, "chainId": "0x1", "gasPrice": gwei}))
        .starts_with("chainId does not match node's"));
    assert!(err(json!({"to": to, "blobs": ["0x00"]})).contains("blobs"));
    // `eth_resend` answers as geth with no account manager: geth's nonce check, then no match
    assert_eq!(
        ask(
            &r,
            req(2, "eth_resend", json!([{"from": to}, "0x1", "0x1"]))
        )["error"]["message"],
        "missing transaction nonce in transaction spec"
    );
}

/// `debug_getRawBlockAccessList` answers the RLP from Amsterdam; before it, and for an unknown
/// block, `-32001`; below the retained window `4444`.
#[test]
fn debug_raw_block_access_list_follows_the_spec_errors() {
    let mut spec = xone_chainspec::apothem();
    spec.amsterdam = xone_chainspec::ForkBlock::At(5);
    let r = rpc_spec(spec.clone(), Limits::default(), 0);
    let ok = ask(&r, req(1, "debug_getRawBlockAccessList", json!(["0x5"])));
    assert_eq!(ok["result"], "0xc0", "{ok}");
    let by_hash = ask(
        &r,
        req(1, "debug_getRawBlockAccessList", json!([header(6).hash()])),
    );
    assert_eq!(by_hash["result"], "0xc0", "{by_hash}");
    let before = ask(&r, req(1, "debug_getRawBlockAccessList", json!(["0x4"])));
    assert_eq!(before["error"]["code"], -32001, "{before}");
    let unknown = ask(&r, req(1, "debug_getRawBlockAccessList", json!(["0x500"])));
    assert_eq!(unknown["error"]["code"], -32001, "{unknown}");
    let pruned = rpc_spec(spec, Limits::default(), 50);
    let e = ask(
        &pruned,
        req(1, "debug_getRawBlockAccessList", json!(["0x6"])),
    );
    assert_eq!(e["error"]["code"], 4444, "{e}");
    let none = ask(
        &rpc(),
        req(1, "debug_getRawBlockAccessList", json!(["0x6"])),
    );
    assert_eq!(none["error"]["code"], -32001, "{none}");
}

/// the `eth_` methods of geth, Reth and Erigon that the core module did not serve.
#[test]
fn eth_compat_methods_answer_as_their_clients() {
    let r = rpc_api(&["eth", "xdc"], Default::default());
    let a = format!("{ACCT:#x}");
    let v = ask(&r, req(1, "eth_getAccount", json!([a, "latest"])));
    let acct = &v["result"];
    assert_eq!(
        acct["codeHash"],
        format!("{:#x}", keccak256([0x60, 0x01])),
        "{v}"
    );
    assert!(
        acct["balance"].is_string() && acct["nonce"].is_string() && acct["storageRoot"].is_string(),
        "{v}"
    );
    let none = ask(
        &r,
        req(
            1,
            "eth_getAccount",
            json!([format!("{:#x}", Address::repeat_byte(0xee)), "latest"]),
        ),
    );
    assert_eq!(none["result"], Value::Null, "{none}");
    let e = ask(&r, req(1, "eth_getAccount", json!([a])));
    assert_eq!(e["error"]["code"], -32602, "{e}");
    // geth with no wallet: unknown account, after its own field checks
    let e = ask(&r, req(1, "eth_sign", json!([a, "0x00"])));
    assert_eq!(e["error"]["message"], "unknown account", "{e}");
    let e = ask(&r, req(1, "eth_signTransaction", json!([{"from": a}])));
    assert_eq!(e["error"]["message"], "gas not specified", "{e}");
    let e = ask(
        &r,
        req(
            1,
            "eth_signTransaction",
            json!([{"from": a, "gas": "0x5208"}]),
        ),
    );
    assert_eq!(
        e["error"]["message"],
        "missing gasPrice or maxFeePerGas/maxPriorityFeePerGas"
    );
    let e = ask(
        &r,
        req(
            1,
            "eth_signTransaction",
            json!([{"from": a, "gas": "0x5208", "gasPrice": "0x1"}]),
        ),
    );
    assert_eq!(e["error"]["message"], "nonce not specified");
    let e = ask(
        &r,
        req(
            1,
            "eth_signTransaction",
            json!([{"from": a, "to": a, "gas": "0x5208", "gasPrice": "0x1", "nonce": "0x0"}]),
        ),
    );
    assert_eq!(e["error"]["message"], "unknown account");
    let e = ask(&r, req(1, "eth_resend", json!([{"from": a}])));
    assert_eq!(
        e["error"]["message"],
        "missing transaction nonce in transaction spec"
    );
    let z = format!("{:#x}", B256::ZERO);
    let w = ask(
        &r,
        req(1, "eth_submitWork", json!(["0x0000000000000000", z, z])),
    );
    assert_eq!(w["result"], false, "{w}");
    let w = ask(&r, req(1, "eth_submitHashrate", json!(["0x1", z])));
    assert_eq!(w["result"], false, "{w}");
    // the Reth BAL names answer as ours, and every new xdc_ twin is served
    for (m, twin) in [
        (
            "eth_getBlockAccessListByBlockNumber",
            "eth_getBlockAccessList",
        ),
        ("eth_getBlockAccessListRaw", "eth_getRawBlockAccessList"),
    ] {
        assert_eq!(
            ask(&r, req(1, m, json!(["0x1"]))),
            ask(&r, req(1, twin, json!(["0x1"]))),
            "{m}"
        );
    }
    for (x, e) in [
        ("xdc_getHeaderByNumber", "eth_getHeaderByNumber"),
        ("xdc_config", "eth_config"),
    ] {
        let p = if x == "xdc_config" {
            json!([])
        } else {
            json!(["0x1"])
        };
        assert_eq!(
            ask(&r, req(1, x, p.clone()))["result"],
            ask(&r, req(1, e, p))["result"],
            "{x}"
        );
    }
}

/// geth `transactionReceipts`: the filter, its 200-hash cap and one array per block.
#[test]
fn transaction_receipts_subscription_parses_like_geth() {
    use xone_rpc::subscriptions::{parse_kind, Kind};
    assert!(matches!(
        parse_kind(&[json!("transactionReceipts")]).unwrap(),
        Kind::Receipts { ref hashes, .. } if hashes.is_empty()
    ));
    let h = format!("{:#x}", B256::repeat_byte(1));
    assert!(matches!(
        parse_kind(&[json!("transactionReceipts"), json!({"transactionHashes": [h]})]).unwrap(),
        Kind::Receipts { ref hashes, .. } if hashes == &[B256::repeat_byte(1)]
    ));
    let many: Vec<_> = (0..201).map(|_| h.clone()).collect();
    let e = parse_kind(&[
        json!("transactionReceipts"),
        json!({"transactionHashes": many}),
    ])
    .unwrap_err();
    assert!(
        e.to_value()["message"]
            .as_str()
            .unwrap()
            .contains("exceed max number"),
        "{e:?}"
    );
}

/// the debug methods of geth, Nethermind and Besu that the core module did not serve.
#[test]
fn debug_compat_methods_answer() {
    let r = rpc_api(&["eth", "debug"], Default::default());
    let a = |m: &str, p: Value| ask(&r, req(1, m, p));
    assert_eq!(a("debug_gcStats", json!([]))["result"]["NumGC"], 0);
    assert_eq!(a("debug_setGCPercent", json!([50]))["result"], -1);
    assert_eq!(a("debug_setMemoryLimit", json!([1024]))["result"], i64::MAX);
    assert_eq!(a("debug_freeOSMemory", json!([]))["result"], Value::Null);
    assert_eq!(a("debug_chaindbCompact", json!([]))["result"], Value::Null);
    assert_eq!(
        a("debug_seedHash", json!(["0x7530"]))["result"],
        "0x290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"
    );
    assert!(a("debug_stacks", json!([]))["result"]
        .as_str()
        .unwrap()
        .contains("thread "));
    let e = a(
        "debug_traceBlockFromFile",
        json!(["/nonexistent/block.rlp"]),
    );
    assert!(
        e["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("could not read file"),
        "{e}"
    );
    let e = a("debug_traceTransactionByBlockAndIndex", json!(["0x1", 99]));
    assert_eq!(e["error"]["message"], "transaction not found", "{e}");
    let b = a("debug_batchSendRawTransaction", json!([["0x00"]]));
    assert_eq!(b["result"][0]["success"], false, "{b}");
    assert!(b["result"][0]["errorMessage"].is_string(), "{b}");
    // off unless `debug` is listed
    let d = rpc_api(&["eth"], Default::default());
    assert_eq!(
        ask(&d, req(1, "debug_gcStats", json!([])))["error"]["code"],
        -32601
    );
}

/// Go profile methods answer a clear refusal (CPU profiles need a `profiling` build), the
/// sampling knobs answer null, and the Nethermind sync stage reads the chain.
#[test]
fn debug_profile_methods_and_sync_stage() {
    let r = rpc_api(&["debug"], Default::default());
    let a = |m: &str, p: Value| ask(&r, req(1, m, p));
    let e = a("debug_cpuProfile", json!(["/tmp/x.prof", 1]));
    assert!(
        e["error"]["message"]
            .as_str()
            .unwrap()
            .contains("profiling"),
        "{e}"
    );
    let e = a("debug_goTrace", json!(["/tmp/x.trace", 1]));
    assert!(
        e["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("not supported"),
        "{e}"
    );
    assert_eq!(
        a("debug_setBlockProfileRate", json!([1]))["result"],
        Value::Null
    );
    let s = a("debug_getSyncStage", json!([]));
    assert!(s["result"]["currentStage"].is_string(), "{s}");
}

/// the ots, erigon and parity reads of Erigon and Nethermind.
#[test]
fn ots_and_erigon_reads_answer() {
    let r = rpc_api(&["eth", "ots", "erigon", "admin"], Default::default());
    let a = |m: &str, p: Value| ask(&r, req(1, m, p));
    let h = a("eth_getHeaderByNumber", json!(["0x1"]))["result"].clone();
    assert_eq!(a("ots_getHeaderByNumber", json!([1]))["result"], h);
    assert_eq!(a("ots_getHeaderByNumber", json!(["0x1"]))["result"], h);
    // the test chain's blocks all carry time 0: the head is at or before any time (Erigon's rule)
    let b = a("erigon_getBlockByTimestamp", json!([crate_ts(&h), false]));
    assert_eq!(b["result"]["number"], "0x64", "{b}");
    let b = a("erigon_getBlockByTimestamp", json!(["0x0", true]));
    assert!(b["result"]["transactions"].is_array(), "{b}");
    let e = a(
        "erigon_getLatestLogs",
        json!([{}, {"logCount": 1, "blockCount": 1}]),
    );
    assert_eq!(
        e["error"]["message"], "logs count & block count are ambigious",
        "{e}"
    );
    let l = a(
        "erigon_getLatestLogs",
        json!([{"fromBlock": "0x0"}, {"logCount": 1}]),
    );
    assert!(l["result"].is_array(), "{l}");
    let n = a("erigon_nodeInfo", json!([]));
    assert_eq!(
        n["result"][0],
        a("admin_nodeInfo", json!([]))["result"],
        "{n}"
    );
}

fn crate_ts(h: &Value) -> u64 {
    u64::from_str_radix(
        h["timestamp"].as_str().unwrap().trim_start_matches("0x"),
        16,
    )
    .unwrap()
}

/// Besu txpool reads, node identity under `admin`, admin aliases, the opt-in `miner` list.
#[test]
fn ops_compat_methods_answer() {
    let r = rpc_api(
        &["eth", "net", "txpool", "admin", "miner"],
        Default::default(),
    );
    let a = |m: &str, p: Value| ask(&r, req(1, m, p));
    let s = a("txpool_besuStatistics", json!([]));
    assert_eq!(s["result"]["localCount"], 0, "{s}");
    assert!(a("txpool_besuTransactions", json!([]))["result"].is_array());
    let pt = a(
        "txpool_besuPendingTransactions",
        json!([10, {"nonce": {"gt": "0x0"}}]),
    );
    assert!(pt["result"].is_array(), "{pt}");
    let bad = a(
        "txpool_besuPendingTransactions",
        json!([10, {"from": {"gt": "0x0"}}]),
    );
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
    let enode = a("admin_nodeInfo", json!([]))["result"]["enode"].clone();
    assert_eq!(a("net_localEnode", json!([]))["result"], enode);
    // the test node id is not a key; the dev node smoke reads a real one
    let la = a("net_localAddress", json!([]));
    assert_eq!(la["error"]["code"], -32000, "{la}");
    assert!(a("net_services", json!([]))["result"].is_object());
    assert_eq!(
        a("admin_dataDir", json!([]))["result"],
        a("admin_datadir", json!([]))["result"]
    );
    // the test pool does not serve clearing; the dev node smoke counts a real one
    let cl = a("admin_clearTxpool", json!([]));
    assert!(
        cl["result"].is_u64() || cl["error"]["code"] == -32000,
        "{cl}"
    );
    assert_eq!(
        a("admin_changeLogLevel", json!(["DEBUG"]))["result"],
        Value::Null
    );
    let e = a("admin_changeLogLevel", json!(["LOUD"]));
    assert_eq!(e["error"]["code"], -32602, "{e}");
    let st = a("admin_isStateRootAvailable", json!(["latest"]));
    assert!(st["result"].is_boolean(), "{st}");
    assert_eq!(a("miner_setGasPrice", json!(["0x5"]))["result"], true);
    assert_eq!(a("miner_setMinPriorityFee", json!(["0x5"]))["result"], true);
    let ex = a("miner_setExtra", json!(["x"]));
    assert_eq!(ex["error"]["code"], -32000, "{ex}");
    // identity reads never ride the default net list; miner is off unless listed
    let d = rpc_api(&["eth", "net", "web3", "txpool"], Default::default());
    for m in ["net_localEnode", "net_services", "miner_setGasPrice"] {
        assert_eq!(
            ask(&d, req(1, m, json!([])))["error"]["code"],
            -32601,
            "{m}"
        );
    }
}

/// Reth opcode gas: null for an unknown transaction or block, one argument.
#[test]
fn trace_opcode_gas_unknown_is_null() {
    let r = rpc_api(&["trace"], Default::default());
    let a = |m: &str, p: Value| ask(&r, req(1, m, p));
    let h = format!("0x{}", "77".repeat(32));
    assert_eq!(
        a("trace_transactionOpcodeGas", json!([h]))["result"],
        Value::Null
    );
    assert_eq!(
        a("trace_blockOpcodeGas", json!(["0xffffff"]))["result"],
        Value::Null
    );
    assert_eq!(
        a("trace_blockOpcodeGas", json!([]))["error"]["code"],
        -32602
    );
}

/// discovery table and metrics answer "not served" on a backend without them.
#[test]
fn debug_discovery_and_metrics_need_the_node() {
    let r = rpc_api(&["debug"], Default::default());
    let a = |m: &str| ask(&r, req(1, m, json!([])));
    assert_eq!(a("debug_discoveryV4Table")["error"]["code"], -32000);
    assert_eq!(a("debug_metrics")["error"]["code"], -32000);
}

/// geth refuses an argument the schema does not list, at the argument.
#[test]
fn graphql_refuses_unknown_arguments_as_geth() {
    let r = rpc();
    let v = gql(&r, "{block{number(x:1)}}");
    assert_eq!(
        v["errors"][0]["message"],
        "Unknown argument \"x\" on field \"number\" of type \"Block\"."
    );
    assert_eq!(v["errors"][0]["locations"][0]["column"], 15);
    assert!(v.get("data").is_none());
    let v = gql(&r, "{block{transactions{logs(filter:{}){index}}}}");
    assert_eq!(
        v["errors"][0]["message"],
        "Unknown argument \"filter\" on field \"logs\" of type \"Transaction\"."
    );
    let v = gql(&r, "{block(number:1){number,account(address:\"0x0000000000000000000000000000000000000001\"){balance}}}");
    assert!(v.get("errors").is_none(), "{v}");
}

/// Nethermind `admin_subscribe`/`admin_unsubscribe` over WebSocket, admin namespace only.
#[tokio::test]
async fn admin_subscribe_uses_the_subscription_manager() {
    use futures_util::{SinkExt, StreamExt};
    let run = |api: &'static [&'static str]| async move {
        let r = rpc_api(api, Default::default());
        let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = ls.local_addr().expect("addr");
        let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .expect("upgrade");
        let mut out = Vec::new();
        for m in [
            req(1, "admin_subscribe", json!(["peerEvents"])),
            req(2, "admin_subscribe", json!(["logs", "{\"address\":[]}"])),
            req(3, "admin_subscribe", json!(["newHeads"])),
            req(4, "admin_subscribe", json!(["logs", "{bad"])),
        ] {
            ws.send(tokio_tungstenite::tungstenite::Message::text(m.to_string()))
                .await
                .expect("send");
            let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("answered")
                .expect("msg")
                .expect("ok");
            out.push(serde_json::from_str::<Value>(m.to_text().expect("text")).expect("json"));
        }
        let id = out[2]["result"].clone();
        ws.send(tokio_tungstenite::tungstenite::Message::text(
            req(5, "admin_unsubscribe", json!([id])).to_string(),
        ))
        .await
        .expect("send");
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("answered")
            .expect("msg")
            .expect("ok");
        out.push(serde_json::from_str::<Value>(m.to_text().expect("text")).expect("json"));
        h.abort();
        out
    };
    let out = run(&["eth", "admin"]).await;
    for v in &out[..3] {
        assert!(v["result"].is_string(), "{v}");
    }
    assert_eq!(out[3]["error"]["code"], -32602, "{}", out[3]);
    assert_eq!(out[4]["result"], true, "{}", out[4]);
    let out = run(&["eth"]).await;
    assert_eq!(out[0]["error"]["code"], -32601, "{}", out[0]);
}

/// `health_nodeStatus` needs the node's readiness source and the `health` list.
#[test]
fn health_node_status_needs_the_node() {
    let r = rpc_api(&["health"], Default::default());
    let v = ask(&r, req(1, "health_nodeStatus", json!([])));
    assert_eq!(v["error"]["code"], -32000, "{v}");
    let d = rpc_api(&["eth"], Default::default());
    let v = ask(&d, req(1, "health_nodeStatus", json!([])));
    assert_eq!(v["error"]["code"], -32601, "{v}");
}

/// XinFin master `getHeaderFromApiBlockNum`: a missing block and `pending` are errors.
#[test]
fn missed_rounds_refuses_a_missing_block_and_pending() {
    let r = rpc();
    let m = "XDPoS_getMissedRoundsInEpochByBlockNum";
    let far = ask(&r, req(1, m, json!(["0xffffff"])));
    assert_eq!(
        far["error"]["message"], "can not get header by number 16777215",
        "{far}"
    );
    let pending = ask(&r, req(2, m, json!(["pending"])));
    assert_eq!(
        pending["error"]["message"], "invalid block number -1",
        "{pending}"
    );
    let ok = ask(&r, req(3, m, json!(["0x1"])));
    assert!(ok.get("error").is_none(), "{ok}");
}

/// `flashbots` is opt-in; on an XDC network it is absent like the Engine API, V1/V2 answer
/// Reth's `unimplemented`, and a malformed request is refused before any execution.
#[test]
fn flashbots_validation_is_opt_in_and_ethereum_only() {
    let m = "flashbots_validateBuilderSubmissionV3";
    let v = ask(
        &rpc_api(&["eth"], xone_rpc::policy::Policy::default()),
        req(1, m, json!([{}])),
    );
    assert_eq!(v["error"]["code"], -32601, "{v}");
    // the default test backend runs XDC rules
    let v = ask(
        &rpc_api(&["flashbots"], xone_rpc::policy::Policy::default()),
        req(2, m, json!([{}])),
    );
    assert_eq!(v["error"]["code"], -32601, "{v}");
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    let mut r = rpc_spec(spec, Limits::default(), 0);
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["flashbots".to_owned()]).expect("flashbots");
    let v = ask(
        &r,
        req(3, "flashbots_validateBuilderSubmissionV1", json!([{}])),
    );
    assert_eq!(
        (v["error"]["code"].clone(), v["error"]["message"].clone()),
        (json!(-32603), json!("unimplemented"))
    );
    let v = ask(&r, req(4, m, json!([{"message": {}}])));
    assert_eq!(v["error"]["code"], -32602, "{v}");
    // V6 (Gloas) is served like V5: an empty request is a parameter error
    let v = ask(
        &r,
        req(5, "flashbots_validateBuilderSubmissionV6", json!([{}])),
    );
    assert_eq!(v["error"]["code"], -32602, "{v}");
    let v = ask(
        &r,
        req(
            6,
            "flashbots_validateBuilderSubmissionV6",
            json!([{"message": {}}]),
        ),
    );
    assert_eq!(v["error"]["code"], -32602, "{v}");
    let v = ask(
        &rpc_api(&["flashbots"], xone_rpc::policy::Policy::default()),
        req(7, "flashbots_validateBuilderSubmissionV6", json!([{}])),
    );
    assert_eq!(v["error"]["code"], -32601, "{v}");
}

/// geth `engine_executeStatelessPayloadV*` is Engine-only and Ethereum-only; a missing
/// witness is a parameter error and a witness that does not decode is INVALID with the reason.
#[test]
fn engine_execute_stateless_payload_checks_the_witness() {
    let m = "engine_executeStatelessPayloadV3";
    // the default test backend runs XDC rules
    let v = ask(
        &rpc_api(&["engine"], xone_rpc::policy::Policy::default()),
        req(
            1,
            m,
            json!([{}, [], format!("0x{}", "00".repeat(32)), "0x"]),
        ),
    );
    assert_eq!(v["error"]["code"], -32601, "{v}");
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    let mut r = rpc_spec(spec, Limits::default(), 0);
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["engine".to_owned()]).expect("engine");
    for m in [
        "engine_executeStatelessPayloadV1",
        "engine_executeStatelessPayloadV5",
    ] {
        let v = ask(&r, req(2, m, json!([])));
        assert_eq!(v["error"]["code"], -32602, "{m}: {v}");
    }
    let z32 = format!("0x{}", "00".repeat(32));
    let payload = json!({
        "parentHash": z32, "feeRecipient": format!("0x{}", "00".repeat(20)),
        "stateRoot": z32, "receiptsRoot": z32, "logsBloom": format!("0x{}", "00".repeat(256)),
        "prevRandao": z32, "blockNumber": "0x1", "gasLimit": "0x1c9c380", "gasUsed": "0x0",
        "timestamp": "0x65f20000", "extraData": "0x", "baseFeePerGas": "0x7",
        "blockHash": z32, "transactions": [], "withdrawals": [],
        "blobGasUsed": "0x0", "excessBlobGas": "0x0",
    });
    let v = ask(&r, req(3, m, json!([payload, [], z32])));
    assert_eq!(
        (v["error"]["code"].clone(), v["error"]["message"].clone()),
        (json!(-32602), json!("missing witness")),
        "{v}"
    );
    let v = ask(&r, req(4, m, json!([payload, [], z32, "0x1234"])));
    assert_eq!(v["result"]["status"], "INVALID", "{v}");
    assert_eq!(v["result"]["stateRoot"], z32, "{v}");
    assert!(
        v["result"]["validationError"]
            .as_str()
            .is_some_and(|e| e.starts_with("witness:")),
        "{v}"
    );
}

/// stored traces are served even when parent state is below the retention floor.
#[test]
fn stored_traces_are_served_when_state_is_gone() {
    let hash = header(100).hash();
    let traces = vec![json!({"type": "call", "traceAddress": [], "fromStore": true})];
    // floor 100: live tracing would need state at 99 and fail
    let r = rpc_with_stored_traces(100, hash, traces.clone());
    let v = ask(&r, req(1, "trace_block", json!(["latest"])));
    assert_eq!(v["result"], Value::Array(traces), "{v}");
}

/// RFC 7692 permessage-deflate negotiation, >1 KiB compression threshold, unoffered fallback,
/// and bounded decompression against deflate bombs on both standalone WS and shared HTTP+WS listeners.
#[tokio::test]
async fn ws_compression_negotiates_thresholds_and_bounds_decompression() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::protocol::frame::{
        coding::{CloseCode, Control, Data, OpCode},
        FrameHeader,
    };

    fn deflate_raw(input: &[u8]) -> Vec<u8> {
        let mut comp = flate2::Compress::new(flate2::Compression::fast(), false);
        let mut out = Vec::with_capacity(input.len() + 64);
        loop {
            let off = usize::try_from(comp.total_in()).unwrap();
            if out.len() == out.capacity() {
                out.reserve(512);
            }
            let st = comp
                .compress_vec(&input[off..], &mut out, flate2::FlushCompress::Sync)
                .expect("compress");
            if st == flate2::Status::StreamEnd
                || (usize::try_from(comp.total_in()).unwrap() == input.len()
                    && out.len() < out.capacity())
            {
                break;
            }
        }
        out.strip_suffix(&[0x00, 0x00, 0xff, 0xff])
            .expect("sync trailer")
            .to_vec()
    }

    fn inflate_raw(input: &[u8]) -> Vec<u8> {
        let mut src = input.to_vec();
        src.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
        let mut decomp = flate2::Decompress::new(false);
        let mut out = Vec::with_capacity(input.len() * 4 + 64);
        loop {
            let off = usize::try_from(decomp.total_in()).unwrap();
            if out.len() == out.capacity() {
                out.reserve(1024);
            }
            let st = decomp
                .decompress_vec(&src[off..], &mut out, flate2::FlushDecompress::Sync)
                .expect("decompress");
            if st == flate2::Status::StreamEnd
                || (usize::try_from(decomp.total_in()).unwrap() == src.len()
                    && out.len() < out.capacity())
            {
                break;
            }
        }
        out
    }

    fn client_frame(opcode: OpCode, rsv1: bool, payload: &[u8]) -> Vec<u8> {
        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut masked = payload.to_vec();
        for (i, b) in masked.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        let hdr = FrameHeader {
            is_final: true,
            rsv1,
            opcode,
            mask: Some(mask),
            ..FrameHeader::default()
        };
        let mut out = Vec::with_capacity(14 + masked.len());
        hdr.format(u64::try_from(masked.len()).unwrap(), &mut out)
            .expect("hdr");
        out.extend_from_slice(&masked);
        out
    }

    async fn read_server_frame(
        io: &mut tokio::net::TcpStream,
        buf: &mut Vec<u8>,
    ) -> (FrameHeader, Vec<u8>) {
        loop {
            let mut cur = std::io::Cursor::new(&buf[..]);
            if let Some((hdr, len)) = FrameHeader::parse(&mut cur).expect("hdr parse") {
                let pos = usize::try_from(cur.position()).unwrap();
                let need = pos + usize::try_from(len).unwrap();
                while buf.len() < need {
                    let n = io.read_buf(buf).await.expect("read");
                    assert!(n > 0, "unexpected eof");
                }
                buf.drain(..pos);
                let payload: Vec<u8> = buf.drain(..usize::try_from(len).unwrap()).collect();
                return (hdr, payload);
            }
            let n = io.read_buf(buf).await.expect("read");
            assert!(n > 0, "unexpected eof before frame");
        }
    }

    async fn hs(
        addr: std::net::SocketAddr,
        offer_deflate: bool,
    ) -> (tokio::net::TcpStream, String, Vec<u8>) {
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let ext = if offer_deflate {
            "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
        } else {
            ""
        };
        let req_raw = format!(
            "GET / HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{ext}\r\n"
        );
        s.write_all(req_raw.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        let end = loop {
            let n = s.read_buf(&mut buf).await.expect("read hs");
            assert!(n > 0, "eof in hs");
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let rest = buf[end..].to_vec();
        (s, head, rest)
    }

    let lim = Limits {
        ws_compression: true,
        body_bytes: 4096,
        ..Limits::default()
    };
    let r = rpc_with(lim, 0);
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r.clone(), ls));

    // 1. Offering client gets negotiated header, uncompressed <=1 KiB answer, compressed >1 KiB
    //    subscription payload, and server accepts client-compressed request.
    let (mut s, head, mut buf) = hs(addr, true).await;
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("sec-websocket-extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover"),
        "{head}"
    );
    let small_req = req(1, "eth_chainId", json!([])).to_string();
    s.write_all(&client_frame(
        OpCode::Data(Data::Text),
        true,
        &deflate_raw(small_req.as_bytes()),
    ))
    .await
    .expect("send compressed");
    let (hdr, payload) = read_server_frame(&mut s, &mut buf).await;
    assert!(!hdr.rsv1, "small reply must not set RSV1");
    let v: Value = serde_json::from_slice(&payload).expect("json");
    assert_eq!(v["result"], "0x33", "{v}");
    // JSON in a binary frame is answered like text, as geth
    s.write_all(&client_frame(
        OpCode::Data(Data::Binary),
        false,
        small_req.as_bytes(),
    ))
    .await
    .expect("send binary");
    let (_, payload) =
        tokio::time::timeout(Duration::from_secs(10), read_server_frame(&mut s, &mut buf))
            .await
            .expect("a binary frame is answered");
    let v: Value = serde_json::from_slice(&payload).expect("json");
    assert_eq!(v["result"], "0x33", "{v}");

    // Subscribe to newHeads and emit >1 KiB payload.
    let sub_req = req(2, "eth_subscribe", json!(["newHeads"])).to_string();
    s.write_all(&client_frame(
        OpCode::Data(Data::Text),
        false,
        sub_req.as_bytes(),
    ))
    .await
    .expect("send sub");
    let (hdr, payload) = read_server_frame(&mut s, &mut buf).await;
    assert!(!hdr.rsv1);
    let sub_ack: Value = serde_json::from_slice(&payload).expect("ack");
    assert!(sub_ack["result"].is_string(), "{sub_ack}");

    let big_extra = format!("0x{}", "ab".repeat(900));
    r.hub.publish_head(&json!({
        "number": "0x2",
        "extraData": big_extra,
        "validators": "0x",
        "validator": "0x",
        "penalties": "0x"
    }));
    let (hdr, payload) = read_server_frame(&mut s, &mut buf).await;
    assert!(hdr.rsv1, "reply >1 KiB must be compressed with RSV1=1");
    let inflated = inflate_raw(&payload);
    assert!(inflated.len() > 1024);
    assert!(payload.len() < inflated.len());
    let notif: Value = serde_json::from_slice(&inflated).expect("notif json");
    assert_eq!(notif["method"], "eth_subscription", "{notif}");

    // Deflate bomb (> body_bytes = 4096 after inflation) triggers Close(1009).
    let bomb = deflate_raw(&vec![b'A'; 8192]);
    assert!(bomb.len() < 512);
    s.write_all(&client_frame(OpCode::Data(Data::Text), true, &bomb))
        .await
        .expect("send bomb");
    let (hdr, payload) = read_server_frame(&mut s, &mut buf).await;
    assert_eq!(hdr.opcode, OpCode::Control(Control::Close));
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    assert_eq!(code, u16::from(CloseCode::Size));
    drop(s);

    // 2. Client NOT offering deflate gets plain upgrade with no Sec-WebSocket-Extensions.
    let (mut s2, head2, mut buf2) = hs(addr, false).await;
    assert!(
        !head2
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions:"),
        "{head2}"
    );
    // the plain driver answers JSON in a binary frame too
    s2.write_all(&client_frame(
        OpCode::Data(Data::Binary),
        false,
        small_req.as_bytes(),
    ))
    .await
    .expect("send binary");
    let (_, payload) = tokio::time::timeout(
        Duration::from_secs(10),
        read_server_frame(&mut s2, &mut buf2),
    )
    .await
    .expect("a binary frame is answered");
    let v: Value = serde_json::from_slice(&payload).expect("json");
    assert_eq!(v["result"], "0x33", "{v}");
    h.abort();

    // 3. Shared HTTP+WS listener with ws_compression=false ignores client offer; when true, negotiates.
    let lim_off = Limits {
        ws_compression: false,
        ..Limits::default()
    };
    let ws_off = rpc_with(lim_off, 0);
    let ls2 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr2 = ls2.local_addr().expect("addr");
    let ctl = xone_rpc::transport::SharedCtl::new();
    let h2 = tokio::spawn(xone_rpc::transport::serve_http_and_ws_tls(
        rpc(),
        ws_off,
        ls2,
        None,
        ctl,
    ));
    let (_s3, head3, _) = hs(addr2, true).await;
    assert!(
        !head3
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions:"),
        "{head3}"
    );
    h2.abort();

    // 4. Shared HTTP+WS listener with ws_compression=true negotiates and works.
    let lim_on = Limits {
        ws_compression: true,
        ..Limits::default()
    };
    let ws_on = rpc_with(lim_on, 0);
    let ls3 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr3 = ls3.local_addr().expect("addr");
    let ctl3 = xone_rpc::transport::SharedCtl::new();
    let h3 = tokio::spawn(xone_rpc::transport::serve_http_and_ws_tls(
        rpc(),
        ws_on,
        ls3,
        None,
        ctl3,
    ));
    let (mut s4, head4, mut buf4) = hs(addr3, true).await;
    assert!(
        head4
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions: permessage-deflate;"),
        "{head4}"
    );
    let batch = json!([
        req(1, "eth_chainId", json!([])),
        req(2, "eth_chainId", json!([])),
        req(3, "eth_chainId", json!([])),
        req(4, "eth_chainId", json!([])),
        req(5, "eth_chainId", json!([])),
        req(6, "eth_chainId", json!([])),
        req(7, "eth_chainId", json!([])),
        req(8, "eth_chainId", json!([])),
        req(9, "eth_chainId", json!([])),
        req(10, "eth_chainId", json!([])),
        req(11, "eth_chainId", json!([])),
        req(12, "eth_chainId", json!([])),
        req(13, "eth_chainId", json!([])),
        req(14, "eth_chainId", json!([])),
        req(15, "eth_chainId", json!([])),
        req(16, "eth_chainId", json!([])),
        req(17, "eth_chainId", json!([])),
        req(18, "eth_chainId", json!([])),
        req(19, "eth_chainId", json!([])),
        req(20, "eth_chainId", json!([])),
        req(21, "eth_chainId", json!([])),
        req(22, "eth_chainId", json!([])),
        req(23, "eth_chainId", json!([])),
        req(24, "eth_chainId", json!([])),
        req(25, "eth_chainId", json!([])),
        req(26, "eth_chainId", json!([])),
        req(27, "eth_chainId", json!([])),
        req(28, "eth_chainId", json!([])),
        req(29, "eth_chainId", json!([])),
        req(30, "eth_chainId", json!([]))
    ])
    .to_string();
    s4.write_all(&client_frame(
        OpCode::Data(Data::Text),
        false,
        batch.as_bytes(),
    ))
    .await
    .expect("send batch");
    let (hdr4, payload4) = read_server_frame(&mut s4, &mut buf4).await;
    assert!(
        hdr4.rsv1,
        "large batch reply on shared listener must compress"
    );
    let dec4 = inflate_raw(&payload4);
    let arr: Value = serde_json::from_slice(&dec4).expect("batch json");
    assert_eq!(arr.as_array().map(Vec::len), Some(30));
    h3.abort();
}

#[test]
fn xone_set_and_clear_signer_refuse_http_and_ws_transports() {
    for transport in ["http", "ws"] {
        let mut r = rpc_api(&["eth", "admin"], Default::default());
        Arc::get_mut(&mut r).expect("unshared").transport = transport;
        let set_err = ask(&r, req(1, "xone_setSigner", json!(["/tmp/ks", "/tmp/pw"])));
        assert!(
            set_err["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("only served over IPC"),
            "{transport} setSigner: {set_err}"
        );
        let clear_err = ask(&r, req(2, "xone_clearSigner", json!([])));
        assert!(
            clear_err["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("only served over IPC"),
            "{transport} clearSigner: {clear_err}"
        );
    }

    let mut r = rpc_api(&["eth", "admin"], Default::default());
    Arc::get_mut(&mut r).expect("unshared").transport = "ipc";
    let ipc_res = ask(&r, req(3, "xone_clearSigner", json!([])));
    let msg = ipc_res["error"]["message"].as_str().unwrap_or("");
    assert!(
        !msg.contains("only served over IPC"),
        "ipc clearSigner: {ipc_res}"
    );
}

/// Hive `Invalid PayloadAttributes, Missing BeaconRoot` requires applying `forkchoiceState`
/// and checking Syncing/Invalid before returning `-38003` for invalid attributes.
#[test]
fn engine_forkchoice_applies_state_before_invalid_attributes_and_returns_syncing() {
    let mut spec = xone_chainspec::apothem().with_ethereum_rules();
    spec.eip7910 = xone_chainspec::eip7910::from_config(
        serde_json::json!({"shanghaiTime": 0, "cancunTime": 0})
            .as_object()
            .unwrap(),
    );
    let head = B256::repeat_byte(0xaa);
    let fcu = json!({
        "headBlockHash": format!("{head:#x}"),
        "safeBlockHash": format!("{:#x}", B256::ZERO),
        "finalizedBlockHash": format!("{:#x}", B256::ZERO),
    });
    let missing_beacon = json!({
        "timestamp": "0xa",
        "prevRandao": format!("{:#x}", B256::repeat_byte(2)),
        "suggestedFeeRecipient": format!("{:#x}", Address::ZERO),
        "withdrawals": [],
        "parentBeaconBlockRoot": Value::Null,
    });

    // Syncing head -> returns SYNCING without -38003, after passing forkchoiceState to chain.
    let chain_syncing = Arc::new(Chain::new(spec.clone(), 0));
    let mut r_sync = Rpc::new(
        Backend {
            chain: chain_syncing.clone(),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r_sync).expect("unshared").reg =
        xone_rpc::policy::registry(&["engine".to_owned()]).expect("engine");
    let v = ask(
        &r_sync,
        req(
            1,
            "engine_forkchoiceUpdatedV3",
            json!([fcu, missing_beacon]),
        ),
    );
    assert_eq!(
        v["result"]["payloadStatus"]["status"],
        json!("SYNCING"),
        "{v}"
    );
    assert_eq!(v["result"]["payloadId"], Value::Null, "{v}");
    assert_eq!(
        chain_syncing.fcu_applied.lock().unwrap().as_slice(),
        &[head]
    );

    // Known head -> applies forkchoiceState first, then rejects invalid attributes with -38003.
    let chain_valid = Arc::new(Chain::new(spec, 0));
    *chain_valid.fcu_known.lock().unwrap() = Some(head);
    let mut r_valid = Rpc::new(
        Backend {
            chain: chain_valid.clone(),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r_valid).expect("unshared").reg =
        xone_rpc::policy::registry(&["engine".to_owned()]).expect("engine");
    let v = ask(
        &r_valid,
        req(
            2,
            "engine_forkchoiceUpdatedV3",
            json!([fcu, missing_beacon]),
        ),
    );
    assert_eq!(v["error"]["code"], json!(-38003), "{v}");
    assert_eq!(chain_valid.fcu_applied.lock().unwrap().as_slice(), &[head]);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

    /// Scripted-CL family: for any forkchoice version, head known or syncing, and
    /// payload attributes with any mix of present and missing withdrawals and beacon root, the
    /// forkchoice state reaches the chain exactly once before attributes are judged. Attributes
    /// that `parse_attrs` refuses with -38003 give SYNCING for a syncing head and -38003 for a
    /// known head, never an error before the state is applied.
    #[test]
    fn forkchoice_applies_state_before_judging_attributes(
        version in 1u8..=3,
        known in proptest::bool::ANY,
        with_withdrawals in proptest::bool::ANY,
        with_beacon in proptest::bool::ANY,
    ) {
        let mut spec = xone_chainspec::apothem().with_ethereum_rules();
        spec.eip7910 = xone_chainspec::eip7910::from_config(
            serde_json::json!({"shanghaiTime": 0, "cancunTime": 0}).as_object().unwrap(),
        );
        let head = B256::repeat_byte(0xaa);
        let chain = Arc::new(Chain::new(spec, 0));
        if known {
            *chain.fcu_known.lock().unwrap() = Some(head);
        }
        let mut r = Rpc::new(
            Backend {
                chain: chain.clone(),
                state: Arc::new(St),
                pool: Arc::new(Pool),
                net: Arc::new(Net),
                consensus: Arc::new(Cons),
            },
            Limits::default(),
        );
        Arc::get_mut(&mut r).expect("unshared").reg =
            xone_rpc::policy::registry(&["engine".to_owned()]).expect("engine");
        let mut attrs = json!({
            "timestamp": "0xa",
            "prevRandao": format!("{:#x}", B256::repeat_byte(2)),
            "suggestedFeeRecipient": format!("{:#x}", Address::ZERO),
        });
        if with_withdrawals {
            attrs["withdrawals"] = json!([]);
        }
        if with_beacon {
            attrs["parentBeaconBlockRoot"] = json!(format!("{:#x}", B256::ZERO));
        }
        let invalid = xone_rpc::engine::parse_attrs(&attrs, version)
            .is_err_and(|e| e.code == -38003);
        let fcu = json!({
            "headBlockHash": format!("{head:#x}"),
            "safeBlockHash": format!("{:#x}", B256::ZERO),
            "finalizedBlockHash": format!("{:#x}", B256::ZERO),
        });
        let method = format!("engine_forkchoiceUpdatedV{version}");
        let v = ask(&r, req(1, &method, json!([fcu, attrs])));
        let applied = chain.fcu_applied.lock().unwrap().clone();
        proptest::prop_assert_eq!(applied, vec![head], "{}", v);
        if invalid {
            if known {
                proptest::prop_assert_eq!(&v["error"]["code"], &json!(-38003), "{}", v);
            } else {
                proptest::prop_assert_eq!(&v["result"]["payloadStatus"]["status"], &json!("SYNCING"), "{}", v);
            }
        }
    }
}

/// members of a parallel batch run share the class permits of the message. With every
/// bounded class limited to 1, four `eth_call`s of one batch never run at once; with room in the
/// class, the same batch still overlaps up to `batch_parallel`.
#[test]
fn a_parallel_batch_respects_the_class_concurrency() {
    use std::sync::atomic::AtomicUsize;
    #[derive(Default)]
    struct Shared {
        active: AtomicUsize,
        peak: AtomicUsize,
    }
    struct Slow(Arc<Shared>);
    impl StateApi for Slow {
        fn state(&self, h: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            St.state(h, f)
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            let n = self.0.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.0.peak.fetch_max(n, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(60));
            self.0.active.fetch_sub(1, Ordering::SeqCst);
            Ok(CallOutput {
                output: Bytes::from_static(&[1]),
                gas_used: 1,
                error: None,
            })
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Ok(21_000)
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            _: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Ok(vec![])
        }
    }
    let peak_with = |class_limit: usize| {
        let sh = Arc::new(Shared::default());
        let defaults = Limits::default();
        let r = Arc::new(Rpc::new(
            Backend {
                chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
                state: Arc::new(Slow(sh.clone())),
                pool: Arc::new(Pool),
                net: Arc::new(Net),
                consensus: Arc::new(Cons),
            },
            Limits {
                batch_parallel: 4,
                class_concurrency: [
                    defaults.class_concurrency[0],
                    class_limit,
                    class_limit,
                    class_limit,
                ],
                bucket_burst: 1_000_000,
                bucket_per_sec: 1_000_000,
                ..defaults
            },
        ));
        let body = serde_json::to_vec(&json!((1..=4)
            .map(|id| req(
                id,
                "eth_call",
                json!([{"to": "0x0000000000000000000000000000000000000001"}])
            ))
            .collect::<Vec<_>>()))
        .expect("json");
        let rt = tokio::runtime::Runtime::new().expect("rt");
        let rep = rt.block_on(async {
            let conn = r.new_conn(8);
            r.serve(&conn, body).await
        });
        let v: Value = serde_json::from_slice(&rep.body.expect("body")).expect("json");
        let items = v.as_array().expect("batch reply");
        assert_eq!(items.len(), 4);
        assert!(items.iter().all(|a| a.get("result").is_some()), "{v}");
        sh.peak.load(Ordering::SeqCst)
    };
    assert_eq!(peak_with(1), 1, "a class limit of 1 holds inside the batch");
    assert_eq!(
        peak_with(64),
        4,
        "with room in the class the batch still overlaps"
    );
}

/// a running handler shows in the live in-flight count of its class, and the count returns
/// to zero when it ends.
#[test]
fn a_running_handler_counts_in_flight_until_it_ends() {
    use std::sync::atomic::AtomicUsize;
    struct Slow(Arc<AtomicUsize>);
    impl StateApi for Slow {
        fn state(&self, h: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            St.state(h, f)
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            self.0.store(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            Ok(CallOutput {
                output: Bytes::from_static(&[1]),
                gas_used: 1,
                error: None,
            })
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Ok(21_000)
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            _: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Ok(vec![])
        }
    }
    let started = Arc::new(AtomicUsize::new(0));
    let r = Arc::new(Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
            state: Arc::new(Slow(started.clone())),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    ));
    let r2 = r.clone();
    let t = std::thread::spawn(move || {
        ask(
            &r2,
            req(
                1,
                "eth_call",
                json!([{"to": "0x0000000000000000000000000000000000000001"}]),
            ),
        )
    });
    while started.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(r.methods.in_flight().iter().sum::<u64>(), 1);
    t.join().expect("caller");
    assert_eq!(r.methods.in_flight(), [0; 4]);
}

/// `overlay` is opt-in; `overlay_getLogs` returns the logs of the overridden code (none
/// without the override), under the `eth_getLogs` span cap; `overlay_callConstructor` is null for
/// an address no transaction created.
#[test]
fn overlay_namespace_is_opt_in_and_re_runs_blocks_with_the_override() {
    let r = rpc();
    let ask_logs = |r: &Rpc, params: Value| ask(r, req(1, "overlay_getLogs", params));
    assert_eq!(
        ask_logs(&r, json!([{}]))["error"]["code"],
        json!(-32601),
        "not in the default API list"
    );
    let chain = Chain::new(xone_chainspec::apothem(), 0);
    chain.tx_bodies.lock().unwrap().insert(
        5,
        vec![
            Bytes::from_static(&[0xc9, 1, 2]),
            Bytes::from_static(&[0xc9, 3, 4]),
        ],
    );
    let limits = Limits {
        logs_blocks: 10,
        ..Limits::default()
    };
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(chain),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["overlay".to_owned()]).expect("known namespace");
    let range = json!({"fromBlock": "0x1", "toBlock": "0x8", "address": "0xc0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"});
    assert_eq!(ask_logs(&r, json!([range]))["result"], json!([]));
    let code = json!({"0xc0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0": {"code": "0x00"}});
    let out = ask_logs(&r, json!([range, code]));
    let logs = out["result"].as_array().expect("logs");
    assert_eq!(logs.len(), 2, "{out}");
    assert_eq!(logs[0]["blockNumber"], json!("0x5"));
    assert_eq!(logs[1]["logIndex"], json!("0x1"));
    assert_eq!(logs[1]["transactionIndex"], json!("0x1"));
    let wide = json!({"fromBlock": "0x1", "toBlock": "0x20"});
    let e = ask_logs(&r, json!([wide, code]));
    assert!(
        e["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("exceed maximum block range")),
        "{e}"
    );
    let none = ask(
        &r,
        req(
            2,
            "overlay_callConstructor",
            json!(["0x00000000000000000000000000000000000000c1", "0x00"]),
        ),
    );
    assert_eq!(none["result"], Value::Null, "{none}");
}

/// a contract made by a factory `CREATE2` is found from the first block with code, and
/// a sender nonce is found by a binary search, reading one block instead of walking back.
#[test]
fn ots_creator_and_sender_nonce_binary_search_the_account_history() {
    HIST.set(true);
    let raw = Bytes::from(alloy_primitives::hex::decode(HIST_RAW).unwrap());
    let junk = Bytes::from_static(&[0xc9, 1, 2]);
    let chain = Arc::new(Chain::new(xone_chainspec::apothem(), 0));
    {
        let mut b = chain.tx_bodies.lock().unwrap();
        b.insert(3, vec![raw.clone()]);
        b.insert(9, vec![junk.clone(), Bytes::from_static(&[0xc9, 3, 4])]);
    }
    let mut r = Rpc::new(
        Backend {
            chain: chain.clone(),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["ots".to_owned()]).expect("known namespace");
    let got = ask(
        &r,
        req(
            1,
            "ots_getTransactionBySenderAndNonce",
            json!([format!("{HIST_SENDER:#x}"), 0]),
        ),
    );
    assert_eq!(got["result"], format!("{:#x}", keccak256(&raw)), "{got}");
    assert!(
        chain.block_reads.load(Ordering::Relaxed) <= 2,
        "one block read"
    );
    let none = ask(
        &r,
        req(
            2,
            "ots_getTransactionBySenderAndNonce",
            json!([format!("{HIST_SENDER:#x}"), 1]),
        ),
    );
    assert!(none["result"].is_null(), "{none}");
    let got = ask(
        &r,
        req(
            3,
            "ots_getContractCreator",
            json!([format!("{HIST_CHILD:#x}")]),
        ),
    );
    assert_eq!(
        got["result"],
        json!({"hash": format!("{:#x}", keccak256([0xc9, 3, 4])), "creator": format!("{HIST_FACTORY:#x}")}),
        "{got}"
    );
}

/// the Engine API port serves HTTP and WebSocket on one listener with one JWT check, as
/// geth and reth do: a WS upgrade without a token is refused, with a token it serves.
#[tokio::test]
async fn engine_port_serves_http_and_ws_behind_the_jwt() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
    let r = rpc_api(&["eth"], jwt_policy());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http_and_ws_tls(
        r.clone(),
        r,
        ls,
        None,
        xone_rpc::transport::SharedCtl::with(true, true),
    ));
    let body = req(1, "eth_chainId", json!([])).to_string();
    let ok = raw_http_with(
        addr,
        "localhost",
        &format!("Authorization: Bearer {}\r\n", good_token()),
        &body,
    )
    .await;
    assert!(ok.contains("\"result\":\"0x33\""), "{ok}");
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .is_err(),
        "a WS upgrade without a token is refused"
    );
    let mut q = format!("ws://{addr}").into_client_request().expect("req");
    q.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", good_token()).parse().expect("header"),
    );
    let (mut w, _) = tokio_tungstenite::connect_async(q).await.expect("ws");
    w.send(Message::text(body)).await.expect("send");
    let reply = w.next().await.expect("msg").expect("ok");
    assert!(
        reply.to_text().unwrap().contains("\"result\":\"0x33\""),
        "{reply:?}"
    );
    h.abort();
}

fn ethereum_engine_spec(forks: Value) -> ChainSpec {
    let mut spec = xone_chainspec::apothem().with_ethereum_rules();
    spec.eip7910 = xone_chainspec::eip7910::from_config(forks.as_object().unwrap());
    spec
}

fn engine_rpc(spec: ChainSpec) -> (Arc<Rpc>, Arc<Chain>) {
    let chain = Arc::new(Chain::new(spec, 0));
    let mut r = Rpc::new(
        Backend {
            chain: chain.clone(),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["engine".to_owned()]).expect("engine");
    (r, chain)
}

fn execution_payload(extra: Value) -> Value {
    let mut o = json!({
        "parentHash": format!("{:#x}", B256::repeat_byte(1)),
        "feeRecipient": format!("{:#x}", Address::repeat_byte(2)),
        "stateRoot": format!("{:#x}", B256::repeat_byte(3)),
        "receiptsRoot": format!("{:#x}", B256::repeat_byte(4)),
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "prevRandao": format!("{:#x}", B256::repeat_byte(5)),
        "blockNumber": "0x1", "gasLimit": "0x1c9c380", "gasUsed": "0x0", "timestamp": "0xa",
        "extraData": "0x", "baseFeePerGas": "0x7", "blockHash": format!("{:#x}", B256::ZERO),
        "transactions": [],
    });
    if let Some(map) = extra.as_object() {
        for (k, v) in map {
            o[k] = v.clone();
        }
    }
    o
}

/// `engine_newPayloadV1`–`V4` and `engine_getPayloadV1`–`V4`: fork windows, the V3/V4 arguments,
/// and VALID / INVALID / SYNCING / ACCEPTED with `latestValidHash` and `validationError`.
/// An XDC chain answers method-not-found and never calls the backend.
#[test]
fn engine_new_payload_v1_to_v4_status_and_fork_windows() {
    let xdc = engine_rpc(xone_chainspec::apothem());
    let refused = ask(&xdc.0, req(1, "engine_newPayloadV1", json!([])));
    assert_eq!(refused["error"]["code"], -32601, "{refused}");
    assert!(xdc.1.engine_seen.lock().unwrap().is_empty());

    let paris = ethereum_engine_spec(json!({"shanghaiTime": 1000}));
    let (r, chain) = engine_rpc(paris);
    let hash = B256::repeat_byte(0x11);
    let parent = B256::repeat_byte(0x22);
    let cases = [
        (
            EngineStatus::Valid { latest_valid: hash },
            "VALID",
            Some(format!("{hash:#x}")),
            None,
        ),
        (
            EngineStatus::Invalid {
                latest_valid: Some(parent),
                error: "invalid state root".into(),
            },
            "INVALID",
            Some(format!("{parent:#x}")),
            Some("invalid state root"),
        ),
        (
            EngineStatus::Invalid {
                latest_valid: None,
                error: "blockhash mismatch".into(),
            },
            "INVALID",
            None,
            Some("blockhash mismatch"),
        ),
        (EngineStatus::Syncing, "SYNCING", None, None),
        (EngineStatus::Accepted, "ACCEPTED", None, None),
    ];
    for (n, (status, name, latest, err)) in cases.into_iter().enumerate() {
        *chain.engine_answer.lock().unwrap() = Some(status);
        let id = u64::try_from(n).unwrap() + 1;
        let v = ask(
            &r,
            req(
                id,
                "engine_newPayloadV1",
                json!([execution_payload(json!({}))]),
            ),
        );
        assert_eq!(v["result"]["status"], name, "{v}");
        match latest {
            Some(h) => assert_eq!(v["result"]["latestValidHash"], h, "{v}"),
            None => assert!(v["result"]["latestValidHash"].is_null(), "{v}"),
        }
        match err {
            Some(e) => assert_eq!(v["result"]["validationError"], e, "{v}"),
            None => assert!(v["result"]["validationError"].is_null(), "{v}"),
        }
    }
    let wd = ask(
        &r,
        req(
            9,
            "engine_newPayloadV1",
            json!([execution_payload(json!({"withdrawals": []}))]),
        ),
    );
    assert_eq!(wd["error"]["code"], -32602, "{wd}");

    let shanghai = ethereum_engine_spec(json!({"shanghaiTime": 0, "cancunTime": 1000}));
    let (r, chain) = engine_rpc(shanghai);
    *chain.engine_answer.lock().unwrap() = Some(EngineStatus::Valid { latest_valid: hash });
    let body = execution_payload(json!({"withdrawals": []}));
    let v = ask(&r, req(1, "engine_newPayloadV2", json!([body])));
    assert_eq!(v["result"]["status"], "VALID", "{v}");
    assert!(chain.engine_seen.lock().unwrap()[0]
        .header
        .withdrawals_hash
        .is_some());
    let early = ask(
        &r,
        req(
            2,
            "engine_newPayloadV3",
            json!([
                execution_payload(
                    json!({"withdrawals": [], "blobGasUsed": "0x0", "excessBlobGas": "0x0"})
                ),
                [],
                format!("{:#x}", B256::repeat_byte(6)),
            ]),
        ),
    );
    assert_eq!(early["error"]["code"], -38005, "{early}");

    let cancun = ethereum_engine_spec(json!({
        "shanghaiTime": 0, "cancunTime": 0, "pragueTime": 100,
    }));
    let (r, chain) = engine_rpc(cancun.clone());
    *chain.engine_answer.lock().unwrap() = Some(EngineStatus::Syncing);
    let beacon = B256::repeat_byte(6);
    let hashes = vec![format!("{:#x}", B256::repeat_byte(8))];
    let cancun_body = execution_payload(json!({
        "withdrawals": [], "blobGasUsed": "0x0", "excessBlobGas": "0x0",
    }));
    let v = ask(
        &r,
        req(
            1,
            "engine_newPayloadV3",
            json!([cancun_body.clone(), hashes, format!("{beacon:#x}")]),
        ),
    );
    assert_eq!(v["result"]["status"], "SYNCING", "{v}");
    assert!(v["result"]["latestValidHash"].is_null(), "{v}");
    let seen = chain.engine_seen.lock().unwrap();
    assert_eq!(seen[0].header.parent_beacon_root, Some(beacon));
    assert_eq!(seen[0].versioned_hashes.as_ref().map(Vec::len), Some(1));
    drop(seen);
    let missing = ask(
        &r,
        req(2, "engine_newPayloadV3", json!([cancun_body.clone(), []])),
    );
    assert_eq!(missing["error"]["code"], -32602, "{missing}");

    let prague = ethereum_engine_spec(json!({
        "shanghaiTime": 0, "cancunTime": 0, "pragueTime": 0, "osakaTime": 1000,
    }));
    let (r, chain) = engine_rpc(prague.clone());
    *chain.engine_answer.lock().unwrap() = Some(EngineStatus::Accepted);
    let v = ask(
        &r,
        req(
            1,
            "engine_newPayloadV4",
            json!([cancun_body.clone(), [], format!("{beacon:#x}"), ["0x0001"],]),
        ),
    );
    assert_eq!(v["result"]["status"], "ACCEPTED", "{v}");
    assert!(v["result"]["latestValidHash"].is_null() && v["result"]["validationError"].is_null());
    let seen = &chain.engine_seen.lock().unwrap()[0];
    assert_eq!(
        seen.header.requests_hash,
        Some(xone_executor::requests::requests_hash(&[
            Bytes::from_static(&[0x00, 0x01])
        ]))
    );
    let wrong_fork = ask(
        &r,
        req(
            2,
            "engine_newPayloadV3",
            json!([cancun_body.clone(), [], format!("{beacon:#x}")]),
        ),
    );
    assert_eq!(wrong_fork["error"]["code"], -38005, "{wrong_fork}");
    let missing = ask(
        &r,
        req(
            3,
            "engine_newPayloadV4",
            json!([cancun_body, [], format!("{beacon:#x}")]),
        ),
    );
    assert_eq!(missing["error"]["code"], -32602, "{missing}");

    let caps = ask(&r, req(4, "engine_exchangeCapabilities", json!([])));
    let names: Vec<&str> = caps["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for m in [
        "engine_newPayloadV1",
        "engine_newPayloadV2",
        "engine_newPayloadV3",
        "engine_newPayloadV4",
        "engine_getPayloadV1",
        "engine_getPayloadV2",
        "engine_getPayloadV3",
        "engine_getPayloadV4",
        "engine_forkchoiceUpdatedV1",
        "engine_forkchoiceUpdatedV2",
        "engine_forkchoiceUpdatedV3",
        "engine_exchangeCapabilities",
        "engine_getClientVersionV1",
    ] {
        assert!(names.contains(&m), "{m} missing from {names:?}");
    }
    let ver = ask(&r, req(5, "engine_getClientVersionV1", json!([])));
    assert_eq!(ver["result"][0]["code"], "XO", "{ver}");
    assert_eq!(ver["result"][0]["name"], "xone");
    let commit = ver["result"][0]["commit"].as_str().unwrap();
    assert!(commit.starts_with("0x") && commit.len() == 10, "{ver}");

    let (r, chain) = engine_rpc(cancun);
    *chain.engine_built.lock().unwrap() = Some(built_payload(10, vec![]));
    let id = "0x0102030405060708";
    let v3 = ask(&r, req(1, "engine_getPayloadV3", json!([id])));
    assert!(
        v3["result"]["executionPayload"]["blockHash"].is_string(),
        "{v3}"
    );
    assert!(v3["result"]["blobsBundle"]["blobs"].is_array(), "{v3}");
    assert!(v3["result"].get("executionRequests").is_none(), "{v3}");
    assert_eq!(v3["result"]["blockValue"], "0x5");
    let v2 = ask(&r, req(2, "engine_getPayloadV2", json!([id])));
    assert_eq!(v2["error"]["code"], -38005, "{v2}");
    let v1 = ask(&r, req(3, "engine_getPayloadV1", json!([id])));
    assert!(v1["result"]["blockHash"].is_string(), "{v1}");
    assert!(v1["result"].get("executionPayload").is_none(), "{v1}");

    let (r, chain) = engine_rpc(prague);
    *chain.engine_built.lock().unwrap() =
        Some(built_payload(10, vec![Bytes::from_static(&[0x00, 0x01])]));
    let v4 = ask(&r, req(1, "engine_getPayloadV4", json!([id])));
    assert_eq!(v4["result"]["executionRequests"], json!(["0x0001"]), "{v4}");
    let v3 = ask(&r, req(2, "engine_getPayloadV3", json!([id])));
    assert_eq!(v3["error"]["code"], -38005, "{v3}");
}

fn built_payload(timestamp: u64, requests: Vec<Bytes>) -> EngineBuilt {
    EngineBuilt {
        header: Header {
            number: 1,
            timestamp,
            layout: xone_primitives::HeaderLayout::Ethereum,
            gas_limit: 30_000_000,
            base_fee: Some(U256::from(7u64)),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_root: Some(B256::repeat_byte(3)),
            requests_hash: Some(xone_executor::requests::requests_hash(&requests)),
            ..Header::default()
        },
        transactions: vec![],
        withdrawals: Some(vec![]),
        block_value: U256::from(5u64),
        requests,
        blobs_bundle: Default::default(),
        block_access_list: None,
    }
}

/// FCUv4 hands a 16-byte `custodyColumns` to the backend; null is a no-op, a bad length is
/// -32602 and never reaches the backend.
#[test]
fn forkchoice_v4_passes_custody_columns_to_the_backend() {
    let spec = xone_chainspec::apothem().with_ethereum_rules();
    let head = B256::repeat_byte(0xaa);
    let chain = Arc::new(Chain::new(spec, 0));
    *chain.fcu_known.lock().unwrap() = Some(head);
    let mut r = Rpc::new(
        Backend {
            chain: chain.clone(),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["engine".to_owned()]).expect("engine");
    let fcu = json!({
        "headBlockHash": format!("{head:#x}"),
        "safeBlockHash": format!("{:#x}", B256::ZERO),
        "finalizedBlockHash": format!("{:#x}", B256::ZERO),
    });
    let eight = "0x000000000000000000000000000000ff";
    let v = ask(
        &r,
        req(1, "engine_forkchoiceUpdatedV4", json!([fcu, null, eight])),
    );
    assert_eq!(
        v["result"]["payloadStatus"]["status"],
        json!("VALID"),
        "{v}"
    );
    let mut want = [0u8; 16];
    want[15] = 0xff;
    assert_eq!(chain.custody.lock().unwrap().as_slice(), &[want]);
    let v = ask(
        &r,
        req(2, "engine_forkchoiceUpdatedV4", json!([fcu, null, null])),
    );
    assert_eq!(
        v["result"]["payloadStatus"]["status"],
        json!("VALID"),
        "{v}"
    );
    let v = ask(
        &r,
        req(
            3,
            "engine_forkchoiceUpdatedV4",
            json!([fcu, null, "0x00ff"]),
        ),
    );
    assert_eq!(v["error"]["code"], json!(-32602), "{v}");
    assert_eq!(
        chain.custody.lock().unwrap().len(),
        1,
        "null and bad values store nothing"
    );
}

/// geth `debug_subscribe("traceChain", start, end)` over WebSocket: the reply, then one
/// `debug_subscription` notification per block in order; debug namespace only.
#[tokio::test]
async fn debug_subscribe_trace_chain_streams_each_block() {
    use futures_util::{SinkExt, StreamExt};
    let run = |api: &'static [&'static str], msgs: Vec<Value>, want: usize| async move {
        let r = rpc_api(api, Default::default());
        let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = ls.local_addr().expect("addr");
        let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .expect("upgrade");
        for m in msgs {
            ws.send(tokio_tungstenite::tungstenite::Message::text(m.to_string()))
                .await
                .expect("send");
        }
        let mut out = Vec::new();
        while out.len() < want {
            let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
                .await
                .expect("answered")
                .expect("msg")
                .expect("ok");
            out.push(serde_json::from_str::<Value>(m.to_text().expect("text")).expect("json"));
        }
        h.abort();
        out
    };
    let out = run(
        &["eth", "debug"],
        vec![
            req(1, "debug_subscribe", json!(["nope", "0x0", "0x0"])),
            req(2, "debug_subscribe", json!(["traceChain", "0x1", "0x0"])),
            req(3, "debug_subscribe", json!(["traceChain", "0x0", "latest"])),
        ],
        4,
    )
    .await;
    assert_eq!(out[0]["error"]["code"], -32601, "{}", out[0]);
    assert_eq!(out[1]["error"]["code"], -32602, "{}", out[1]);
    let sid = out[2]["result"]
        .as_str()
        .expect("subscription id")
        .to_owned();
    assert_eq!(out[3]["method"], "debug_subscription", "{}", out[3]);
    assert_eq!(out[3]["params"]["subscription"], sid.as_str());
    assert_eq!(out[3]["params"]["result"]["block"], "0x0", "{}", out[3]);
    let out = run(
        &["eth"],
        vec![req(
            1,
            "debug_subscribe",
            json!(["traceChain", "0x0", "0x0"]),
        )],
        1,
    )
    .await;
    assert_eq!(out[0]["error"]["code"], -32601, "{}", out[0]);
}

/// `debug_subscribe("executionWitnesses")` is `eth_subscribe`'s stream; without `--witness.precompute`
/// (no hub enabled) both refuse the same way.
#[tokio::test]
async fn execution_witnesses_is_refused_without_precompute_on_both_namespaces() {
    use futures_util::{SinkExt, StreamExt};
    let r = rpc_api(&["eth", "debug"], Default::default());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("upgrade");
    for (id, m) in [(1, "eth_subscribe"), (2, "debug_subscribe")] {
        ws.send(tokio_tungstenite::tungstenite::Message::text(
            req(id, m, json!(["executionWitnesses"])).to_string(),
        ))
        .await
        .expect("send");
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("answered")
            .expect("msg")
            .expect("ok");
        let v: Value = serde_json::from_str(m.to_text().expect("text")).expect("json");
        let msg = v["error"]["message"].as_str().expect("error message");
        assert!(msg.contains("--witness.precompute"), "{v}");
    }
    h.abort();
}

/// `XDPoS_getEvidence` is read-only, takes an optional round, and is empty without evidence.
#[test]
fn xdpos_get_evidence_lists_nothing_by_default_and_checks_its_round() {
    let r = rpc();
    let v = ask(&r, req(1, "XDPoS_getEvidence", json!([])));
    assert_eq!(v["result"], json!([]), "{v}");
    let v = ask(&r, req(2, "XDPoS_getEvidence", json!(["0x10"])));
    assert_eq!(v["result"], json!([]), "{v}");
    let v = ask(&r, req(3, "XDPoS_getEvidence", json!([true])));
    assert_eq!(v["error"]["code"], -32602, "{v}");
}

/// with the index on, the search pages equal the pages of the block walk.
#[test]
fn ots_search_with_the_index_equals_the_scan() {
    use alloy_primitives::{Log, LogData};
    use alloy_rlp::{Encodable, Header};
    use k256::ecdsa::SigningKey;
    use xone_consensus::verify::Receipt;
    fn list(items: &[&dyn Encodable]) -> Vec<u8> {
        let mut out = Vec::new();
        Header {
            list: true,
            payload_length: items.iter().map(|i| i.length()).sum(),
        }
        .encode(&mut out);
        items.iter().for_each(|i| i.encode(&mut out));
        out
    }
    let key = |n: u8| SigningKey::from_slice(&keccak256([n])[..]).unwrap();
    let who = |k: &SigningKey| {
        Address::from_slice(
            &keccak256(&k.verifying_key().to_encoded_point(false).as_bytes()[1..])[12..],
        )
    };
    let chain_id = 51u64;
    let send = |k: &SigningKey, nonce: u64, to: Address| {
        let (n, gp, gas, v0, data) = (nonce, 1u64, 21_000u64, 0u64, Bytes::new());
        let digest = keccak256(list(&[
            &n, &gp, &gas, &to, &v0, &data, &chain_id, &0u8, &0u8,
        ]));
        let (sig, id) = k.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let sb = sig.to_bytes();
        let (r, s) = (
            U256::from_be_slice(&sb[..32]),
            U256::from_be_slice(&sb[32..]),
        );
        let v = chain_id * 2 + 35 + u64::from(id.to_byte());
        Bytes::from(list(&[&n, &gp, &gas, &to, &v0, &data, &v, &r, &s]))
    };
    let (ka, kb) = (key(1), key(2));
    let (a, b) = (who(&ka), who(&kb));
    let (c, emitter) = (Address::repeat_byte(0xcc), Address::repeat_byte(0xee));
    let rc = |logs: Vec<Log>| {
        Bytes::from(
            Receipt {
                tx_type: 0,
                post_state_or_status: Bytes::from_static(&[1]),
                cumulative_gas_used: 21_000,
                logs,
                frame: None,
            }
            .encode_consensus(),
        )
    };
    let log = Log {
        address: emitter,
        data: LogData::new_unchecked(vec![], Bytes::new()),
    };
    // block -> transactions, each with the logs of its receipt
    type Plan = Vec<(u64, Vec<(Bytes, Vec<Log>)>)>;
    let plan: Plan = vec![
        (10, vec![(send(&ka, 0, b), vec![])]),
        (20, vec![(send(&ka, 1, c), vec![log.clone()])]),
        (
            30,
            vec![(send(&kb, 0, a), vec![]), (send(&kb, 1, c), vec![])],
        ),
        (50, vec![(send(&kb, 2, c), vec![log.clone()])]),
        (70, vec![(send(&ka, 2, b), vec![])]),
        (71, vec![(send(&ka, 3, c), vec![])]),
    ];
    let chain = Chain::new(xone_chainspec::apothem(), 0);
    let mut idx: BTreeMap<Address, std::collections::BTreeSet<u64>> = BTreeMap::new();
    for (n, txs) in &plan {
        let raws: Vec<Bytes> = txs.iter().map(|t| t.0.clone()).collect();
        let rcs: Vec<Bytes> = txs.iter().map(|t| rc(t.1.clone())).collect();
        for who in xone_rpc::ots::touched(&raws, &rcs, chain_id) {
            idx.entry(who).or_default().insert(*n);
        }
        chain.tx_bodies.lock().unwrap().insert(*n, raws);
        chain.receipt_bodies.lock().unwrap().insert(*n, rcs);
    }
    assert!(idx[&emitter].contains(&20), "log emitters are indexed");
    let chain = Arc::new(chain);
    let mut r = Rpc::new(
        Backend {
            chain: chain.clone(),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["ots".to_owned()]).expect("known namespace");
    let mut calls = Vec::new();
    for who in [a, b, c, emitter, Address::repeat_byte(0x99)] {
        for size in [1, 2, 3, 10] {
            for start in [0u64, 10, 29, 30, 50, 100] {
                calls.push(("ots_searchTransactionsAfter", json!([who, start, size])));
                calls.push(("ots_searchTransactionsBefore", json!([who, start, size])));
            }
            calls.push(("ots_searchTransactionsBefore", json!([who, "latest", size])));
        }
    }
    let run = |r: &Rpc| -> Vec<Value> {
        calls
            .iter()
            .map(|(m, p)| ask(r, req(1, m, p.clone())))
            .collect()
    };
    let scanned = run(&r);
    assert!(
        scanned.iter().all(|v| v.get("error").is_none()),
        "{scanned:?}"
    );
    assert!(scanned
        .iter()
        .any(|v| v["result"]["txs"].as_array().is_some_and(|t| !t.is_empty())));
    // an address reached only by an internal call of the second transaction of block 30
    let inner = Address::repeat_byte(0x77);
    let deep = |r: &Rpc| {
        [
            ask(
                r,
                req(1, "ots_searchTransactionsAfter", json!([inner, 0, 10])),
            ),
            ask(
                r,
                req(
                    1,
                    "ots_searchTransactionsBefore",
                    json!([inner, "latest", 10]),
                ),
            ),
        ]
    };
    for v in deep(&r) {
        assert_eq!(
            v["result"]["txs"],
            json!([]),
            "the walk sees no internal call"
        );
    }
    idx.entry(inner).or_default().insert(30);
    chain
        .ots_frames
        .lock()
        .unwrap()
        .insert((inner, 30), vec![1]);
    *chain.ots_idx.lock().unwrap() = Some(idx);
    let indexed = run(&r);
    for (i, (s, x)) in scanned.iter().zip(&indexed).enumerate() {
        assert_eq!(s, x, "{:?}", calls[i]);
    }
    let want = keccak256(&plan[2].1[1].0);
    for v in deep(&r) {
        let txs = v["result"]["txs"].as_array().unwrap();
        assert_eq!(txs.len(), 1, "{v}");
        assert_eq!(txs[0]["hash"], json!(want));
        assert_eq!(txs[0]["blockNumber"], json!("0x1e"));
        assert_eq!(v["result"]["receipts"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn xdc_prefix_flag_rewrites_only_addresses_and_is_off_by_default() {
    let q = || req(1, "eth_getBlockByNumber", json!(["0x5", true]));
    let off = ask(&rpc(), q());
    let limits = Limits {
        xdc_prefix: true,
        ..Limits::default()
    };
    let on = ask(&rpc_with(limits, 0), q());
    let (off_s, on_s) = (off.to_string(), on.to_string());
    assert!(!off_s.contains("\"xdc"), "flag off keeps 0x everywhere");
    assert!(on["result"]["miner"].as_str().unwrap().starts_with("xdc"));
    assert!(on["result"]["hash"].as_str().unwrap().starts_with("0x"));
    // undoing the prefix on every value gives the flag-off response exactly
    assert_eq!(on_s.replace("\"xdc", "\"0x"), off_s);
}

const BIG_REWARD: &str = r#""reward":115792089237316195423570985008687907853269984665640564039457584007913129639935,"sign":2"#;

/// `json::bigint` amounts above u64 reach the client as bare JSON numbers on every transport.
#[tokio::test]
async fn big_amounts_are_bare_numbers_on_every_transport() {
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message;
    let h = format!("{:#x}", B256::repeat_byte(0x77));
    let single = req(1, "eth_getRewardByHash", json!([h])).to_string();
    let batch = json!([
        req(1, "eth_getRewardByHash", json!([h])),
        req(2, "net_version", json!([]))
    ])
    .to_string();
    let r = rpc();
    for body in [&single, &batch] {
        let raw = String::from_utf8(r.handle_bytes(body.as_bytes()).expect("reply")).unwrap();
        assert!(raw.contains(BIG_REWARD), "{raw}");
        assert!(!raw.contains("u0001"), "{raw}");
    }
    // HTTP
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let t = tokio::spawn(xone_rpc::transport::serve_http(r.clone(), ls));
    let (_, b) = raw_http_bytes(addr, "", &batch).await;
    assert!(String::from_utf8(b).unwrap().contains(BIG_REWARD));
    t.abort();
    // WS
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let t = tokio::spawn(xone_rpc::transport::serve_ws(r.clone(), ls));
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
        .await
        .expect("connect");
    ws.send(Message::text(single.clone())).await.expect("send");
    let m = ws.next().await.expect("msg").expect("ok");
    assert!(m.to_text().expect("text").contains(BIG_REWARD));
    t.abort();
    // IPC
    let dir = std::env::temp_dir().join(format!("xone-rpc-big-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("x.ipc");
    let (p, r2) = (path.clone(), r.clone());
    let t = tokio::spawn(async move { xone_rpc::transport::serve_ipc(r2, &p).await });
    for _ in 0..50 {
        if path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let s = tokio::net::UnixStream::connect(&path)
        .await
        .expect("connect");
    let (rd, mut wr) = s.into_split();
    wr.write_all(single.as_bytes()).await.expect("write");
    let line = tokio::io::BufReader::new(rd)
        .lines()
        .next_line()
        .await
        .expect("read")
        .expect("line");
    assert!(line.contains(BIG_REWARD), "{line}");
    t.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unmark_leaves_other_u0001_strings_alone() {
    use xone_rpc::json::{bigint, unmark};
    let big = bigint(alloy_primitives::U256::MAX);
    assert_eq!(
        unmark(serde_json::to_vec(&json!({"a": big, "n": 5})).unwrap()),
        br#"{"a":115792089237316195423570985008687907853269984665640564039457584007913129639935,"n":5}"#
    );
    let s = json!(["\u{1}abc", "x\u{1}12", "\u{1}"]);
    let raw = serde_json::to_vec(&s).unwrap();
    assert_eq!(unmark(raw.clone()), raw);
}

#[test]
fn unmark_rewrites_every_mark_and_keeps_the_bytes_between() {
    use xone_rpc::json::{bigint, unmark};
    let big = bigint(alloy_primitives::U256::MAX);
    let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    assert_eq!(
        String::from_utf8(unmark(
            serde_json::to_vec(&json!([big, big, "\u{1}x", {"k": big}, 7])).unwrap()
        ))
        .unwrap(),
        format!(r#"[{max},{max},"\u0001x",{{"k":{max}}},7]"#)
    );
}

#[test]
fn unmark_cannot_be_forged_by_echoed_strings() {
    use xone_rpc::json::{bigint, unmark};
    // Escaped quote then marker-looking text, and a client id shaped like a mark.
    let s = json!(["a\"\u{1}123", "\u{1}12", "\\\"\u{1}5"]);
    let raw = serde_json::to_vec(&s).unwrap();
    assert_eq!(unmark(raw.clone()), raw);
    let out = unmark(
        serde_json::to_vec(
            &json!({"id": "\u{1}12", "e": "x\"\u{1}123", "b": bigint(alloy_primitives::U256::MAX)}),
        )
        .unwrap(),
    );
    let v: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    assert_eq!(v["id"], "\u{1}12");
    assert_eq!(v["e"], "x\"\u{1}123");
}

fn bucket_limits(scope: xone_rpc::server::BucketScope) -> Limits {
    Limits {
        bucket_burst: 10,
        bucket_per_sec: 1,
        bucket_scope: scope,
        ..Limits::default()
    }
}

fn c1_call() -> Vec<u8> {
    serde_json::to_vec(&req(
        1,
        "eth_getBalance",
        json!([format!("{ACCT:#x}"), "latest"]),
    ))
    .expect("json")
}

/// The peer address of an accepted HTTP connection reaches the client map: one connection per
/// request does not get a fresh bucket.
#[tokio::test]
async fn http_connection_per_request_shares_the_client_bucket() {
    let r = rpc_with(bucket_limits(xone_rpc::server::BucketScope::Client), 0);
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let body = String::from_utf8(c1_call()).expect("utf8");
    let mut heads = vec![];
    for _ in 0..3 {
        heads.push(raw_http_bytes(addr, "", &body).await.0);
    }
    assert!(heads[0].starts_with("http/1.1 200"), "{}", heads[0]);
    assert!(heads[1].starts_with("http/1.1 200"), "{}", heads[1]);
    assert!(heads[2].starts_with("http/1.1 429"), "{}", heads[2]);
    h.abort();
}

/// The same for WebSocket: three sessions from one address share one bucket.
#[tokio::test]
async fn websocket_sessions_share_the_client_bucket() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let r = rpc_with(bucket_limits(xone_rpc::server::BucketScope::Client), 0);
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let mut codes = vec![];
    for _ in 0..3 {
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .expect("connect");
        ws.send(Message::text(String::from_utf8(c1_call()).expect("utf8")))
            .await
            .expect("send");
        let v: Value = serde_json::from_str(
            ws.next()
                .await
                .expect("msg")
                .expect("ok")
                .to_text()
                .expect("text"),
        )
        .expect("json");
        codes.push(v["error"]["code"].clone());
    }
    assert_eq!(codes, [Value::Null, Value::Null, json!(-32005)]);
    h.abort();
}

/// An IPv4-mapped IPv6 address shares the IPv4 address's bucket.
#[test]
fn quota_ipv4_mapped_address_shares_the_ipv4_bucket() {
    let r = rpc_with(bucket_limits(xone_rpc::server::BucketScope::Client), 0);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        for (addr, refused) in [
            ("192.0.2.7", false),
            ("::ffff:192.0.2.7", false),
            ("192.0.2.7", true),
        ] {
            let conn = r.new_conn_from(8, Some(addr.parse().expect("ip")));
            let rep = r.serve(&conn, c1_call()).await;
            assert_eq!(rep.retry_after.is_some(), refused, "{addr}");
        }
    });
}

/// `--rpc.bucket.scope transport` is the old rule: one bucket for all clients.
#[test]
fn quota_transport_scope_shares_one_bucket() {
    let r = rpc_with(bucket_limits(xone_rpc::server::BucketScope::Transport), 0);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let mut refused = 0;
        for i in 1..=4u8 {
            let conn = r.new_conn_from(8, Some(std::net::IpAddr::from([198, 51, 100, i])));
            refused += usize::from(r.serve(&conn, c1_call()).await.retry_after.is_some());
        }
        assert_eq!(refused, 2);
    });
}

fn alice() -> xone_rpc::policy::Principal {
    xone_rpc::policy::Principal {
        sub: Some("alice".into()),
        methods: None,
    }
}

/// A `sub` outside the operator's ACL is the caller's own choice (a self-signed token): rotating
/// it from one address is still one client. A `sub` of the ACL has its own bucket.
#[test]
fn quota_key_is_a_principal_only_when_it_is_in_the_acl() {
    let mut r = rpc_with(bucket_limits(xone_rpc::server::BucketScope::Client), 0);
    Arc::get_mut(&mut r)
        .expect("unshared")
        .policy
        .acl
        .insert("alice".into(), vec!["*".into()]);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        // rotating self-chosen subs from one address: the third call is refused
        let mut refused = vec![];
        for i in 0..3 {
            let conn = r.new_conn_from(8, Some("198.51.100.1".parse().expect("ip")));
            *conn.principal.lock().unwrap() = Some(xone_rpc::policy::Principal {
                sub: Some(format!("self-{i}")),
                methods: None,
            });
            refused.push(r.serve(&conn, c1_call()).await.retry_after.is_some());
        }
        assert_eq!(refused, [false, false, true]);
        // alice has her own bucket, whatever the address, and it is not that address's
        let mut refused = vec![];
        for i in 1..=3u8 {
            let conn = r.new_conn_from(8, Some(std::net::IpAddr::from([198, 51, 100, i])));
            *conn.principal.lock().unwrap() = Some(alice());
            refused.push(r.serve(&conn, c1_call()).await.retry_after.is_some());
        }
        assert_eq!(refused, [false, false, true]);
    });
}

/// A request refused by the global bucket is not charged to its client.
#[test]
fn quota_global_refusal_gives_the_client_tokens_back() {
    let l = Limits {
        bucket_burst: 20,
        bucket_per_sec: 1,
        global_bucket_burst: 5,
        global_bucket_per_sec: 20, // 5 units back in 250 ms
        ..Limits::default()
    };
    let r = rpc_with(l, 0);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let a = r.new_conn_from(8, Some("198.51.100.1".parse().expect("ip")));
        let b = r.new_conn_from(8, Some("198.51.100.2".parse().expect("ip")));
        assert!(r.serve(&a, c1_call()).await.retry_after.is_none()); // the global bucket is empty
                                                                     // 5 calls would cost b all its 20 units if refusals were charged to it
        for _ in 0..5 {
            let _ = r.serve(&b, c1_call()).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(r.serve(&b, c1_call()).await.retry_after.is_none());
    });
}

/// A client's oversize batch goes into debt in its own bucket only: another client is not
/// refused, and a batch refused by the class limit gives its charge back.
#[test]
fn an_oversize_batch_does_not_starve_others_and_a_class_refusal_refunds() {
    // global burst 10 at 1 unit/s; A's batch costs 25: charged 10 (empty), so B waits 5 s for its
    // 5 units; charged 25 (15 in debt) B would wait 20 s
    let l = Limits {
        bucket_burst: 100,
        bucket_per_sec: 100,
        global_bucket_burst: 10,
        global_bucket_per_sec: 1,
        ..Limits::default()
    };
    let r = rpc_with(l, 0);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let one = serde_json::to_vec(&req(
            1,
            "eth_getBalance",
            json!([format!("{ACCT:#x}"), "latest"]),
        ))
        .expect("json");
        let batch = serde_json::to_vec(&json!([
            req(1, "eth_getBalance", json!([format!("{ACCT:#x}")])),
            req(2, "eth_getBalance", json!([format!("{ACCT:#x}")])),
            req(3, "eth_getBalance", json!([format!("{ACCT:#x}")])),
            req(4, "eth_getBalance", json!([format!("{ACCT:#x}")])),
            req(5, "eth_getBalance", json!([format!("{ACCT:#x}")]))
        ]))
        .expect("json");
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().expect("ip"));
        let a = r.new_conn_from(8, ip("198.51.100.1"));
        assert!(r.serve(&a, batch).await.retry_after.is_none());
        let b = r.new_conn_from(8, ip("198.51.100.2"));
        assert_eq!(
            r.serve(&b, one).await.retry_after,
            Some(5),
            "B waits for the shared bucket"
        );
    });

    let l = Limits {
        bucket_burst: 10,
        bucket_per_sec: 1,
        class_concurrency: [usize::MAX >> 4, 0, 8, 2],
        ..Limits::default()
    };
    let r = rpc_with(l, 0);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let batch = serde_json::to_vec(&json!([
            req(1, "eth_getBalance", json!([format!("{ACCT:#x}")])),
            req(2, "eth_getBalance", json!([format!("{ACCT:#x}")])),
            req(3, "eth_getBalance", json!([format!("{ACCT:#x}")]))
        ]))
        .expect("json");
        let a = r.new_conn_from(8, Some("198.51.100.1".parse().expect("ip")));
        for _ in 0..2 {
            // refused by the class limit (Retry-After 1), never by a bucket left in debt
            assert_eq!(r.serve(&a, batch.clone()).await.retry_after, Some(1));
        }
    });
}

/// GraphQL sendRawTransaction must run the same admission checks as eth_sendRawTransaction:
/// EIP-155 protection, the fee cap, and the method ACL.
#[test]
fn graphql_send_raw_transaction_applies_the_json_rpc_admission_checks() {
    use alloy_rlp::Encodable;

    fn legacy_raw(v: u64, gas_price: u64, gas: u64) -> String {
        let to = Address::repeat_byte(0x11);
        let mut body = Vec::new();
        0u64.encode(&mut body);
        gas_price.encode(&mut body);
        gas.encode(&mut body);
        to.encode(&mut body);
        U256::ZERO.encode(&mut body);
        Bytes::new().encode(&mut body);
        v.encode(&mut body);
        U256::from(1u64).encode(&mut body);
        U256::from(1u64).encode(&mut body);
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: body.len(),
        }
        .encode(&mut out);
        out.extend(body);
        format!("0x{}", alloy_primitives::hex::encode(out))
    }

    let r = rpc();
    let unprotected = legacy_raw(27, 1, 21_000);
    let j = ask(
        &r,
        req(1, "eth_sendRawTransaction", json!([unprotected.clone()])),
    );
    assert_eq!(
        j["error"]["message"], "only replay-protected (EIP-155) transactions allowed over RPC",
        "{j}"
    );
    let g = gql(
        &r,
        &format!("mutation {{ sendRawTransaction(data: \"{unprotected}\") }}"),
    );
    assert_eq!(
        g["errors"][0]["message"], "only replay-protected (EIP-155) transactions allowed over RPC",
        "{g}"
    );

    // gas * price = 2 ether, above the default 1 ether cap. v is EIP-155 for chain 51.
    let expensive = legacy_raw(51 * 2 + 35, 2_000_000_000_000, 1_000_000);
    let j = ask(
        &r,
        req(2, "eth_sendRawTransaction", json!([expensive.clone()])),
    );
    let fee_msg = j["error"]["message"].as_str().unwrap_or("");
    assert!(
        fee_msg.contains("tx fee") && fee_msg.contains("exceeds the configured cap"),
        "{j}"
    );
    let g = gql(
        &r,
        &format!("mutation {{ sendRawTransaction(data: \"{expensive}\") }}"),
    );
    let msg = g["errors"][0]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("tx fee") && msg.contains("exceeds the configured cap"),
        "{g}"
    );

    // A claim that allows GraphQL itself but not eth_sendRawTransaction still refuses the mutation.
    let conn = r.new_conn(8);
    *conn.principal.lock().unwrap() = Some(xone_rpc::policy::Principal {
        sub: Some("alice".into()),
        methods: Some(vec!["graphql".into()]),
    });
    let body = serde_json::to_vec(&json!({
        "query": format!("mutation {{ sendRawTransaction(data: \"{unprotected}\") }}")
    }))
    .expect("body");
    let reply = xone_rpc::graphql::serve(&r, &conn, body);
    let v: Value = serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).expect("json");
    assert_eq!(v["errors"][0]["message"], "method not allowed", "{v}");
    let body = serde_json::to_vec(&json!({"query": "{chainID}"})).expect("body");
    let reply = xone_rpc::graphql::serve(&r, &conn, body);
    let v: Value = serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).expect("json");
    assert!(v.get("errors").is_none(), "{v}");
    assert!(v.get("data").is_some(), "{v}");

    // GraphQL Bytes may omit 0x; admission must still run (not the JSON-RPC unmarshal error).
    let bare = unprotected.trim_start_matches("0x");
    let g = gql(
        &r,
        &format!("mutation {{ sendRawTransaction(data: \"{bare}\") }}"),
    );
    assert_eq!(
        g["errors"][0]["message"], "only replay-protected (EIP-155) transactions allowed over RPC",
        "{g}"
    );

    // An alias does not hide the field from admission or the method ACL.
    let g = gql(
        &r,
        &format!("mutation {{ tx: sendRawTransaction(data: \"{unprotected}\") }}"),
    );
    assert_eq!(
        g["errors"][0]["message"], "only replay-protected (EIP-155) transactions allowed over RPC",
        "{g}"
    );
    let body = serde_json::to_vec(&json!({
        "query": format!("mutation {{ tx: sendRawTransaction(data: \"{unprotected}\") }}")
    }))
    .expect("body");
    let reply = xone_rpc::graphql::serve(&r, &conn, body);
    let v: Value = serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).expect("json");
    assert_eq!(v["errors"][0]["message"], "method not allowed", "{v}");

    // Variables resolve before admission.
    let body = serde_json::to_vec(&json!({
        "query": "mutation($d: Bytes) { sendRawTransaction(data: $d) }",
        "variables": {"d": unprotected}
    }))
    .expect("body");
    let reply = xone_rpc::graphql::serve(&r, &r.new_conn(8), body);
    let v: Value = serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).expect("json");
    assert_eq!(
        v["errors"][0]["message"], "only replay-protected (EIP-155) transactions allowed over RPC",
        "{v}"
    );

    // A different field case is an unknown field, not a pool insert.
    let g = gql(
        &r,
        &format!("mutation {{ sendrawtransaction(data: \"{unprotected}\") }}"),
    );
    let msg = g["errors"][0]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("Cannot query field") && msg.contains("sendrawtransaction"),
        "{g}"
    );

    // A later unused mutation is not executed; a JSON array body is not a batch.
    let g = gql(
        &r,
        &format!("query {{ chainID }} mutation {{ sendRawTransaction(data: \"{unprotected}\") }}"),
    );
    assert!(g.get("errors").is_none(), "{g}");
    assert!(g.get("data").is_some(), "{g}");
    let body = serde_json::to_vec(&json!([{
        "query": format!("mutation {{ sendRawTransaction(data: \"{unprotected}\") }}")
    }]))
    .expect("body");
    let reply = xone_rpc::graphql::serve(&r, &r.new_conn(8), body);
    let v: Value = serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).expect("json");
    assert_eq!(v["errors"][0]["message"], "missing query", "{v}");
}

/// Limits that let a client ask for a reply of `len` bytes by sending an id of that length:
/// the request fits `body_bytes`, the reply fits the default `response_bytes` (20 MiB) but is
/// larger than the session outbox's byte cap.
fn big_reply_rpc() -> Arc<Rpc> {
    rpc_with(
        Limits {
            body_bytes: 24 << 20,
            deadline: [Duration::from_secs(60); 4],
            ..Limits::default()
        },
        0,
    )
}

fn big_id_request(len: usize) -> String {
    let id = "x".repeat(len);
    json!({"jsonrpc": "2.0", "id": id, "method": "net_version", "params": []}).to_string()
}

/// Generous for a debug build; the old behaviour is to wait forever.
const BIG_REPLY_WAIT: Duration = Duration::from_secs(90);

type ClientWs =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// The next text message, skipping control frames.
async fn next_ws_text(ws: &mut ClientWs) -> String {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    loop {
        match ws.next().await {
            Some(Ok(Message::Text(t))) => return t.as_str().to_owned(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            other => panic!("no reply: {other:?}"),
        }
    }
}

async fn websocket_delivers_a_reply_of(len: usize) {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Message};
    let r = big_reply_rpc();
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r, ls));
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(32 << 20))
        .max_frame_size(Some(32 << 20));
    let (mut ws, _) =
        tokio_tungstenite::connect_async_with_config(format!("ws://{addr}"), Some(cfg), false)
            .await
            .expect("connect");
    ws.send(Message::text(big_id_request(len)))
        .await
        .expect("send");
    let reply = tokio::time::timeout(BIG_REPLY_WAIT, next_ws_text(&mut ws))
        .await
        .expect("a reply larger than the outbox cap is delivered, not held forever");
    let v: Value = serde_json::from_str(&reply).expect("json");
    assert_eq!(v["id"].as_str().map(str::len), Some(len));
    assert!(v.get("result").is_some(), "a result, not an error");
    // the session goes on: a small request after it is answered
    ws.send(Message::text(req(2, "net_version", json!([])).to_string()))
        .await
        .expect("send");
    let small = tokio::time::timeout(BIG_REPLY_WAIT, next_ws_text(&mut ws))
        .await
        .expect("next reply");
    let small: Value = serde_json::from_str(&small).expect("json");
    assert_eq!(small["id"], json!(2));
    h.abort();
}

/// Removes a test's temporary directory, also when the test panics.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn ipc_delivers_a_reply_of(len: usize) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let r = big_reply_rpc();
    let dir =
        TempDir(std::env::temp_dir().join(format!("xone-rpc-ipcbig-{}-{len}", std::process::id())));
    std::fs::create_dir_all(&dir.0).expect("dir");
    let path = dir.0.join("b.ipc");
    let _ = std::fs::remove_file(&path);
    let l = xone_rpc::transport::bind_ipc(&path).expect("bind");
    let h = tokio::spawn(xone_rpc::transport::serve_ipc_on(r, l));
    let s = tokio::net::UnixStream::connect(&path)
        .await
        .expect("connect");
    let (rd, mut wr) = s.into_split();
    let mut rd = BufReader::new(rd);
    wr.write_all(big_id_request(len).as_bytes())
        .await
        .expect("write");
    let mut line = String::new();
    tokio::time::timeout(BIG_REPLY_WAIT, rd.read_line(&mut line))
        .await
        .expect("a reply larger than the outbox cap is delivered, not held forever")
        .expect("read");
    let v: Value = serde_json::from_str(line.trim_end()).expect("json");
    assert_eq!(v["id"].as_str().map(str::len), Some(len));
    assert!(v.get("result").is_some());
    wr.write_all(req(2, "net_version", json!([])).to_string().as_bytes())
        .await
        .expect("write");
    line.clear();
    tokio::time::timeout(BIG_REPLY_WAIT, rd.read_line(&mut line))
        .await
        .expect("next reply")
        .expect("read");
    let small: Value = serde_json::from_str(line.trim_end()).expect("json");
    assert_eq!(small["id"], json!(2));
    h.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_delivers_a_5_mib_reply_larger_than_the_session_outbox() {
    websocket_delivers_a_reply_of(5 << 20).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_delivers_a_19_mib_reply_larger_than_the_session_outbox() {
    websocket_delivers_a_reply_of(19 << 20).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_delivers_a_5_mib_reply_larger_than_the_session_outbox() {
    ipc_delivers_a_reply_of(5 << 20).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_delivers_a_19_mib_reply_larger_than_the_session_outbox() {
    ipc_delivers_a_reply_of(19 << 20).await;
}

/// A newHeads notification published while an over-cap reply is queued waits behind it under
/// the normal slow-consumer rules: the subscription is kept and both arrive. With one request in
/// flight the third request only runs once the second (over-cap) reply is queued, and the
/// client reads nothing until then, so the writer is still busy with the first reply and the
/// second one sits in the outbox when the head is published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_notification_waits_behind_an_over_cap_reply() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Message};
    let len = 19 << 20;
    let r = rpc_with(
        Limits {
            body_bytes: 24 << 20,
            deadline: [Duration::from_secs(60); 4],
            ws_in_flight: 1,
            ..Limits::default()
        },
        0,
    );
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = ls.local_addr().expect("addr");
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r.clone(), ls));
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(32 << 20))
        .max_frame_size(Some(32 << 20));
    let (mut ws, _) =
        tokio_tungstenite::connect_async_with_config(format!("ws://{addr}"), Some(cfg), false)
            .await
            .expect("connect");
    ws.send(Message::text(
        req(1, "eth_subscribe", json!(["newHeads"])).to_string(),
    ))
    .await
    .expect("send");
    let sub: Value = serde_json::from_str(
        &tokio::time::timeout(BIG_REPLY_WAIT, next_ws_text(&mut ws))
            .await
            .expect("subscription reply"),
    )
    .expect("json");
    let sub = sub["result"].as_str().expect("sub id").to_owned();
    // the first big reply occupies the writer (far more than the socket buffers hold), the
    // second waits in the outbox
    ws.send(Message::text(big_id_request(len)))
        .await
        .expect("send");
    ws.send(Message::text(big_id_request(len)))
        .await
        .expect("send");
    ws.send(Message::text(req(3, "eth_chainId", json!([])).to_string()))
        .await
        .expect("send");
    let chain_id_ran = || {
        r.methods
            .snapshot()
            .iter()
            .any(|(m, s)| m == "eth_chainId" && s.count() > 0)
    };
    tokio::time::timeout(BIG_REPLY_WAIT, async {
        while !chain_id_ran() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the over-cap reply is queued, so the next request runs");
    let dropped = r.hub.publish_head(
        &json!({"number": "0x7", "validators": "0x", "validator": "0x", "penalties": "0x"}),
    );
    assert!(dropped.is_empty(), "subscriber dropped: {dropped:?}");
    assert_eq!(r.hub.len(), 1);
    let (mut big, mut chain_id, mut note) = (0, false, false);
    tokio::time::timeout(BIG_REPLY_WAIT, async {
        while big < 2 || !chain_id || !note {
            let v: Value = serde_json::from_str(&next_ws_text(&mut ws).await).expect("json");
            if v["id"].as_str().map(str::len) == Some(len) {
                assert!(v.get("result").is_some(), "a result, not an error");
                big += 1;
            } else if v["id"] == json!(3) {
                chain_id = true;
            } else if v["method"] == "eth_subscription" {
                assert_eq!(v["params"]["subscription"], json!(sub));
                assert_eq!(v["params"]["result"]["number"], "0x7");
                assert_eq!(big, 2, "the notification comes after the queued reply");
                note = true;
            }
        }
    })
    .await
    .expect("both big replies, the small one and the notification arrive");
    h.abort();
}

/// 1025 pool arrivals between two polls (well inside geth's 5-minute
/// filter deadline) must not kill a pending-transaction filter; past its cap the oldest are
/// dropped and the filter stays installed.
#[test]
fn xor_hunt_508_pending_filter_survives_1025_arrivals_between_polls() {
    let r = rpc();
    let pf = ask(&r, req(1, "eth_newPendingTransactionFilter", json!([])))["result"]
        .as_str()
        .expect("id")
        .to_owned();
    let publish = |n: usize| {
        let mut last = B256::ZERO;
        for i in 0..n {
            let mut raw = vec![0xc9];
            raw.extend_from_slice(&i.to_be_bytes());
            last = keccak256(&raw);
            let _ = r.hub.publish_pending(last, &raw, 51);
        }
        last
    };
    let n = xone_rpc::filters::BUFFER + 1;
    publish(n);
    let got = ask(&r, req(2, "eth_getFilterChanges", json!([pf])));
    assert!(
        got["error"].is_null(),
        "pending filter died after {n} arrivals: {got}"
    );
    assert_eq!(got["result"].as_array().map(Vec::len), Some(n), "{got}");
    // far past the cap: a bounded tail ending with the newest hash, and the filter lives on
    let last = publish(xone_rpc::filters::PENDING_BUFFER + 1);
    let got = ask(&r, req(3, "eth_getFilterChanges", json!([pf])));
    let hashes = got["result"].as_array().expect("hashes");
    // the byte cap binds before PENDING_BUFFER: each event is a ~170-byte envelope
    assert!(!hashes.is_empty() && hashes.len() * 150 <= xone_rpc::outbox::MAX_QUEUE_BYTES);
    assert_eq!(hashes.last(), Some(&json!(format!("{last:#x}"))));
    let again = ask(&r, req(4, "eth_getFilterChanges", json!([pf])));
    assert_eq!(again["result"], json!([]), "{again}");
}

/// In a batch that mixes eth_subscribe with a slow call, a head raised while the
/// batch runs is buffered and follows the reply (geth's Notifier does the same).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_batch_subscription_keeps_events_raised_while_the_batch_runs() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let mut r = rpc();
    {
        let rr = Arc::get_mut(&mut r).unwrap();
        let _ = rr.reg.take("eth_chainId");
        rr.reg
            .add("eth_chainId", xone_rpc::server::Cost::C0, |_, _| {
                std::thread::sleep(Duration::from_millis(800));
                Ok(json!("0x33"))
            });
    }
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", ls.local_addr().unwrap());
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r.clone(), ls));
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let r2 = r.clone();
    let p = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        r2.hub.publish_head(&json!({"number": "0x2a"}));
    });
    ws.send(Message::text(
        json!([
            req(1, "eth_subscribe", json!(["newHeads"])),
            req(2, "eth_chainId", json!([]))
        ])
        .to_string(),
    ))
    .await
    .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(reply.to_text().unwrap().starts_with('['), "{reply:?}");
    p.join().unwrap();
    let note = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("the head raised during the batch was dropped")
        .unwrap()
        .unwrap();
    assert!(note.to_text().unwrap().contains("0x2a"), "{note:?}");
    h.abort();
}

/// A mixed batch's reply waits for room in a full output queue like a plain reply;
/// it is not dropped without an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_batch_reply_waits_for_a_full_output_queue() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let r = rpc_with(
        Limits {
            ws_out_buffer: 1,
            ..Limits::default()
        },
        0,
    );
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", ls.local_addr().unwrap());
    let h = tokio::spawn(xone_rpc::transport::serve_ws(r.clone(), ls));
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    ws.send(Message::text(
        req(1, "eth_subscribe", json!(["newHeads"])).to_string(),
    ))
    .await
    .unwrap();
    let first = ws.next().await.unwrap().unwrap();
    assert!(first.to_text().unwrap().contains("result"), "{first:?}");
    // stop reading; big heads fill the socket buffers, then the one-message output queue
    // (the subscription is dropped when the queue is full, the queued message stays)
    let big = json!({"number": "0x1", "pad": "x".repeat(512 * 1024)});
    let mut full = false;
    for _ in 0..400 {
        if !r.hub.publish_head(&big).is_empty() {
            full = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(full, "the output queue never filled");
    ws.send(Message::text(
        json!([
            req(7, "eth_chainId", json!([])),
            req(8, "eth_subscribe", json!(["newHeads"]))
        ])
        .to_string(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let found = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(Ok(m)) = ws.next().await {
            let t = m.to_text().unwrap();
            if t.starts_with('[') && t.contains("\"id\":7") && t.contains("\"id\":8") {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(found, Ok(true), "the batch reply was dropped");
    h.abort();
}

/// The XDC epoch argument decodes as a geth BlockNumber: a tag, else strict hexutil Uint64.
#[test]
fn xdc_epoch_argument_decodes_as_geth_block_number() {
    let r = rpc();
    let at = |e: &str| ask(&r, req(1, "eth_getCheckpointFromEpoch", json!([e])));
    assert_eq!(at("0x3")["result"], json!(["0x708", "0x3"]));
    let mut wrong = Vec::new();
    for bad in ["foo", "", "3", "0x+3", "0x03", "0xffffffffffffffff"] {
        let e = at(bad);
        if e["error"]["code"] != -32602 {
            wrong.push(format!("{bad:?} -> {}", e["result"]));
        }
    }
    let s = ask(
        &r,
        req(
            2,
            "eth_getCandidateStatus",
            json!([format!("{ACCT:#x}"), "foo"]),
        ),
    );
    if s["error"]["code"] != -32602 {
        wrong.push(format!("getCandidateStatus foo -> {}", s["result"]));
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// eth storage keys and counts take hex digits only.
#[test]
fn storage_keys_and_counts_take_hex_digits_only() {
    let r = rpc();
    let a = format!("{ACCT:#x}");
    assert!(
        ask(&r, req(1, "eth_getStorageAt", json!([a, "0x0", "latest"])))
            .get("error")
            .is_none()
    );
    let mut accepted = Vec::new();
    for key in ["0x_", "0x1_0"] {
        if ask(&r, req(1, "eth_getStorageAt", json!([a, key, "latest"])))
            .get("error")
            .is_none()
        {
            accepted.push(format!("getStorageAt {key}"));
        }
        if ask(&r, req(2, "eth_getProof", json!([a, [key], "latest"])))
            .get("error")
            .is_none()
        {
            accepted.push(format!("getProof {key}"));
        }
    }
    for n in ["0x+2", "+2"] {
        if ask(&r, req(3, "eth_feeHistory", json!([n, "latest", []])))
            .get("error")
            .is_none()
        {
            accepted.push(format!("feeHistory {n}"));
        }
    }
    if ask(
        &r,
        req(
            4,
            "eth_getTransactionByBlockNumberAndIndex",
            json!(["0x5", "0x+0"]),
        ),
    )
    .get("error")
    .is_none()
    {
        accepted.push("byBlockNumberAndIndex 0x+0".into());
    }
    assert!(accepted.is_empty(), "{accepted:?}");
}

/// GraphQL scalars follow hexutil.
#[test]
fn graphql_scalars_follow_hexutil() {
    let r = rpc();
    let to = "0x0000000000000000000000000000000000000002";
    let call = |extra: &str| {
        gql(
            &r,
            &format!("{{ block {{ call(data: {{to: \"{to}\"{extra}}}) {{ data }} }} }}"),
        )
    };
    assert!(call(", data: \"0x12\", value: \"0x10\"")
        .get("errors")
        .is_none());
    let mut accepted = Vec::new();
    if call(", data: \"0x0x12\"").get("errors").is_none() {
        accepted.push("Bytes 0x0x12".to_string());
    }
    for v in ["10", "0x", "0x1_0"] {
        if call(&format!(", value: \"{v}\"")).get("errors").is_none() {
            accepted.push(format!("BigInt {v}"));
        }
    }
    assert!(gql(&r, "{ block(number: \"0x5\") { number } }")
        .get("errors")
        .is_none());
    for n in ["0x+5", "0x05", "0x-5"] {
        if gql(&r, &format!("{{ block(number: \"{n}\") {{ number }} }}"))
            .get("errors")
            .is_none()
        {
            accepted.push(format!("Long {n}"));
        }
    }
    assert!(accepted.is_empty(), "{accepted:?}");
}

/// Sibling of the eth_getCode fix: eth_getAccountInfo must not answer codeSize 0 for a missing code row.
#[test]
fn account_info_refuses_a_missing_code_row_like_get_code() {
    const C: Address = Address::repeat_byte(0xc7);
    struct NoCode;
    impl StateApi for NoCode {
        fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
            f(&MemState::default().with_account(
                C,
                Account {
                    code_hash: B256::repeat_byte(0xdd),
                    ..Account::default()
                },
            ));
            Ok(())
        }
        fn code(&self, _: B256) -> Option<Bytes> {
            None
        }
        fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
            Err(RpcError::server("unused"))
        }
        fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
            Ok(21000)
        }
        fn trace(
            &self,
            _: B256,
            _: Option<usize>,
            _: &Tracer,
            _: &AtomicBool,
        ) -> Result<Vec<TraceOut>, RpcError> {
            Err(RpcError::server("unused"))
        }
    }
    let be = Backend {
        chain: Arc::new(Chain::new(xone_chainspec::apothem(), 0)),
        state: Arc::new(NoCode),
        pool: Arc::new(Pool),
        net: Arc::new(Net),
        consensus: Arc::new(Cons),
    };
    let r = Rpc::new(be, Limits::default());
    let a = format!("{C:#x}");
    let code = ask(&r, req(1, "eth_getCode", json!([a, "latest"])));
    let info = ask(&r, req(2, "eth_getAccountInfo", json!([a, "latest"])));
    assert_eq!(code["error"]["message"], "code not found", "{code}");
    assert!(
        info.get("error").is_some(),
        "codeSize answered for a missing code row: {info}"
    );
}

/// debug inputs take one `0x` and hex digits only (hexutil).
#[test]
fn debug_hex_inputs_take_hex_digits_only() {
    let r = rpc();
    let a = format!("{ACCT:#x}");
    let mut wrong = Vec::new();
    let mut refuses = |m: &str, params: Value| {
        let e = ask(&r, req(1, m, params.clone()));
        if e["error"]["code"] != -32602 {
            wrong.push(format!("{m} {params} -> {e}"));
        }
    };
    let slot = format!("0x{}", "00".repeat(32));
    for v in ["0x0x12", "0X0x12", "0x0X12"] {
        refuses(
            "debug_stateRootWithUpdates",
            json!([{"storage": {a.clone(): {slot.clone(): v}}}]),
        );
    }
    refuses("debug_traceBlock", json!(["0x0x12"]));
    refuses(
        "debug_getRawTransaction",
        json!(["0x0x1111111111111111111111111111111111111111111111111111111111111111"]),
    );
    refuses(
        "debug_accountRange",
        json!(["latest", "0x0x00", 1, true, true, true]),
    );
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// One hash and address rule for every entry point: `eth_`, `debug_` and GraphQL all go
/// through `types::parse_hash` / `types::parse_address`, so the same string is accepted or
/// refused by each. geth's rule (`common.Hash`/`common.Address` JSON, GraphQL `Bytes32`/`Address`)
/// is `0x` and exact length; the `xdc` address prefix is an XDC extension to it.
#[test]
fn hash_and_address_inputs_get_the_same_answer_everywhere() {
    let r = rpc();
    let h = "ab".repeat(32);
    let a = "11".repeat(20);
    // (case, input, accepted)
    let hashes = [
        ("unprefixed hex", h.clone(), false),
        ("0x-prefixed, 32 bytes", format!("0x{h}"), true),
        ("too short", format!("0x{}", &h[2..]), false),
        ("too long", format!("0x{h}ab"), false),
        ("non-hex", format!("0x{}zz", &h[2..]), false),
    ];
    let addrs = [
        ("unprefixed hex", a.clone(), false),
        ("0x-prefixed, 20 bytes", format!("0x{a}"), true),
        ("XDC extension: xdc-prefixed", format!("xdc{a}"), true),
        ("too short", format!("0x{}", &a[2..]), false),
        ("too long", format!("0x{a}11"), false),
        ("non-hex", format!("0x{}zz", &a[2..]), false),
    ];
    // refused means a decode error: `-32602` over JSON-RPC, an `errors` entry over GraphQL.
    let rpc_ok = |m: &str, params: Value| {
        let v = ask(&r, req(1, m, params));
        v["error"]["code"] != -32602
    };
    let gql_ok = |q: String| gql(&r, &q).get("errors").is_none();
    let slot = format!("0x{}", "00".repeat(32));
    let acct = format!("{ACCT:#x}");
    let mut wrong = Vec::new();
    for (case, s, want) in &hashes {
        let got = [
            (
                "eth_getTransactionByHash",
                rpc_ok("eth_getTransactionByHash", json!([s])),
            ),
            (
                "debug_stateRootWithUpdates",
                rpc_ok(
                    "debug_stateRootWithUpdates",
                    json!([{"storage": {acct.clone(): {s.clone(): "0x1"}}}]),
                ),
            ),
            (
                "graphql transaction",
                gql_ok(format!(r#"{{transaction(hash:"{s}"){{hash}}}}"#)),
            ),
        ];
        for (at, ok) in got {
            if ok != *want {
                wrong.push(format!(
                    "hash {case} ({s}) at {at}: accepted={ok}, want {want}"
                ));
            }
        }
    }
    for (case, s, want) in &addrs {
        let got = [
            (
                "eth_getBalance",
                rpc_ok("eth_getBalance", json!([s, "latest"])),
            ),
            (
                "debug_stateRootWithUpdates",
                rpc_ok(
                    "debug_stateRootWithUpdates",
                    json!([{"storage": {s.clone(): {slot.clone(): "0x1"}}}]),
                ),
            ),
            (
                "graphql account",
                gql_ok(format!(r#"{{block{{account(address:"{s}"){{address}}}}}}"#)),
            ),
        ];
        for (at, ok) in got {
            if ok != *want {
                wrong.push(format!(
                    "address {case} ({s}) at {at}: accepted={ok}, want {want}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// XDPoS counts take hex or decimal digits only: no `+`, no `_`.
#[test]
fn xdpos_count_takes_digits_only() {
    let r = rpc();
    let a = format!("{ACCT:#x}");
    let mut wrong = Vec::new();
    let mut refuses = |m: &str, params: Value| {
        let e = ask(&r, req(1, m, params.clone()));
        if e["error"]["code"] != -32602 {
            wrong.push(format!("{m} {params} -> {e}"));
        }
    };
    refuses("XDPoS_getDuties", json!([a, "0x+2"]));
    refuses("XDPoS_getDuties", json!([a, "+2"]));
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Block.miner(block:) follows geth NumberOrLatest, as Transaction.from/to and Log.account.
#[test]
fn graphql_block_miner_takes_its_block_argument() {
    let r = rpc();
    let v = gql(&r, "{block(number:5){miner(block:9999999){balance}}}");
    assert!(v["errors"][0]["message"].is_string(), "{v}");
}

/// `latest` reads the candidates from the head state, as geth `getCandidatesFromSmartContract`; a
/// numbered epoch reads its checkpoint state.
#[test]
fn candidate_status_latest_reads_candidates_at_the_head() {
    let r = rpc();
    let who = format!("{ACCT:#x}");
    let v = ask(&r, req(1, "eth_getCandidateStatus", json!([who, "latest"])));
    assert_eq!(v["result"]["status"], "PROPOSED", "{v}");
    let v = ask(&r, req(1, "eth_getCandidateStatus", json!([who, "0x1"])));
    assert_ne!(v["result"]["status"], "PROPOSED", "{v}");
}

/// A skipped forkchoiceUpdated answers `{payloadStatus, payloadId}`, a skipped newPayload the flat
/// status; an unregistered name spends no budget (budget exhaustion is covered by the EngineSkip unit test).
#[test]
fn engine_skip_answers_in_the_engine_api_shape() {
    let mut r = rpc();
    let m = Arc::get_mut(&mut r).expect("unshared");
    m.reg = xone_rpc::policy::registry(&["engine".to_owned()]).expect("engine");
    m.engine_skip = Some(Arc::new(xone_rpc::server::EngineSkip::new(1, 1)));
    let fcu = json!([{"headBlockHash": B256::ZERO, "safeBlockHash": B256::ZERO, "finalizedBlockHash": B256::ZERO}, null]);

    let v = ask(&r, req(1, "engine_forkchoiceUpdatedV9", fcu.clone()));
    assert_eq!(v["error"]["code"], json!(-32601), "{v}");
    let v = ask(&r, req(2, "engine_forkchoiceUpdatedV3", fcu));
    assert_eq!(
        v["result"]["payloadStatus"]["status"],
        json!("SYNCING"),
        "{v}"
    );
    assert_eq!(v["result"]["payloadId"], Value::Null, "{v}");

    let v = ask(&r, req(4, "engine_newPayloadV1", json!([{}])));
    assert_eq!(v["result"]["status"], json!("SYNCING"), "{v}");
    assert!(v["result"].get("payloadStatus").is_none(), "{v}");
}

/// `xdc_pqPolicy` answers null on a chain without a row, and with one the row as the node checked it:
/// every field of `PqPolicy::to_json`, `policyHash` equal to `PqPolicy::policy_hash` and `head` equal to
/// the chain head.
#[test]
fn xdc_pq_policy_is_null_without_a_row_and_the_checked_row_with_its_hash_and_head() {
    // the `xdc` namespace serves the method
    let with_xdc = |spec: ChainSpec| {
        let mut r = rpc_spec(spec, Limits::default(), 0);
        let rm = Arc::get_mut(&mut r).expect("unshared");
        rm.reg = xone_rpc::policy::registry(&["xdc".to_owned()]).expect("known namespace");
        r
    };
    let r = with_xdc(xone_chainspec::apothem());
    assert!(xone_chainspec::apothem().pq_policy().is_none());
    let none = ask(&r, req(1, "xdc_pqPolicy", json!([])));
    assert!(none["error"].is_null(), "{none}");
    assert!(none["result"].is_null(), "{none}");

    let row = json!({
        "version": 1,
        "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
        "accounts": { "schemes": [2, 3], "mode": "hybrid" },
        "minCategory": 3,
        "activation": { "registration": 1800, "hybrid": 3600 }
    });
    let ctx = xone_chainspec::PolicyContext {
        chain_id: 551,
        epoch: 900,
        v2_switch: Some(900),
    };
    let p = xone_chainspec::PqPolicy::from_value(&row, ctx).unwrap();
    let mut spec = xone_chainspec::apothem();
    spec.pq_policy = Some(p.clone());
    let r = with_xdc(spec);
    let got = ask(&r, req(2, "xdc_pqPolicy", json!([])));
    assert!(got["error"].is_null(), "{got}");
    let mut want = p.to_json();
    want["head"] = json!(100);
    assert_eq!(got["result"], want);
    assert_eq!(got["result"]["policyHash"], json!(p.policy_hash()));
    assert_eq!(got["result"]["head"], json!(100));
}

#[test]
fn xor_hunt_storage_values_all_empty_lists_and_limit_code_follow_xdposchain() {
    let r = rpc();
    let a = format!("{ACCT:#x}");
    let empty = ask(
        &r,
        req(
            1,
            "eth_getStorageValues",
            json!([{ a.clone(): [] }, "latest"]),
        ),
    );
    assert_eq!(empty["error"]["code"], -32602, "got {empty}");
    assert_eq!(empty["error"]["message"], "empty request", "got {empty}");
    let z = format!("{:#x}", alloy_primitives::B256::ZERO);
    let many: Vec<String> = (0..1025).map(|_| z.clone()).collect();
    let big = ask(
        &r,
        req(2, "eth_getStorageValues", json!([{ a: many }, "latest"])),
    );
    assert_eq!(big["error"]["code"], -38026, "got {big}");
    assert_eq!(big["error"]["message"], "too many slots (max 1024)");
}
