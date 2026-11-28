//! `xone snapshot export`: a node writes an anchored snapshot of its own state at block `at`
//! (`spec/bootstrap/snapshot-format.md`). The manifest comes first, then the state, the codes, the
//! side data, the headers, the bodies and the receipts that [`pivot_plan`] says the first
//! post-pivot blocks need, then the trailer. Nothing is written for a pivot whose state does not
//! give the pivot header's state root.

use std::io::Write;

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_rlp::Encodable;
use xone_chainspec::ChainSpec;
use xone_state::{Account, Missing};

use super::{
    anchor::Anchor,
    format::{len64, Kind, Writer},
    manifest::{
        build_anchor, AccountRow, BodyRow, CodeRow, HashedAccountRow, HashedSlotRow, ProofError,
        ReceiptsRow, Side, SlotRow,
    },
    plan::pivot_plan,
    retention::{Class, Error as RetentionError},
};
use crate::store::Store;

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error(transparent)]
    Proof(#[from] ProofError),
    #[error(transparent)]
    Plan(#[from] RetentionError),
    #[error("block {0} is not canonical in this store")]
    NotCanonical(u64),
    /// The store does not hold the data the snapshot needs: it is itself a pruned datadir, or
    /// `at` is too far below its head.
    #[error("{class:?} of block {block} is not held by this datadir")]
    NotRetained { class: Class, block: u64 },
    #[error("state of block {at}: {source}")]
    State { at: u64, source: Missing },
    #[error("the state of block {at} gives root {got}, its header says {want}")]
    StateRoot { at: u64, want: B256, got: B256 },
    /// Kept so older callers still match; missing preimages now write hashed rows instead (#517).
    #[error(
        "no address is known for the key {0}: this datadir cannot write an address-keyed snapshot"
    )]
    Preimage(B256),
    #[error("the code {0} is referred to by the state and is not in the side data")]
    MissingCode(B256),
    #[error("the gap pool of block {0} is needed by the plan and is not in the side data")]
    MissingGap(u64),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub at: u64,
    /// Seconds since the epoch, and how long the manifest says it stays usable.
    pub now: u64,
    pub max_age: u64,
    /// Raw bytes of a chunk before it is closed.
    pub chunk_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported {
    pub at: u64,
    pub hash: B256,
    pub state_root: B256,
    pub accounts: u64,
    pub slots: u64,
    pub codes: u64,
    pub headers: u64,
    pub bodies: u64,
    pub bytes: u64,
}

fn rows<T: Encodable, W: Write>(
    w: &mut Writer<W>,
    kind: Kind,
    items: impl Iterator<Item = T>,
    budget: usize,
) -> std::io::Result<u64> {
    let (mut buf, mut len, mut n) = (Vec::new(), 0usize, 0u64);
    for it in items {
        len += it.length();
        buf.push(it);
        n += 1;
        if len >= budget {
            w.chunk(kind, &alloy_rlp::encode(&buf))?;
            (buf, len) = (Vec::new(), 0);
        }
    }
    if !buf.is_empty() {
        w.chunk(kind, &alloy_rlp::encode(&buf))?;
    }
    Ok(n)
}

/// What [`export`] reads (#2298). Every [`Store`] is one; a detached view of the store
/// (`StoreReader::detached_export`) is another, so a running node can export without holding the
/// chain lock.
pub trait Source {
    fn head(&self) -> (u64, B256);
    fn canonical_hash(&self, number: u64) -> Option<B256>;
    fn header(&self, hash: B256) -> Option<xone_primitives::Header>;
    /// The body and receipt encodings of a canonical block.
    fn body_receipts(&self, hash: B256) -> Option<(xone_consensus::verify::Body, Vec<Bytes>)>;
    fn state_root_of_block(&self, hash: B256) -> Result<B256, xone_state::Missing>;
    fn preimage(&self, hash: B256) -> Option<Bytes>;
    fn code(&self, hash: B256) -> Option<Bytes> {
        let _ = hash;
        None
    }
    fn walk_hashed_accounts(
        &self,
        hash: B256,
        on_account: &mut dyn FnMut(B256, Account),
    ) -> Result<(), xone_state::Missing>;
    fn walk_hashed_slots(
        &self,
        hash: B256,
        on_slot: &mut dyn FnMut(B256, B256, U256),
    ) -> Result<(), xone_state::Missing>;
}

impl<S: Store> Source for S {
    fn head(&self) -> (u64, B256) {
        Store::head(self)
    }
    fn canonical_hash(&self, number: u64) -> Option<B256> {
        Store::canonical_hash(self, number)
    }
    fn header(&self, hash: B256) -> Option<xone_primitives::Header> {
        Store::header(self, hash)
    }
    fn body_receipts(&self, hash: B256) -> Option<(xone_consensus::verify::Body, Vec<Bytes>)> {
        Store::record(self, hash).map(|r| (r.block.body, r.receipts))
    }
    fn state_root_of_block(&self, hash: B256) -> Result<B256, xone_state::Missing> {
        Store::state_root_of_block(self, hash)
    }
    fn preimage(&self, hash: B256) -> Option<Bytes> {
        Store::preimage(self, hash)
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        Store::code(self, hash)
    }
    fn walk_hashed_accounts(
        &self,
        hash: B256,
        on_account: &mut dyn FnMut(B256, Account),
    ) -> Result<(), xone_state::Missing> {
        Store::walk_hashed_accounts(self, hash, on_account)
    }
    fn walk_hashed_slots(
        &self,
        hash: B256,
        on_slot: &mut dyn FnMut(B256, B256, U256),
    ) -> Result<(), xone_state::Missing> {
        Store::walk_hashed_slots(self, hash, on_slot)
    }
}

pub fn export<S: Source + ?Sized, W: Write>(
    spec: &ChainSpec,
    store: &S,
    side: &Side,
    p: &Params,
    w: W,
) -> Result<Exported, ExportError> {
    let at = p.at;
    let hash_of = |n: u64| store.canonical_hash(n);
    let header = |n: u64| store.header(hash_of(n)?);
    let (head, _) = store.head();
    let anchor: Anchor = build_anchor(spec, &header, head, at, p.now, p.max_age)?;
    let plan = pivot_plan(spec, &anchor)?;
    let range = |c: Class| plan.of(c).next().map(|n| (n.first, n.last));
    let pivot = header(at).ok_or(ExportError::NotCanonical(at))?;
    let held = |class, block| ExportError::NotRetained { class, block };

    // state, checked against the pivot header before anything is written; no MemFlat (#517)
    let got = store
        .state_root_of_block(anchor.hash)
        .map_err(|source| ExportError::State { at, source })?;
    if got != pivot.state_root {
        return Err(ExportError::StateRoot {
            at,
            want: pivot.state_root,
            got,
        });
    }
    let pre = |h: B256, len: usize| {
        store
            .preimage(h)
            .filter(|p| p.len() == len)
            .map(|p| p.to_vec())
    };
    let mut hashed = false;
    store
        .walk_hashed_accounts(anchor.hash, &mut |h, _| {
            if pre(h, 20).is_none() {
                hashed = true;
            }
        })
        .map_err(|source| ExportError::State { at, source })?;
    if !hashed {
        store
            .walk_hashed_slots(anchor.hash, &mut |ha, hs, _| {
                if pre(ha, 20).is_none() || pre(hs, 32).is_none() {
                    hashed = true;
                }
            })
            .map_err(|source| ExportError::State { at, source })?;
    }
    let gaps: Vec<u64> = plan.of(Class::GapSnapshot).map(|n| n.first).collect();
    if let Some(g) = gaps.iter().find(|g| !side.gaps.contains_key(g)) {
        return Err(ExportError::MissingGap(*g));
    }
    // the window, read before the first byte is written
    let (h_first, _) = range(Class::Header).unwrap_or((at, at));
    let r_first = [Class::Body, Class::Receipt]
        .into_iter()
        .filter_map(range)
        .map(|r| r.0)
        .min()
        .unwrap_or(at)
        .min(at);
    let mut headers = Vec::new();
    for n in h_first..=at {
        headers.push(header(n).ok_or(held(Class::Header, n))?);
    }
    let mut bodies = Vec::new();
    let mut receipts = Vec::new();
    for n in r_first..=at {
        let (body, rcpts) = hash_of(n)
            .and_then(|h| store.body_receipts(h))
            .ok_or(held(Class::Body, n))?;
        bodies.push(BodyRow {
            number: n,
            txs: body.transactions,
            uncles: body.uncles,
            withdrawals: body.withdrawals,
        });
        receipts.push(ReceiptsRow {
            number: n,
            receipts: rcpts,
        });
    }

    let manifest = anchor.encode();
    let mut w = Writer::new(w)?;
    w.chunk(Kind::Manifest, &manifest)?;
    let mut codeset = std::collections::BTreeSet::new();
    let n_accounts = stream_accounts(
        &mut w,
        store,
        anchor.hash,
        hashed,
        p.chunk_bytes,
        at,
        &mut codeset,
    )?;
    let n_slots = stream_slots(&mut w, store, anchor.hash, hashed, p.chunk_bytes, at)?;
    let mut n_codes = 0u64;
    let mut code_buf = Vec::new();
    let mut code_len = 0usize;
    for h in codeset.into_iter().filter(|h| *h != KECCAK256_EMPTY) {
        let code = match side.codes.get(&h) {
            Some(c) => c.clone(),
            None => store.code(h).ok_or(ExportError::MissingCode(h))?,
        };
        let row = CodeRow { hash: h, code };
        code_len += row.length();
        code_buf.push(row);
        n_codes += 1;
        if code_len >= p.chunk_bytes {
            w.chunk(Kind::Codes, &alloy_rlp::encode(&code_buf))?;
            code_buf.clear();
            code_len = 0;
        }
    }
    if !code_buf.is_empty() {
        w.chunk(Kind::Codes, &alloy_rlp::encode(&code_buf))?;
    }
    w.chunk(Kind::Side, &alloy_rlp::encode(side.row(&gaps, r_first)))?;
    rows(&mut w, Kind::Headers, headers.iter(), p.chunk_bytes)?;
    rows(&mut w, Kind::Bodies, bodies.iter(), p.chunk_bytes)?;
    rows(&mut w, Kind::Receipts, receipts.iter(), p.chunk_bytes)?;
    let bytes = w.finish(keccak256(&manifest), h_first, r_first)?;
    Ok(Exported {
        at,
        hash: anchor.hash,
        state_root: anchor.state_root,
        accounts: n_accounts,
        slots: n_slots,
        codes: n_codes,
        headers: len64(headers.len()),
        bodies: len64(bodies.len()),
        bytes,
    })
}

fn preimage_of<S: Source + ?Sized>(store: &S, h: B256, len: usize) -> Option<Vec<u8>> {
    store
        .preimage(h)
        .filter(|p| p.len() == len)
        .map(|p| p.to_vec())
}

fn stream_accounts<S: Source + ?Sized, W: Write>(
    w: &mut Writer<W>,
    store: &S,
    hash: B256,
    hashed: bool,
    budget: usize,
    at: u64,
    codes: &mut std::collections::BTreeSet<B256>,
) -> Result<u64, ExportError> {
    let mut err: Option<ExportError> = None;
    if hashed {
        let mut buf: Vec<HashedAccountRow> = Vec::new();
        let mut len = 0usize;
        let mut n = 0u64;
        store
            .walk_hashed_accounts(hash, &mut |h, x: Account| {
                if err.is_some() {
                    return;
                }
                codes.insert(x.code_hash);
                let row = HashedAccountRow {
                    hash: h,
                    nonce: x.nonce,
                    balance: x.balance.clone(),
                    code_hash: x.code_hash,
                };
                len += row.length();
                buf.push(row);
                n += 1;
                if len >= budget {
                    if let Err(e) = w.chunk(Kind::HashedAccounts, &alloy_rlp::encode(&buf)) {
                        err = Some(e.into());
                    }
                    (buf, len) = (Vec::new(), 0);
                }
            })
            .map_err(|source| ExportError::State { at, source })?;
        if let Some(e) = err {
            return Err(e);
        }
        if !buf.is_empty() {
            w.chunk(Kind::HashedAccounts, &alloy_rlp::encode(&buf))?;
        }
        Ok(n)
    } else {
        let mut buf: Vec<AccountRow> = Vec::new();
        let mut len = 0usize;
        let mut n = 0u64;
        store
            .walk_hashed_accounts(hash, &mut |h, x: Account| {
                if err.is_some() {
                    return;
                }
                codes.insert(x.code_hash);
                let Some(raw) = preimage_of(store, h, 20) else {
                    err = Some(ExportError::Preimage(h));
                    return;
                };
                let row = AccountRow {
                    address: Address::from_slice(&raw),
                    nonce: x.nonce,
                    balance: x.balance.clone(),
                    code_hash: x.code_hash,
                };
                len += row.length();
                buf.push(row);
                n += 1;
                if len >= budget {
                    if let Err(e) = w.chunk(Kind::Accounts, &alloy_rlp::encode(&buf)) {
                        err = Some(e.into());
                    }
                    (buf, len) = (Vec::new(), 0);
                }
            })
            .map_err(|source| ExportError::State { at, source })?;
        if let Some(e) = err {
            return Err(e);
        }
        if !buf.is_empty() {
            w.chunk(Kind::Accounts, &alloy_rlp::encode(&buf))?;
        }
        Ok(n)
    }
}

fn stream_slots<S: Source + ?Sized, W: Write>(
    w: &mut Writer<W>,
    store: &S,
    hash: B256,
    hashed: bool,
    budget: usize,
    at: u64,
) -> Result<u64, ExportError> {
    let mut err: Option<ExportError> = None;
    if hashed {
        let mut buf: Vec<HashedSlotRow> = Vec::new();
        let mut len = 0usize;
        let mut n = 0u64;
        store
            .walk_hashed_slots(hash, &mut |ha, hs, v| {
                if err.is_some() {
                    return;
                }
                let row = HashedSlotRow {
                    account: ha,
                    slot: hs,
                    value: v,
                };
                len += row.length();
                buf.push(row);
                n += 1;
                if len >= budget {
                    if let Err(e) = w.chunk(Kind::HashedStorage, &alloy_rlp::encode(&buf)) {
                        err = Some(e.into());
                    }
                    (buf, len) = (Vec::new(), 0);
                }
            })
            .map_err(|source| ExportError::State { at, source })?;
        if let Some(e) = err {
            return Err(e);
        }
        if !buf.is_empty() {
            w.chunk(Kind::HashedStorage, &alloy_rlp::encode(&buf))?;
        }
        Ok(n)
    } else {
        let mut buf: Vec<SlotRow> = Vec::new();
        let mut len = 0usize;
        let mut n = 0u64;
        store
            .walk_hashed_slots(hash, &mut |ha, hs, v| {
                if err.is_some() {
                    return;
                }
                let (Some(a), Some(k)) = (preimage_of(store, ha, 20), preimage_of(store, hs, 32))
                else {
                    err = Some(ExportError::Preimage(ha));
                    return;
                };
                let row = SlotRow {
                    address: Address::from_slice(&a),
                    slot: B256::from_slice(&k),
                    value: v,
                };
                len += row.length();
                buf.push(row);
                n += 1;
                if len >= budget {
                    if let Err(e) = w.chunk(Kind::Storage, &alloy_rlp::encode(&buf)) {
                        err = Some(e.into());
                    }
                    (buf, len) = (Vec::new(), 0);
                }
            })
            .map_err(|source| ExportError::State { at, source })?;
        if let Some(e) = err {
            return Err(e);
        }
        if !buf.is_empty() {
            w.chunk(Kind::Storage, &alloy_rlp::encode(&buf))?;
        }
        Ok(n)
    }
}
