//! Block import: verify header, locate the parent, execute on the parent's state, verify body and
//! roots, then commit, adopt or store as a side block. Spec: `spec/chain/insert.md`.

use alloy_primitives::B256;
use xone_consensus::{
    v2::commit::{commit_blocks, Headers, Link},
    verify::{
        validate_ommers, Ancestor, BodyError, BodyVerifier, HeaderError, EMPTY_OMMERS,
        OMMER_ANCESTORS,
    },
};
use xone_primitives::Header;

use super::{
    fork_choice::{decide, Choice, Facts},
    reorg::{self, ReorgError},
    side_index::{self, SideError},
    Chain, ChainRead, HeaderCheck,
};
use crate::{
    executor::{BlockExecutor, ExecError},
    store::{Block, Record, Store, StoreError, Unwound},
};

/// What an accepted block did to the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Already canonical at or below the head, or a side block already stored and still not chosen.
    Known,
    /// The block extends the head.
    Extended,
    /// The block became the head on another branch.
    Adopted { dropped: usize, added: usize },
    /// Executed and stored; the head stays.
    Side,
    /// Parent state is not available: stored without state.
    Stateless,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum InsertError {
    /// geth `consensus.ErrUnknownAncestor`.
    #[error("unknown parent {parent} of block {number}")]
    UnknownParent { number: u64, parent: B256 },
    /// The block is at a required height with another hash: it is on another branch.
    #[error("{0}")]
    RequiredBlock(#[from] xone_chainspec::RequiredBlockMismatch),
    #[error("header: {0}")]
    Header(#[from] HeaderError),
    #[error("body: {0}")]
    Body(#[from] BodyError),
    #[error("execution: {0}")]
    Exec(#[from] ExecError),
    /// geth `ValidateState` gas check, `core/block_validator.go:206-214`.
    #[error("invalid gas used: header {header}, executed {executed}")]
    GasUsed { header: u64, executed: u64 },
    /// geth `ValidateState` state root check, `core/block_validator.go:256-259`.
    #[error("invalid state root: header {header}, executed {executed}")]
    StateRoot { header: B256, executed: B256 },
    /// geth `ValidateState`, `core/block_validator.go:238-252`.
    #[error("access list hash: header {header:?}, executed {executed:?}")]
    AccessListHash {
        header: Option<B256>,
        executed: Option<B256>,
    },
    /// EIP-7685: the requests the block produced hash to another value than the header's.
    #[error("requests hash: header {header:?}, executed {executed:?}")]
    RequestsHash {
        header: Option<B256>,
        executed: Option<B256>,
    },
    #[error("reorg: {0}")]
    Reorg(#[from] ReorgError),
    #[error("side branch: {0}")]
    Side(#[from] SideError),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    /// The block failed execution or its roots before; nothing ran again.
    #[error("block {number} ({hash}) is known invalid: {reason}")]
    KnownInvalid {
        number: u64,
        hash: B256,
        reason: String,
    },
    /// The parent is known invalid, so the block is too.
    #[error("block {number} descends from invalid block {ancestor}: {reason}")]
    InvalidAncestor {
        number: u64,
        ancestor: B256,
        reason: String,
    },
    /// A block of the branch to adopt has no stored execution.
    #[error("no stored execution for block {0}")]
    MissingRecord(B256),
}

struct Hdrs<'a, S>(&'a S);

impl<S: Store> Headers for Hdrs<'_, S> {
    fn link(&self, hash: B256) -> Option<Link> {
        let h = self.0.header(hash)?;
        let round = h.extra_fields_v2().ok()?.round;
        Some(Link {
            number: h.number,
            round,
            hash,
            parent: h.parent_hash,
        })
    }
}

impl<S: Store + Send + Sync + 'static, E: BlockExecutor, H: HeaderCheck> Chain<S, E, H> {
    /// Imports one block.
    ///
    /// Header verification, and every consensus read it makes, runs first and takes no import lock.
    /// The import lock then covers execution, body verification and the store writes. `now` is the
    /// caller's clock in seconds.
    pub fn insert(&self, block: Block, now: u64) -> Result<Outcome, InsertError> {
        self.known_invalid(&block)?;
        // geth `skipBlock`: a canonical block is known before its header is checked again, as the
        // check wants a parent at the tip (the producer's restart sends the stored head)
        let (number, hash) = (block.number(), block.hash());
        if number <= self.rd().head().0 && self.rd().canonical_hash(number) == Some(hash) {
            return Ok(Outcome::Known);
        }
        self.check_required(&block.header)?;
        let parent = self
            .reader()
            .header(block.parent())
            .ok_or(InsertError::UnknownParent {
                number: block.number(),
                parent: block.parent(),
            })?;
        if parent.number + 1 != block.number() {
            return Err(InsertError::UnknownParent {
                number: block.number(),
                parent: block.parent(),
            });
        }
        self.check
            .check(&self.reader(), &block.header, &parent, now)?;
        let _import = self.lock_import();
        let out = self.insert_locked(block)?;
        self.flush_pipeline()?;
        Ok(out)
    }

    /// Execute and store `block` without changing the canonical head (Engine API `newPayload`).
    /// The block stays available for a later [`Self::adopt_hash`].
    pub fn insert_without_set_head(&self, block: Block, now: u64) -> Result<Outcome, InsertError> {
        self.insert_payload(block, now, false)
    }

    /// [`Self::insert_without_set_head`] for a block whose header `tx_root` was computed from its own
    /// body (Engine API `newPayload`): the body check does not compute that root a second time.
    pub fn insert_engine_payload(&self, block: Block, now: u64) -> Result<Outcome, InsertError> {
        self.insert_payload(block, now, true)
    }

    fn insert_payload(
        &self,
        block: Block,
        now: u64,
        tx_root_derived: bool,
    ) -> Result<Outcome, InsertError> {
        self.known_invalid(&block)?;
        self.check_required(&block.header)?;
        if self.is_held(block.parent()) {
            // the child executes on its parent's stored side state
            let _import = self.lock_import();
            self.persist_held()?;
        }
        let parent = self
            .reader()
            .header(block.parent())
            .ok_or(InsertError::UnknownParent {
                number: block.number(),
                parent: block.parent(),
            })?;
        if parent.number + 1 != block.number() {
            return Err(InsertError::UnknownParent {
                number: block.number(),
                parent: block.parent(),
            });
        }
        self.check
            .check(&self.reader(), &block.header, &parent, now)?;
        let _import = self.lock_import();
        let out = self.insert_locked_keep_head(block, tx_root_derived)?;
        self.flush_pipeline()?;
        Ok(out)
    }

    /// Make a previously stored block (including a `newPayload` side block) the canonical head.
    pub fn adopt_hash(&self, hash: B256) -> Result<Outcome, InsertError> {
        let rec = self.record_any(hash).ok_or(InsertError::UnknownParent {
            number: 0,
            parent: hash,
        })?;
        let (head_number, head_hash) = self.rd().head();
        if head_hash == hash {
            return Ok(Outcome::Known);
        }
        if rec.block.number() <= head_number
            && self.rd().canonical_hash(rec.block.number()) == Some(hash)
        {
            // already canonical below the head: the Engine API may still point here.
            return Ok(Outcome::Known);
        }
        let _import = self.lock_import();
        // a held payload on the head commits from memory (its store write never happens);
        // any other forkchoice first writes the held payloads, as the reorg reads them from the store
        let out = if self.is_held(hash) && rec.block.parent() == head_hash {
            let rec = self.take_held(hash).unwrap_or(rec);
            self.settle(rec, false)?
        } else {
            self.persist_held()?;
            self.settle(rec, true)?
        };
        self.flush_pipeline()?;
        Ok(out)
    }

    /// Like [`Self::insert`], but leaves the block's commit in flight so the caller can
    /// execute the next block against it. The caller must [`Chain::flush_pipeline`].
    pub fn insert_open(&self, block: Block, now: u64) -> Result<Outcome, InsertError> {
        self.known_invalid(&block)?;
        self.check_required(&block.header)?;
        let parent = self
            .reader()
            .header(block.parent())
            .ok_or(InsertError::UnknownParent {
                number: block.number(),
                parent: block.parent(),
            })?;
        if parent.number + 1 != block.number() {
            return Err(InsertError::UnknownParent {
                number: block.number(),
                parent: block.parent(),
            });
        }
        self.check
            .check(&self.reader(), &block.header, &parent, now)?;
        let _import = self.lock_import();
        self.insert_locked(block)
    }

    /// Import a run of blocks, executing N+1 while N commits. The head of each
    /// block is published before the next hand-off (at most one commit in flight). A
    /// single [`Self::insert`] still waits for its own publication before returning.
    pub fn insert_run(&self, blocks: Vec<Block>, now: u64) -> Result<Vec<Outcome>, InsertError> {
        let mut out = Vec::with_capacity(blocks.len());
        for block in blocks {
            self.known_invalid(&block)?;
            self.check_required(&block.header)?;
            let parent =
                self.reader()
                    .header(block.parent())
                    .ok_or(InsertError::UnknownParent {
                        number: block.number(),
                        parent: block.parent(),
                    })?;
            if parent.number + 1 != block.number() {
                return Err(InsertError::UnknownParent {
                    number: block.number(),
                    parent: block.parent(),
                });
            }
            self.check
                .check(&self.reader(), &block.header, &parent, now)?;
            let _import = self.lock_import();
            out.push(self.insert_locked(block)?);
        }
        self.flush_pipeline()?;
        Ok(out)
    }

    /// Refuses a block recorded invalid, or the child of one (which is then recorded too).
    fn known_invalid(&self, block: &Block) -> Result<(), InsertError> {
        let (hash, number) = (block.hash(), block.number());
        let mut inv = self.invalid();
        if let Some((_, reason)) = inv.get(&hash) {
            return Err(InsertError::KnownInvalid {
                number,
                hash,
                reason,
            });
        }
        if let Some((_, reason)) = inv.get(&block.parent()) {
            let e = InsertError::InvalidAncestor {
                number,
                ancestor: block.parent(),
                reason,
            };
            inv.note(hash, number, e.to_string());
            return Err(e);
        }
        Ok(())
    }

    fn insert_locked(&self, block: Block) -> Result<Outcome, InsertError> {
        self.insert_locked_with(block, false, false)
    }

    fn insert_locked_keep_head(
        &self,
        block: Block,
        tx_root_derived: bool,
    ) -> Result<Outcome, InsertError> {
        self.insert_locked_with(block, true, tx_root_derived)
    }

    fn insert_locked_with(
        &self,
        block: Block,
        keep_head: bool,
        tx_root_derived: bool,
    ) -> Result<Outcome, InsertError> {
        match self.execute_locked(block, keep_head, tx_root_derived)? {
            Executed::Done(out) => Ok(out),
            Executed::Rec(rec) => {
                if keep_head {
                    // VALID from memory; the store write waits for the forkchoice
                    self.hold(*rec)?;
                    return Ok(Outcome::Side);
                }
                self.settle(*rec, false)
            }
        }
    }

    /// [`Self::insert_open`] up to the store writes: header check, execution and the checks of
    /// its result, which may run while the parent's commit is in flight. [`Self::commit_prepared`]
    /// hands the block to the commit after the caller has flushed the parent.
    pub fn prepare_open(&self, block: Block, now: u64) -> Result<Prepared, InsertError> {
        self.known_invalid(&block)?;
        self.check_required(&block.header)?;
        let parent =
            match self.inflight_block() {
                Some((h, _, _)) if h == block.parent() => None,
                _ => Some(self.reader().header(block.parent()).ok_or(
                    InsertError::UnknownParent {
                        number: block.number(),
                        parent: block.parent(),
                    },
                )?),
            };
        let parent = match parent {
            Some(p) => p,
            // the parent's header is in its record until its commit publishes it
            None => self
                .started_pipeline()
                .and_then(|p| p.inflight_header())
                .ok_or(InsertError::UnknownParent {
                    number: block.number(),
                    parent: block.parent(),
                })?,
        };
        if parent.number + 1 != block.number() {
            return Err(InsertError::UnknownParent {
                number: block.number(),
                parent: block.parent(),
            });
        }
        self.check
            .check(&self.reader(), &block.header, &parent, now)?;
        let _import = self.lock_import();
        Ok(Prepared(self.execute_locked(block, false, false)?))
    }

    /// Stores a block [`Self::prepare_open`] executed: its commit is left in flight.
    pub fn commit_prepared(&self, p: Prepared) -> Result<Outcome, InsertError> {
        match p.0 {
            Executed::Done(out) => Ok(out),
            Executed::Rec(rec) => {
                let _import = self.lock_import();
                self.settle(*rec, false)
            }
        }
    }

    /// geth `VerifyUncles`: from `parent` back, up to seven stored headers with the hashes of
    /// their ommers; the walk ends at the first header, or body with ommers, it cannot read.
    fn ommer_ancestors(&self, parent: B256) -> Vec<Ancestor> {
        let rd = self.rd();
        let mut out = Vec::with_capacity(OMMER_ANCESTORS);
        let mut hash = parent;
        while out.len() < OMMER_ANCESTORS {
            let Some(header) = rd.header(hash) else { break };
            let next = (header.number > 0).then_some(header.parent_hash);
            let (ommers, complete) = if header.uncle_hash == EMPTY_OMMERS {
                (vec![], true)
            } else {
                match rd.uncles(hash) {
                    Some(u) => (u.iter().map(Header::hash).collect(), true),
                    None => (vec![], false),
                }
            };
            out.push(Ancestor { header, ommers });
            match next.filter(|_| complete) {
                Some(p) => hash = p,
                None => break,
            }
        }
        out
    }

    /// Executes `block` and checks the result; a block already known, or one without a parent state,
    /// is settled here ([`Executed::Done`]).
    fn execute_locked(
        &self,
        block: Block,
        keep_head: bool,
        tx_root_derived: bool,
    ) -> Result<Executed, InsertError> {
        let (hash, number) = (block.hash(), block.number());
        if self.is_held(hash) {
            // the same payload again; an import that is not the Engine API needs it stored
            if keep_head {
                return Ok(Executed::Done(Outcome::Known));
            }
            self.persist_held()?;
        }
        let head_number = self.rd().head().0;
        let known = self.rd().record(hash);
        if let Some(rec) = known {
            // geth `skipBlock` + `writeKnownBlock` (`core/blockchain.go:2551-2569`, `:2236-2248`).
            if number <= head_number && self.rd().canonical_hash(number) == Some(hash) {
                return Ok(Executed::Done(Outcome::Known));
            }
            if keep_head {
                return Ok(Executed::Done(Outcome::Known));
            }
            return self.settle(rec, true).map(Executed::Done);
        }
        // geth `ValidateBody` runs before execution: a body that does not match its header is never
        // executed (`core/block_validator.go:52-190`).
        let verifier = BodyVerifier::new(&self.spec);
        verifier.verify_body_with(&block.header, &block.body, tx_root_derived)?;
        if self.spec.ethereum_rules && !block.body.uncles.is_empty() {
            // the ommer rules read the parent and six more ancestors with their ommers
            self.flush_pipeline()?;
            let ancestors = self.ommer_ancestors(block.header.parent_hash);
            validate_ommers(&self.spec, &block.header, &block.body.uncles, &ancestors)?;
        }
        // Executed on the parent's own post-state, never on the head's (xOneGo 5c7be429, e8c845bd).
        // (execution result, whether a state read failed while it ran)
        let mut used_overlay = false;
        let executed = {
            let parent = block.parent();
            // the block in flight has its header in its record until its commit publishes it
            let in_flight =
                self.overlap() && self.inflight_block().is_some_and(|(h, _, _)| h == parent);
            if !in_flight && self.rd().header(parent).is_none() {
                return Err(InsertError::UnknownParent { number, parent });
            }
            let over = if self.overlap() {
                self.inflight_block().filter(|(h, _, _)| *h == parent)
            } else {
                None
            };
            // the parent is still committing: execute and root over the head plus its diff, while the
            // commit builds its rows under a read lock (None: it published meanwhile, or the store cannot)
            let overlapped = over.and_then(|(_, grand, diff)| {
                let g = self.rd();
                if g.head().1 != grand {
                    return None;
                }
                let before = g.state_read_failures();
                let view = g.state_with(grand, &diff)?;
                let side = xone_state::SideRoots(&*view);
                let r = crate::timing::time(crate::timing::Stage::Exec, || {
                    self.exec.execute(&side, &block.header, &block.body)
                });
                Some((r, g.state_read_failures() != before))
            });
            if overlapped.is_some() {
                used_overlay = true;
                self.overlapped[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                overlapped
            } else {
                // the parent published while this block got here: its own post-state is the head, so
                // no snapshot copy of the head (the commit's ack is still unread)
                let published = self.overlap() && self.rd().head().1 == parent;
                match if published {
                    None
                } else {
                    self.inflight_overlay(parent)?
                } {
                    // the parent is still committing: execute on the published head plus its diff
                    Some(diff) => {
                        let published = self.rd().head().1;
                        let before = self.rd().state_read_failures();
                        match self.parent_view_with_overlay(parent, published, diff) {
                            Ok(view) => {
                                let r = crate::timing::time(crate::timing::Stage::Exec, || {
                                    self.exec.execute(&*view, &block.header, &block.body)
                                });
                                let failed = self.rd().state_read_failures() != before;
                                Some((r, failed))
                            }
                            Err(_) => None,
                        }
                    }
                    // executed on the parent's own post-state, as it was before the pipelined commit
                    None => {
                        let g = self.rd();
                        let before = g.state_read_failures();
                        let r = match g.state_at(parent) {
                            Ok(parent_state) => {
                                // an Engine API payload (Ethereum rules) on an executed side
                                // parent is rooted through the side diffs; XDC import is unchanged.
                                let side = xone_state::SideRoots(&*parent_state);
                                let state: &dyn xone_state::StateRead =
                                    if keep_head && self.spec.ethereum_rules {
                                        &side
                                    } else {
                                        &*parent_state
                                    };
                                let r = crate::timing::time(crate::timing::Stage::Exec, || {
                                    self.exec.execute(state, &block.header, &block.body)
                                });
                                Some((r, g.state_read_failures() != before))
                            }
                            Err(_) => None,
                        };
                        r
                    }
                }
            }
        };
        let Some((executed, read_failed)) = executed else {
            return self
                .store_stateless(&block, head_number)
                .map(Executed::Done);
        };
        // from here a failure follows from the block's committed contents and its parent
        // state alone (the body matched its header above), unless a state read failed
        let checked = (|| -> Result<crate::executor::Execution, InsertError> {
            let ex = executed?;
            // geth `ValidateState` (`core/block_validator.go:198-259`): receipts, bloom, then gas
            // used, access list hash and state root. No branch skips them.
            check_receipts(&verifier, &block.header, block.body.transactions.len(), &ex)?;
            if ex.gas_used != block.header.gas_used {
                return Err(InsertError::GasUsed {
                    header: block.header.gas_used,
                    executed: ex.gas_used,
                });
            }
            if ex.access_list_hash != block.header.block_access_list_hash {
                return Err(InsertError::AccessListHash {
                    header: block.header.block_access_list_hash,
                    executed: ex.access_list_hash,
                });
            }
            if ex.requests_hash.is_some() && ex.requests_hash != block.header.requests_hash {
                return Err(InsertError::RequestsHash {
                    header: block.header.requests_hash,
                    executed: ex.requests_hash,
                });
            }
            if ex.state_root != block.header.state_root {
                return Err(InsertError::StateRoot {
                    header: block.header.state_root,
                    executed: ex.state_root,
                });
            }
            Ok(ex)
        })();
        let ex = match checked {
            Ok(ex) => ex,
            // an overlapped execution that fails is never recorded: the parent is committed and the
            // block runs again on the parent's own post-state, which decides
            Err(_) if used_overlay => {
                self.overlapped[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.flush_pipeline()?;
                return self.execute_locked(block, keep_head, tx_root_derived);
            }
            Err(e) => {
                // A side-block parent may have no trie, so a state-root cannot
                // be computed yet (Engine API newPayload). That is
                // not a permanent invalid payload. Nor is a block whose parent is a side block the
                // executor has no state for (live Hoodi backfill: block 2 on a side block 1 after
                // a restart was recorded invalid, and the Engine API would answer INVALID).
                let unrootable = {
                    let s = e.to_string();
                    s.contains("cannot compute a state root")
                        || s.contains("state view")
                        || s.contains("side branches are not executed yet")
                };
                if !read_failed && !unrootable {
                    self.invalid().note(hash, number, e.to_string());
                }
                // an Engine API payload (keep_head, Ethereum rules only) on a side parent
                // without a trie is kept without state, as a payload whose parent has no state
                // view is: its child must find it (geth answers ACCEPTED and stores it), not get
                // SYNCING for a parent it was just sent. XDC import never takes this path.
                if keep_head && unrootable && !read_failed {
                    return self
                        .store_stateless(&block, head_number)
                        .map(Executed::Done);
                }
                return Err(e);
            }
        };
        let _span = tracing::trace_span!(target: "xone_trace", "commit").entered();
        if let Some(diffs) = ex.tx_diffs {
            self.wr().queue_tx_state(number, diffs);
        }
        if let Some(raw) = ex.bal {
            xone_executor::record_bal(&raw);
            self.wr().queue_bal(number, block.hash(), raw);
        }
        Ok(Executed::Rec(Box::new(Record {
            block,
            receipts: ex.receipts,
            diff: ex.diff,
            aux: ex.aux,
        })))
    }

    fn store_stateless(&self, block: &Block, head_number: u64) -> Result<Outcome, InsertError> {
        let hash = block.hash(); // encode and hash the header once
        let canonical = side_index::admit(
            &*self.rd(),
            hash,
            block.number(),
            block.header.state_root,
            block.parent(),
            head_number,
        )?;
        if canonical {
            return Ok(Outcome::Known);
        }
        if self.rd().header(hash).is_none() {
            self.wr().put_stateless(block)?;
        }
        Ok(Outcome::Stateless)
    }

    /// Fork choice for an executed block, then the writes. `known`: the record is already stored.
    fn settle(&self, rec: Record, known: bool) -> Result<Outcome, InsertError> {
        let (head_number, head_hash) = self.rd().head();
        let facts = Facts {
            v2: self.is_v2(rec.block.number()),
            parent_is_head: rec.block.parent() == head_hash,
            number: rec.block.number(),
            head_number,
        };
        match decide(facts) {
            Choice::Extend => {
                let floor = self.floor_after(&*self.rd(), &rec.block.header);
                self.handoff_commit(rec, floor)?;
                Ok(Outcome::Extended)
            }
            Choice::Side => {
                self.flush_pipeline()?;
                if !known {
                    self.wr().put_side(&rec)?;
                }
                Ok(Outcome::Side)
            }
            Choice::Reorg => {
                self.flush_pipeline()?;
                if !known {
                    self.wr().put_side(&rec)?;
                }
                self.adopt(&rec.block)
            }
        }
    }

    /// geth `reorg` plus the head write of `writeBlockAndSetHead`, on the persisted store: refuse
    /// below the committed block, unwind to the common ancestor in one atomic step, then commit the
    /// blocks of the new branch in order. A crash between two of these steps leaves a consistent
    /// head (the ancestor or a block of the new branch), which `resume` finds.
    ///
    /// every record of the new branch is loaded and checked (present, linked, legal
    /// balances) before the unwind, so a branch that cannot be committed leaves the head where it
    /// was. A commit that still fails after the unwind puts the old branch back (its blocks were
    /// kept as side blocks) and returns the original error.
    fn adopt(&self, new_head: &Block) -> Result<Outcome, InsertError> {
        let plan = {
            let g = self.rd();
            let old = g.header(g.head().1).ok_or(ReorgError::InvalidOldChain)?;
            let plan = reorg::plan(&|h| g.header(h), &old, &new_head.header)?;
            reorg::check_floor(&plan, g.committed().as_ref())?;
            plan
        };
        let new = self.branch_records(&plan.common, &plan.new)?;
        if plan.old.is_empty() {
            for rec in &new {
                let floor = self.floor_after(&*self.rd(), &rec.block.header);
                self.wr().commit_block(rec, floor)?;
            }
        } else {
            self.wr().unwind_to(plan.common.number, Unwound::Keep)?;
            for rec in &new {
                let floor = self.floor_after(&*self.rd(), &rec.block.header);
                // the write guard is released before `restore` takes it again
                let done = self.wr().commit_block(rec, floor);
                if let Err(e) = done {
                    self.restore(&plan.common, &plan.old);
                    return Err(e.into());
                }
            }
        }
        Ok(Outcome::Adopted {
            dropped: plan.old.len(),
            added: plan.new.len(),
        })
    }

    /// The executed records of `branch` (head first, as `reorg::plan` returns it) in commit order,
    /// checked as `commit_block` will check them: present, each the child of the one before
    /// (from `common`), and every balance legal.
    fn branch_records(
        &self,
        common: &Header,
        branch: &[Header],
    ) -> Result<Vec<Record>, InsertError> {
        let g = self.rd();
        let mut parent = (common.number, common.hash());
        let mut out = Vec::with_capacity(branch.len());
        for h in branch.iter().rev() {
            let hash = h.hash();
            let rec = g.record(hash).ok_or(InsertError::MissingRecord(hash))?;
            if rec.block.parent() != parent.1 || rec.block.number() != parent.0 + 1 {
                return Err(ReorgError::InvalidNewChain.into());
            }
            for a in rec.diff.accounts.values().flatten() {
                a.balance
                    .check_legal()
                    .map_err(|e| StoreError::from(xone_state::CommitError::from(e)))?;
            }
            parent = (rec.block.number(), hash);
            out.push(rec);
        }
        Ok(out)
    }

    /// Puts the old branch back after a failed commit of the new one: unwind the part of the new
    /// branch that was committed (kept as side blocks), then commit the old branch again from its
    /// side records. A failure here is logged; the head is then the ancestor or a block of either
    /// branch, as after a crash, and `resume` or the next insert moves on from it.
    fn restore(&self, common: &Header, old: &[Header]) {
        let unwound = self.wr().unwind_to(common.number, Unwound::Keep);
        if let Err(e) = unwound {
            tracing::error!(
                "chain: reorg failed and the old branch cannot be restored: unwind: {e}"
            );
            return;
        }
        let records = match self.branch_records(common, old) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("chain: reorg failed and the old branch cannot be restored: {e}");
                return;
            }
        };
        for rec in &records {
            let floor = self.floor_after(&*self.rd(), &rec.block.header);
            let done = self.wr().commit_block(rec, floor);
            if let Err(e) = done {
                tracing::error!(
                    "chain: reorg failed and the old branch cannot be restored at {}: {e}",
                    rec.block.number()
                );
                return;
            }
        }
    }

    /// The committed block after `header` becomes canonical: the 3-chain rule on the quorum
    /// certificate it carries (`engine_v2/utils.go:476-598`). It only ever moves up. A certificate
    /// whose blocks are not held (a store that starts at a trusted anchor) commits nothing, as geth's
    /// `commitBlocks` error does not stop the block.
    fn floor_after(&self, store: &S, header: &Header) -> Option<Link> {
        let current = store.committed();
        let Some(v2) = self
            .spec
            .xdpos
            .v2
            .as_ref()
            .filter(|v| header.number > v.switch_block)
        else {
            return current;
        };
        let Ok(extra) = header.extra_fields_v2() else {
            return current;
        };
        let q = &extra.quorum_cert.proposed_block_info;
        let Some(parent) = store.header(q.hash).map(|h| h.parent_hash) else {
            return current;
        };
        let proposed = Link {
            number: q.number,
            round: q.round,
            hash: q.hash,
            parent,
        };
        match commit_blocks(&Hdrs(store), v2.switch_block, current.as_ref(), &proposed) {
            Ok(Some(l)) => Some(l),
            _ => current,
        }
    }
}

/// geth `ValidateState`'s receipt checks (count, bloom, receipts root). With the bloom and root the
/// executor derived they are compared, not derived again; a debug build checks that both
/// paths give the same verdict.
fn check_receipts(
    verifier: &BodyVerifier<'_>,
    header: &Header,
    txs: usize,
    ex: &crate::executor::Execution,
) -> Result<(), BodyError> {
    let Some(r) = ex.roots else {
        return verifier.verify_receipts(header, txs, &ex.receipts);
    };
    let once = verifier.verify_receipt_roots(header, txs, ex.receipts.len(), r.bloom, r.root);
    debug_assert_eq!(
        once.is_ok(),
        verifier.verify_receipts(header, txs, &ex.receipts).is_ok(),
        "the executor's receipt roots disagree with its receipts"
    );
    once
}

/// What [`Chain::execute_locked`] leaves: an outcome already settled, or a checked record to store.
enum Executed {
    Done(Outcome),
    Rec(Box<Record>),
}

/// A block executed by [`Chain::prepare_open`], for [`Chain::commit_prepared`].
pub struct Prepared(Executed);
