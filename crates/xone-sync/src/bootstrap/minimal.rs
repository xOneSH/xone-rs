//! Minimal mode (`spec/bootstrap/minimal-mode.md`): the node starts from the anchor of an imported
//! snapshot, reads no archive, keeps what the derived [`Retention`] says and deletes the rest, and
//! answers for data outside what it holds with the typed
//! [`Missing::UnsupportedHistory`](super::retention::Missing).

use xone_chainspec::ChainSpec;
use xone_db::ManifestState;

use super::anchor::{Anchor, AnchorError};
use super::retention::{Class, Error, Missing, Retention};
use crate::store::{Store, StoreError};

/// The first block to keep, per segment, for a node whose head is `head`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keep {
    pub headers_from: u64,
    pub bodies_from: u64,
    pub receipts_from: u64,
    /// min(bodies_from, receipts_from), for older callers.
    pub records_from: u64,
}

fn make_keep(headers_from: u64, bodies_from: u64, receipts_from: u64) -> Keep {
    Keep {
        headers_from,
        bodies_from,
        receipts_from,
        records_from: bodies_from.min(receipts_from),
    }
}

/// Headers an Ethereum-rules minimal node keeps below its head: BLOCKHASH reaches 256 back.
pub const ETH_BLOCKHASH_WINDOW: u64 = 256;

/// The window of a node at `head` is the window of a pivot at `head` (`Retention::derive`): every
/// rule that can run on the next epoch of blocks finds what it reads. The floors never exceed the
/// committed block: a reorg cannot go below it, and the store keeps what a reorg re-executes.
pub fn keep_from(spec: &ChainSpec, head: u64, committed: Option<u64>) -> Result<Keep, Error> {
    let cap = committed.unwrap_or(head).min(head);
    if spec.ethereum_rules {
        // #1496: no XDPoS epoch and no consensus lookback (the consensus client follows the
        // chain); the EVM's BLOCKHASH reads the last 256 headers
        let headers_from = head.saturating_sub(ETH_BLOCKHASH_WINDOW - 1).min(cap);
        return Ok(make_keep(headers_from, cap, cap));
    }
    let r = Retention::derive(spec, head)?;
    let bodies_from = r.floor(Class::Body).min(cap);
    let receipts_from = r.floor(Class::Receipt).min(cap);
    let headers_from = r.floor(Class::Header).min(bodies_from.min(receipts_from));
    Ok(make_keep(headers_from, bodies_from, receipts_from))
}

/// Operator history windows (#177): `0` means keep the whole chain (a full node does not
/// prune that class). Floors cannot rise into the consensus window of [`keep_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HistoryWindows {
    pub bodies: u64,
    pub receipts: u64,
    pub logs: u64,
}

/// First block to keep of a class: `keep` recent blocks, or `0` for no extra prune.
/// Never above `consensus_floor` (the consensus lookback) or `cap`.
pub fn history_floor(head: u64, keep: u64, consensus_floor: u64, cap: u64) -> u64 {
    if keep == 0 {
        return 0;
    }
    head.saturating_add(1)
        .saturating_sub(keep)
        .min(consensus_floor)
        .min(cap)
}

/// [`keep_from`], then raise body and receipt floors to the operator windows when set.
/// `prune_to_consensus` (minimal mode) still drops everything below the consensus floor
/// when the operator left a window at `0`.
pub fn keep_history(
    spec: &ChainSpec,
    head: u64,
    committed: Option<u64>,
    windows: HistoryWindows,
    prune_to_consensus: bool,
) -> Result<Keep, Error> {
    let cons = keep_from(spec, head, committed)?;
    let cap = committed.unwrap_or(head).min(head);
    let serve = snap_serve_floors(spec, head);
    let bodies_from = if windows.bodies == 0 && prune_to_consensus {
        cons.bodies_from.min(serve.bodies_from)
    } else {
        history_floor(head, windows.bodies, cons.bodies_from, cap)
    };
    let receipts_from = if windows.receipts == 0 && prune_to_consensus {
        cons.receipts_from.min(serve.receipts_from)
    } else {
        history_floor(head, windows.receipts, cons.receipts_from, cap)
    };
    let headers_from = cons
        .headers_from
        .min(bodies_from.min(receipts_from))
        .min(serve.headers_from);
    Ok(make_keep(headers_from, bodies_from, receipts_from))
}

/// Blocks below the head a snap client's pivot can be: the pivot depth, and the search below it
/// (`services/snapsync.rs`, `PIVOT_DEPTH` + `PIVOT_SEARCH`).
pub const SNAP_SERVE_DEPTH: u64 = 128;

/// What a node that snap-syncs from this one reads from it (#2840): every header the plan of its
/// lowest pivot needs, the gap blocks included, and the bodies and receipts of that plan, all from
/// its pivot peer, a body with its receipts. A minimal node that kept only its own consensus window
/// refused those, and no xone-rs node could be the pivot source of another. Headers a few hundred
/// blocks more than the window; receipts down to the body floor.
fn snap_serve_floors(spec: &ChainSpec, head: u64) -> Keep {
    let none = make_keep(u64::MAX, u64::MAX, u64::MAX);
    if spec.ethereum_rules {
        return none;
    }
    let Ok(p) = super::plan::plan_at(spec, head.saturating_sub(SNAP_SERVE_DEPTH)) else {
        return none;
    };
    let first = |c: Option<Class>| {
        p.needs
            .iter()
            .filter(|n| c.is_none_or(|c| n.class == c))
            .map(|n| n.first.max(1))
            .min()
            .unwrap_or(u64::MAX)
    };
    // the client takes a body and its receipts together, from the lower of the two floors
    let records = first(Some(Class::Body)).min(first(Some(Class::Receipt)));
    make_keep(first(None), records, records)
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum MinimalError {
    #[error(transparent)]
    Retention(#[from] Error),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the datadir has no anchor: it was not bootstrapped from a snapshot")]
    NoAnchor,
    #[error("the datadir has no readable manifest")]
    NoManifest,
    #[error(transparent)]
    Anchor(#[from] AnchorError),
    /// `Retention` can only grow without migration (ADR-005 section 12): a datadir that holds less
    /// than this binary derives cannot be started, and is not repaired by reading an archive.
    #[error("{class:?} is held from block {have}, this binary needs it from {need}: import a new snapshot")]
    Shrunk { class: Class, have: u64, need: u64 },
}

fn firsts(store: &impl Store) -> Option<(u64, u64, u64)> {
    match store.scan().manifest {
        ManifestState::Ok(m) => Some((
            m.entries[0].first_block,
            m.entries[1].first_block,
            m.entries[2].first_block,
        )),
        _ => None,
    }
}

/// What a (possibly bounded, #2622) prune call really moved: the floors in the manifest. Readers
/// must never see a floor above rows that still exist.
fn applied(store: &impl Store, wanted: Keep) -> Keep {
    firsts(store).map_or(wanted, |(h, b, r)| make_keep(h, b, r))
}

/// Deletes below the floor once the floor has moved at least `slack` blocks past what is held
/// (`slack` 0: at every move). Returns what was kept, when something was deleted.
pub fn prune<S: Store>(
    spec: &ChainSpec,
    store: &mut S,
    committed: Option<u64>,
    slack: u64,
) -> Result<Option<Keep>, MinimalError> {
    prune_with(spec, store, committed, None, slack)
}

/// [`prune`] that also keeps what a restart from block `restart` (a state checkpoint at or below the
/// head: the store goes back to it and replays) needs at that block, which is longer than the head's.
pub fn prune_with<S: Store>(
    spec: &ChainSpec,
    store: &mut S,
    committed: Option<u64>,
    restart: Option<u64>,
    slack: u64,
) -> Result<Option<Keep>, MinimalError> {
    let (head, _) = store.head();
    let mut keep = keep_from(spec, head, committed)?;
    if let Some(r) = restart.filter(|r| *r < head) {
        let k = keep_from(spec, r, committed)?;
        keep.headers_from = keep.headers_from.min(k.headers_from);
        keep.bodies_from = keep.bodies_from.min(k.bodies_from);
        keep.receipts_from = keep.receipts_from.min(k.receipts_from);
    }
    let (h, b, r) = firsts(store).ok_or(MinimalError::NoManifest)?;
    if keep.headers_from <= h.saturating_add(slack)
        && keep.bodies_from <= b.saturating_add(slack)
        && keep.receipts_from <= r.saturating_add(slack)
        || (keep.headers_from <= h && keep.bodies_from <= b && keep.receipts_from <= r)
    {
        return Ok(None);
    }
    let keep = make_keep(
        keep.headers_from.max(h),
        keep.bodies_from.max(b),
        keep.receipts_from.max(r),
    );
    store.prune_parts(keep.headers_from, keep.bodies_from, keep.receipts_from)?;
    Ok(Some(applied(store, keep)))
}

/// [`prune_with`] using operator history windows (#177).
#[allow(
    clippy::too_many_arguments,
    reason = "the store, the chain floors, the slack, the windows, the mode and the extension hold of one pruning pass; one caller"
)]
pub fn prune_history<S: Store>(
    spec: &ChainSpec,
    store: &mut S,
    committed: Option<u64>,
    restart: Option<u64>,
    slack: u64,
    windows: HistoryWindows,
    prune_to_consensus: bool,
    hold: Option<u64>,
) -> Result<Option<Keep>, MinimalError> {
    let (head, _) = store.head();
    let mut keep = keep_history(spec, head, committed, windows, prune_to_consensus)?;
    if let Some(r) = restart.filter(|r| *r < head) {
        let k = keep_history(spec, r, committed, windows, prune_to_consensus)?;
        keep.headers_from = keep.headers_from.min(k.headers_from);
        keep.bodies_from = keep.bodies_from.min(k.bodies_from);
        keep.receipts_from = keep.receipts_from.min(k.receipts_from);
    }
    let keep = hold_keep(keep, hold);
    let (h, b, r) = firsts(store).ok_or(MinimalError::NoManifest)?;
    if keep.headers_from <= h.saturating_add(slack)
        && keep.bodies_from <= b.saturating_add(slack)
        && keep.receipts_from <= r.saturating_add(slack)
        || (keep.headers_from <= h && keep.bodies_from <= b && keep.receipts_from <= r)
    {
        return Ok(None);
    }
    let keep = make_keep(
        keep.headers_from.max(h),
        keep.bodies_from.max(b),
        keep.receipts_from.max(r),
    );
    store.prune_parts(keep.headers_from, keep.bodies_from, keep.receipts_from)?;
    Ok(Some(applied(store, keep)))
}

/// `keep` with nothing above `hold` pruned: an in-process extension (#1520, ADR-012 rule 2) that
/// finished block `hold` still reads `hold + 1` and above from the store.
pub fn hold_keep(keep: Keep, hold: Option<u64>) -> Keep {
    let Some(h) = hold else {
        return keep;
    };
    let cap = h.saturating_add(1);
    make_keep(
        keep.headers_from.min(cap),
        keep.bodies_from.min(cap),
        keep.receipts_from.min(cap),
    )
}

/// `--history.pre-merge=drop` (Ethereum networks, #1509): deletes the bodies and receipts below
/// `floor` (the merge block), capped at the committed block as a reorg cannot go below it.
/// Headers stay. Returns what was kept, when something was deleted.
pub fn prune_below<S: Store>(
    store: &mut S,
    committed: Option<u64>,
    floor: u64,
) -> Result<Option<Keep>, MinimalError> {
    let (head, _) = store.head();
    let from = floor.min(committed.unwrap_or(head).min(head));
    let (h, b, r) = firsts(store).ok_or(MinimalError::NoManifest)?;
    if from <= b && from <= r {
        return Ok(None);
    }
    let keep = make_keep(h, from.max(b), from.max(r));
    store.prune_parts(keep.headers_from, keep.bodies_from, keep.receipts_from)?;
    Ok(Some(applied(store, keep)))
}

/// What a start-up of a minimal node checks: the datadir is anchored, and holds at least what
/// the rules need at its head. A datadir that holds more is accepted.
pub fn check_start(spec: &ChainSpec, store: &impl Store) -> Result<(), MinimalError> {
    store.anchor().ok_or(MinimalError::NoAnchor)?;
    let (head, _) = store.head();
    let (h, b, r) = firsts(store).ok_or(MinimalError::NoManifest)?;
    if spec.ethereum_rules && h <= head {
        // #1496: an Ethereum pivot (snap/1 under --snap.beacon, or `init-state`) needs no
        // consensus history below it; the head's own block is what it must hold
        return if b > head || r > head {
            Err(MinimalError::Shrunk {
                class: if b > head {
                    Class::Body
                } else {
                    Class::Receipt
                },
                have: b.max(r),
                need: head,
            })
        } else {
            Ok(())
        };
    }
    let need = Retention::derive(spec, head)?;
    for (class, have, need) in [
        (Class::Header, h, need.floor(Class::Header)),
        (Class::Body, b, need.floor(Class::Body)),
        (Class::Receipt, r, need.floor(Class::Receipt)),
    ] {
        if have > need.min(head) {
            return Err(MinimalError::Shrunk { class, have, need });
        }
    }
    Ok(())
}

/// What a minimal node holds, for the RPC: the first block of each class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// The block whose state the datadir was installed at (the snap pivot or the snapshot
    /// checkpoint), read from the anchor manifest: it does not move with the head. 0 on a store
    /// that holds from genesis.
    pub pivot: u64,
    pub headers_from: u64,
    pub bodies_from: u64,
    pub receipts_from: u64,
    /// min(bodies_from, receipts_from), for older callers.
    pub records_from: u64,
    pub logs_from: u64,
    pub gaps_from: u64,
    pub state_from: u64,
}

/// The last gap-snapshot floor [`Held::of_store_memo`] derived, with the head it was derived at.
/// Deriving walks one epoch of consensus rules, which cost more than a cheap RPC call (#3026).
#[derive(Debug, Default)]
pub struct GapFloorMemo(std::sync::Mutex<Option<(u64, u64)>>);

impl GapFloorMemo {
    fn get(&self, spec: &ChainSpec, head: u64) -> Result<u64, MinimalError> {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((h, floor)) = *m {
            if h == head {
                return Ok(floor);
            }
        }
        let floor = Retention::derive(spec, head)?.floor(Class::GapSnapshot);
        *m = Some((head, floor));
        Ok(floor)
    }
}

impl Held {
    /// `state_window` is the number of blocks below the head whose state the store opens.
    pub fn of_store(
        spec: &ChainSpec,
        store: &impl Store,
        state_window: u64,
    ) -> Result<Self, MinimalError> {
        Self::of_store_memo(spec, store, state_window, &GapFloorMemo::default())
    }

    /// [`Self::of_store`], deriving the gap-snapshot floor again only when the head moved.
    /// `memo` must only ever see `spec`.
    pub fn of_store_memo(
        spec: &ChainSpec,
        store: &impl Store,
        state_window: u64,
        memo: &GapFloorMemo,
    ) -> Result<Self, MinimalError> {
        let (head, _) = store.head();
        // a store that was not installed from a snapshot or a snap pivot holds from genesis
        let pivot = match store.anchor() {
            Some(a) => Anchor::number_of(&a)?,
            None => 0,
        };
        let (headers_from, bodies_from, receipts_from) =
            firsts(store).ok_or(MinimalError::NoManifest)?;
        // Ethereum networks have no XDPoS epoch, so no gap snapshots and no consensus retention
        let gaps_from = if spec.ethereum_rules {
            0
        } else {
            memo.get(spec, head)?
        };
        Ok(Self {
            pivot,
            headers_from,
            bodies_from,
            receipts_from,
            records_from: bodies_from.min(receipts_from),
            logs_from: receipts_from,
            gaps_from,
            state_from: head.saturating_sub(state_window),
        })
    }

    /// `Ok` when `class` of `block` is held, else the typed refusal, never an empty answer.
    pub fn is_within(&self, class: Class, block: u64) -> Result<(), Missing> {
        let floor = match class {
            Class::Header => self.headers_from,
            Class::Body => self.bodies_from,
            Class::Receipt => self.receipts_from,
            Class::GapSnapshot => self.gaps_from,
            Class::State => self.state_from,
        };
        if block >= floor {
            return Ok(());
        }
        Err(Missing::UnsupportedHistory {
            class,
            block,
            floor,
            pivot: self.pivot,
        })
    }
}

#[cfg(test)]
mod hold_tests {
    use super::*;

    #[test]
    fn an_extension_hold_keeps_every_block_above_its_finished_height() {
        let k = make_keep(900, 950, 990);
        assert_eq!(hold_keep(k, None), k);
        // finished 919: 920 and up stay, headers below 920 may still go
        assert_eq!(hold_keep(k, Some(919)), make_keep(900, 920, 920));
        assert_eq!(hold_keep(k, Some(10_000)), k);
        assert_eq!(hold_keep(k, Some(0)).records_from, 1);
        assert_eq!(hold_keep(k, Some(u64::MAX)), k);
    }
}
