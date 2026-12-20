//! State layer of xOne: the XDC account leaf, the keccak Merkle-Patricia commitment, flat
//! account and storage tables, per-block changesets for unwind, and a provider that opens the
//! post-state of any retained block (or of a side-branch block, on its own parent) without replay.
//!
//! The XDC system-contract readers (0x88, 0x89, 0x90) are in [`system_contracts`].
//!
//! The MDBX binding of [`flat::FlatWrite`] (`DiskFlat`) is in xone-sync.
#![forbid(unsafe_code)]

pub mod account;
pub mod bintrie;
pub mod changeset;
pub mod flat;
pub mod mpt;
pub mod pathpack;
pub mod provider;
pub mod root_task;
pub mod rowbuild;
pub mod rowproof;
pub mod system_contracts;
/// The shared in-memory [`StateRead`] of the tests of every crate (feature `testkit`).
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
pub mod trie;

pub use account::{Account, SlimError};
pub use changeset::{ChangeSet, HashedDiff, KeyHashes, StateDiff};
pub use flat::{CowFlat, FlatRead, FlatWrite, MemFlat};
pub use mpt::{set_multilane_keccak, Flush, NodeRows, StateTrie, Trie, TrieCacheStats};
pub use provider::{
    ChangeSetSource, CommitError, Missing, OverlayRead, OwnedView, SideRoots, StateProvider,
    StateRead, StateRow, StateView, HOT_BLOCKS,
};
pub use root_task::RootTask;
