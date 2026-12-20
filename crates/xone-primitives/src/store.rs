//! Plain safety-store types shared by the consensus crate and `xone-db` (which re-exports them),
//! so rule crates need no database crate. Behaviour is unchanged.

/// Why the store cannot be trusted for signing or serving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Start-up reconciliation has not finished.
    Reconciling,
    /// ENOSPC on a write or sync.
    NoSpace,
    /// Any other I/O error (EIO and similar).
    Io,
    /// A sync call failed. The store stays failed until restart and verification (ADR-005 section 9).
    FsyncFailed,
    /// Group commit: the newest commits are not on the device yet (a follower that does not sign).
    GroupCommit,
    /// A state check failed (a rewound state root was not the header's). The store is stopped
    /// for this process; a restart reopens at the last good head.
    StateMismatch,
}

/// Status read by the signer interface: no signing while degraded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durability {
    Durable,
    Degraded(Cause),
}

impl Durability {
    pub fn may_sign(self) -> bool {
        self == Durability::Durable
    }
}

/// Proof that the pair was durable (fsync of file and directory returned) before
/// this value was made. `seq` is the store's own write counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ack {
    pub seq: u64,
}

/// The last persisted pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    pub intent: Vec<u8>,
    pub record: Vec<u8>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    /// A write or sync failed. The caller must stop signing until restart (ADR-005 section 9).
    #[error("safety store I/O failure")]
    Io,
    /// A store file exists but holds no valid slot. Never treated as an empty store.
    #[error("safety store corrupt")]
    Corrupt,
    /// The record file is gone but the producer left a history: a fresh record would be a lowered
    /// one (ADR-010 section 4). Restore the directory or run the signer init.
    #[error("safety record missing while the producer has a history")]
    Missing,
}

pub trait SafetyStore {
    /// `None` only for a store that was never written. Any record returned has
    /// been synced by the load itself, so a record that was only in the page
    /// cache after a crash is made durable before the signer relies on it.
    fn load(&mut self) -> Result<Option<Loaded>, StoreError>;
    /// Write intent and record as one unit, then sync. Returns only after the sync.
    fn persist_intent(&mut self, intent: &[u8], record: &[u8]) -> Result<Ack, StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_durable_may_sign() {
        assert!(Durability::Durable.may_sign());
        for c in [
            Cause::Reconciling,
            Cause::NoSpace,
            Cause::Io,
            Cause::FsyncFailed,
            Cause::GroupCommit,
            Cause::StateMismatch,
        ] {
            assert!(!Durability::Degraded(c).may_sign());
        }
    }
}
