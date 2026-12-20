//! PQ consensus series of a devnet or lab build: what a node counts of the post-quantum
//! vote, timeout and certificate traffic, and what the stateful signer still has to sign with.
//! The node renders them (`xone-node` `observe/metrics.rs`); a build without `pq-devnet` and
//! without `pq-profiles-lab` does not compile this module, so its scrape has no `xone_pq_*` series.
//!
//! Units. A certificate is checked as a whole, so a vote series counts the signature items of the
//! certificates checked: `counted` in a certificate that verified, `refused` in one turned away
//! before any signature was checked (size cap, item count, no key row, no masternodes, devnet off),
//! `invalid` in one whose signatures or signer set did not pass. The byte gauges hold the signature
//! bytes of the last verified certificate.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

use alloy_primitives::Bytes;

use super::Error;

/// Label values of `result` in `xone_pq_votes_total`, in the order of [`Snapshot::votes`].
pub const VOTE_RESULTS: [&str; 3] = ["counted", "refused", "invalid"];

/// Label values of `reason` in `xone_pq_leaflog_refusals_total`, in the order of
/// [`Snapshot::leaflog_refusals`]. They name the refusals of `xone_pq_profile::leaflog::Refusal` and
/// the signer's own "no key for this key set".
pub const REFUSAL_REASONS: [&str; 11] = [
    "leaf_range",
    "leaf_used_for_other_message",
    "corrupt",
    "burned",
    "below_restore_floor",
    "no_chain_floor",
    "fenced",
    "key_range",
    "wrong_key",
    "sign",
    "no_key_for_keyset",
];

/// One key set the signer holds a key for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySetRow {
    pub keyset_version: u32,
    /// The last round the key's leaf range can sign; `None` when the pair has no such limit.
    pub last_round: Option<u64>,
    /// Leaves of the key's range with no record in the leaf log.
    pub leaves_unused: u64,
}

/// What a scrape reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub votes: [u64; 3],
    pub qc_bytes: u64,
    pub tc_bytes: u64,
    pub timeouts: u64,
    pub leaflog_refusals: [u64; REFUSAL_REASONS.len()],
    /// By key set version, ascending.
    pub keysets: Vec<KeySetRow>,
    /// The key set of the last signature the signer made.
    pub active_keyset: Option<u32>,
    /// The first round of the next key set of the profile row after the head round the signer last saw;
    /// `None` when no later key set is scheduled or no signer runs.
    pub next_keyset_switch_round: Option<u64>,
}

/// The counters. One process-wide instance is behind the free functions; a test makes its own.
pub struct Metrics {
    votes: [AtomicU64; 3],
    qc_bytes: AtomicU64,
    tc_bytes: AtomicU64,
    timeouts: AtomicU64,
    refusals: [AtomicU64; REFUSAL_REASONS.len()],
    keysets: Mutex<Vec<KeySetRow>>,
    /// `u64::MAX` when the signer has not signed yet.
    active: AtomicU64,
    /// `u64::MAX` when no later key set is scheduled.
    next_switch: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether a certificate error is a refusal before any signature was checked.
pub fn is_refusal(e: &Error) -> bool {
    match e {
        Error::NoMasternodes
        | Error::PqDevnetOff
        | Error::SignatureBytes { .. }
        | Error::TooManySignatures { .. }
        | Error::TooMany(_) => true,
        #[cfg(feature = "pq-profiles-lab")]
        Error::Profile(p) => {
            use super::profile::ProfileError as P;
            matches!(
                p,
                P::ItemLength { .. }
                    | P::TooManyItems { .. }
                    | P::NoKey(_)
                    | P::AmbiguousKey(_)
                    | P::Pending(_)
                    | P::Unspecified(_)
            )
        }
        _ => false,
    }
}

impl Metrics {
    pub const fn new() -> Self {
        Self {
            votes: [const { AtomicU64::new(0) }; 3],
            qc_bytes: AtomicU64::new(0),
            tc_bytes: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            refusals: [const { AtomicU64::new(0) }; REFUSAL_REASONS.len()],
            keysets: Mutex::new(Vec::new()),
            active: AtomicU64::new(u64::MAX),
            next_switch: AtomicU64::new(u64::MAX),
        }
    }

    fn items(sigs: &[Bytes]) -> (u64, u64) {
        let n = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);
        (
            n(sigs.len()),
            sigs.iter().map(|s| n(s.len())).fold(0, u64::saturating_add),
        )
    }

    fn vote_result(&self, r: &Result<(), Error>, n: u64) {
        let i = match r {
            Ok(()) => 0,
            Err(e) if is_refusal(e) => 1,
            Err(_) => 2,
        };
        self.votes[i].fetch_add(n, Relaxed);
    }

    /// A quorum certificate was checked with this result.
    pub fn record_qc(&self, r: &Result<(), Error>, signatures: &[Bytes]) {
        let (n, bytes) = Self::items(signatures);
        self.vote_result(r, n);
        if r.is_ok() {
            self.qc_bytes.store(bytes, Relaxed);
        }
    }

    /// A timeout certificate was checked with this result. A blank bootstrap certificate carries no
    /// signature and is not a timeout.
    pub fn record_tc(&self, r: &Result<(), Error>, signatures: &[Bytes], blank: bool) {
        if blank {
            return;
        }
        let (n, bytes) = Self::items(signatures);
        self.vote_result(r, n);
        if r.is_ok() {
            self.tc_bytes.store(bytes, Relaxed);
            self.timeouts.fetch_add(1, Relaxed);
        }
    }

    /// The leaf log or the signer withheld a signature, for `reason` (one of [`REFUSAL_REASONS`]).
    pub fn record_refusal(&self, reason: &str) {
        if let Some(i) = REFUSAL_REASONS.iter().position(|r| *r == reason) {
            self.refusals[i].fetch_add(1, Relaxed);
        }
    }

    /// The signer holds, or has just used, the key of this key set.
    pub fn set_keyset(&self, row: KeySetRow, signed: bool) {
        if signed {
            self.active.store(u64::from(row.keyset_version), Relaxed);
        }
        let mut g = self.keysets.lock().unwrap_or_else(|e| e.into_inner());
        match g
            .iter_mut()
            .find(|r| r.keyset_version == row.keyset_version)
        {
            Some(r) => *r = row,
            None => {
                g.push(row);
                g.sort_by_key(|r| r.keyset_version);
            }
        }
    }

    /// The first round of the next scheduled key set, or `None` when there is none.
    pub fn set_next_switch_round(&self, round: Option<u64>) {
        self.next_switch.store(round.unwrap_or(u64::MAX), Relaxed);
    }

    pub fn snapshot(&self) -> Snapshot {
        let active = self.active.load(Relaxed);
        let next = self.next_switch.load(Relaxed);
        Snapshot {
            votes: [0, 1, 2].map(|i| self.votes[i].load(Relaxed)),
            qc_bytes: self.qc_bytes.load(Relaxed),
            tc_bytes: self.tc_bytes.load(Relaxed),
            timeouts: self.timeouts.load(Relaxed),
            leaflog_refusals: std::array::from_fn(|i| self.refusals[i].load(Relaxed)),
            keysets: self
                .keysets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            active_keyset: u32::try_from(active).ok(),
            next_keyset_switch_round: (next != u64::MAX).then_some(next),
        }
    }
}

static GLOBAL: Metrics = Metrics::new();

/// See [`Metrics::record_qc`].
pub fn record_qc(r: &Result<(), Error>, signatures: &[Bytes]) {
    GLOBAL.record_qc(r, signatures);
}

/// See [`Metrics::record_tc`].
pub fn record_tc(r: &Result<(), Error>, signatures: &[Bytes], blank: bool) {
    GLOBAL.record_tc(r, signatures, blank);
}

/// See [`Metrics::record_refusal`].
pub fn record_refusal(reason: &str) {
    GLOBAL.record_refusal(reason);
}

/// See [`Metrics::set_keyset`].
pub fn set_keyset(row: KeySetRow, signed: bool) {
    GLOBAL.set_keyset(row, signed);
}

/// See [`Metrics::set_next_switch_round`].
pub fn set_next_switch_round(round: Option<u64>) {
    GLOBAL.set_next_switch_round(round);
}

/// The process-wide counters.
pub fn snapshot() -> Snapshot {
    GLOBAL.snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sigs(n: usize, len: usize) -> Vec<Bytes> {
        (0..n).map(|_| Bytes::from(vec![7u8; len])).collect()
    }

    #[test]
    fn a_verified_qc_counts_its_items_and_sets_the_byte_gauge() {
        let m = Metrics::new();
        m.record_qc(&Ok(()), &sigs(3, 100));
        let s = m.snapshot();
        assert_eq!(s.votes, [3, 0, 0]);
        assert_eq!(s.qc_bytes, 300);
        assert_eq!(s.tc_bytes, 0);
    }

    #[test]
    fn a_certificate_refused_before_verification_is_refused_and_one_that_fails_is_invalid() {
        let m = Metrics::new();
        m.record_qc(
            &Err(Error::SignatureBytes { bytes: 9, cap: 8 }),
            &sigs(2, 5),
        );
        m.record_qc(&Err(Error::PqDevnetOff), &sigs(1, 5));
        m.record_qc(&Err(Error::PqSignature(Default::default())), &sigs(4, 5));
        m.record_qc(&Err(Error::SignatureHighS), &sigs(1, 5));
        let s = m.snapshot();
        assert_eq!(s.votes, [0, 3, 5]);
        // a failed certificate does not move the gauge
        assert_eq!(s.qc_bytes, 0);
    }

    #[test]
    fn a_verified_tc_counts_a_timeout_and_a_blank_one_counts_nothing() {
        let m = Metrics::new();
        m.record_tc(&Ok(()), &sigs(2, 50), false);
        m.record_tc(&Ok(()), &[], true);
        m.record_tc(&Err(Error::SignatureHighS), &sigs(2, 50), false);
        let s = m.snapshot();
        assert_eq!((s.timeouts, s.tc_bytes), (1, 100));
        assert_eq!(s.votes, [2, 0, 2]);
    }

    #[test]
    fn leaf_log_refusals_are_counted_by_reason_and_an_unknown_reason_is_ignored() {
        let m = Metrics::new();
        m.record_refusal("below_restore_floor");
        m.record_refusal("below_restore_floor");
        m.record_refusal("no_key_for_keyset");
        m.record_refusal("not a reason");
        let s = m.snapshot();
        let at =
            |r: &str| s.leaflog_refusals[REFUSAL_REASONS.iter().position(|x| *x == r).unwrap()];
        assert_eq!(at("below_restore_floor"), 2);
        assert_eq!(at("no_key_for_keyset"), 1);
        assert_eq!(s.leaflog_refusals.iter().sum::<u64>(), 3);
    }

    #[test]
    fn key_set_rows_are_kept_by_version_and_the_last_signed_one_is_active() {
        let m = Metrics::new();
        assert_eq!(m.snapshot().active_keyset, None);
        let row = |v, unused| KeySetRow {
            keyset_version: v,
            last_round: Some(9),
            leaves_unused: unused,
        };
        m.set_keyset(row(2, 100), false);
        m.set_keyset(row(1, 50), false);
        m.set_keyset(row(1, 49), true);
        let s = m.snapshot();
        assert_eq!(s.keysets, vec![row(1, 49), row(2, 100)]);
        assert_eq!(s.active_keyset, Some(1));
    }

    #[test]
    fn the_next_switch_round_is_kept_until_it_changes_and_none_clears_it() {
        let m = Metrics::new();
        assert_eq!(m.snapshot().next_keyset_switch_round, None);
        m.set_next_switch_round(Some(2_700));
        assert_eq!(m.snapshot().next_keyset_switch_round, Some(2_700));
        m.set_next_switch_round(None);
        assert_eq!(m.snapshot().next_keyset_switch_round, None);
    }
}
