//! Storage interface of xOne (ADR-005). Upper crates see only these traits.
//!
//! This crate holds the traits, the manifest byte format, the pure restart reconciliation decision
//! and its two implementations: the MDBX environment ([`mdbx`]) and the static-file segments
//! ([`segments`]). `libmdbx` holds the FFI `unsafe`; this crate reconstructs a cached table
//! handle from its DBI only.
#![deny(unsafe_code)]

pub mod copymanifest;
#[cfg(feature = "fault-injection")]
pub mod fault;
mod manifest;
pub mod mdbx;
pub use mdbx::ReadAhead;
mod recover;
pub mod safety;
pub mod segments;

pub use alloy_primitives::{Address, B256};
pub use manifest::{
    prune_floors, DecodeError, Manifest, Segment, SegmentEntry, FORMAT_VERSION, GEN_KEY,
    MANIFEST_KEY, MANIFEST_LEN,
};
pub use recover::{
    reconcile, Action, ManifestState, Recovery, Refuse, SegmentTail, QUARANTINE_OVER_FRAMES,
};
pub use xone_primitives::Header;

pub use xone_primitives::{Cause, Durability};

#[cfg(test)]
mod path_tests {
    /// The moved types stay reachable at their old `xone_db` paths.
    #[test]
    fn old_paths_compile() {
        let _: crate::Durability = crate::Durability::Degraded(crate::Cause::Io);
        let _: Option<crate::safety::StoreError> = None;
        let _: Option<crate::safety::Ack> = None;
        let _: Option<crate::safety::Loaded> = None;
        fn _t<T: crate::safety::SafetyStore>() {}
    }
}
