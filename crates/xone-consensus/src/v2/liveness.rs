//! Best-effort last-seen signing observations (#1191). This is not canonical proof of liveness.

use alloy_primitives::Address;
use std::collections::HashMap;

/// Cap on stored validators. The oldest observation is dropped first.
pub const MAX_OBSERVED: usize = 256;

/// One last-seen message for a validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub address: Address,
    /// `header`, `vote`, or `timeout`.
    pub message: &'static str,
    pub round: u64,
    /// `canonicalHeader` or `bftGossip`. Never a peer identity.
    pub source: &'static str,
    seq: u64,
}

/// Bounded map of the latest observation per validator.
#[derive(Debug, Default)]
pub struct Book {
    map: HashMap<Address, Observation>,
    next: u64,
}

impl Book {
    pub fn observe(
        &mut self,
        address: Address,
        message: &'static str,
        round: u64,
        source: &'static str,
    ) {
        let seq = self.next.saturating_add(1);
        self.next = seq;
        self.map.insert(
            address,
            Observation {
                address,
                message,
                round,
                source,
                seq,
            },
        );
        if self.map.len() > MAX_OBSERVED {
            if let Some((&old, _)) = self.map.iter().min_by_key(|(_, o)| o.seq) {
                self.map.remove(&old);
            }
        }
    }

    pub fn snapshot(&self) -> Vec<Observation> {
        let mut v: Vec<_> = self.map.values().cloned().collect();
        v.sort_by_key(|o| (o.round, o.address));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn book_keeps_the_latest_observation_and_evicts_the_oldest() {
        let mut b = Book::default();
        let a = Address::repeat_byte(1);
        b.observe(a, "vote", 10, "bftGossip");
        b.observe(a, "timeout", 11, "bftGossip");
        let snap = b.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].message, "timeout");
        assert_eq!(snap[0].round, 11);
        assert_eq!(snap[0].source, "bftGossip");
        for i in 2..(MAX_OBSERVED + 6) {
            let mut raw = [0u8; 20];
            let n = u32::try_from(i).unwrap();
            raw[16..].copy_from_slice(&n.to_be_bytes());
            b.observe(
                Address::from(raw),
                "header",
                u64::from(n),
                "canonicalHeader",
            );
        }
        assert_eq!(b.snapshot().len(), MAX_OBSERVED);
        assert!(!b.snapshot().iter().any(|o| o.address == a));
    }
}
