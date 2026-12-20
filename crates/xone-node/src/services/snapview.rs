//! The ethstats board while `--syncmode snap` runs, before there is a chain to read: `snapsync` puts
//! its peer set and the best header it has seen on a [`Handle`]; [`Snap`] answers the board's reads
//! from that handle. One handle is owned by the snap-sync run, not by the process.

use std::sync::{Arc, Mutex, PoisonError};

use xone_net::peers::Peers;
use xone_primitives::Header;

use crate::observe::{BlockInfo, ChainStats, PeerStats};

/// The live snap-sync view, shared with the ethstats board.
#[derive(Clone, Default)]
pub struct Handle {
    inner: Arc<Inner>,
}

struct Inner {
    peers: Mutex<Option<Peers>>,
    head: Mutex<Option<BlockInfo>>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            peers: Mutex::new(None),
            head: Mutex::new(None),
        }
    }
}

impl Handle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_peers(&self, p: &Peers) {
        *self
            .inner
            .peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(p.clone());
    }

    /// The best header seen so far: what the board shows as the head while syncing.
    pub fn set_head(&self, h: &Header) {
        *self
            .inner
            .head
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(BlockInfo {
            number: h.number,
            hash: h.hash().0,
            parent_hash: h.parent_hash.0,
            timestamp: h.timestamp,
            miner: [0; 20],
            gas_used: h.gas_used,
            gas_limit: h.gas_limit,
            difficulty: u64::try_from(h.difficulty).unwrap_or(u64::MAX),
            tx_hashes: vec![],
            tx_root: h.tx_root.0,
            state_root: h.state_root.0,
            // snap sync sees headers only, not bodies, so the block size is unknown: 0
            size: 0,
        });
    }

    pub(crate) fn head(&self) -> Option<BlockInfo> {
        self.inner
            .head
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn peer_count(&self) -> usize {
        self.inner
            .peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, Peers::peer_count)
    }
}

/// Ethstats / SkyNet reads of the snap-sync handle.
pub struct Snap {
    view: Handle,
}

impl Snap {
    pub fn new(view: Handle) -> Self {
        Self { view }
    }
}

impl ChainStats for Snap {
    fn head(&self) -> Option<BlockInfo> {
        self.view.head()
    }
    fn block(&self, number: u64) -> Option<BlockInfo> {
        self.head().filter(|b| b.number == number)
    }
    fn syncing(&self) -> bool {
        true
    }
    fn gas_price(&self) -> u64 {
        0
    }
    fn pending_txs(&self) -> usize {
        0
    }
    fn signer(&self) -> Option<[u8; 20]> {
        None
    }
}

impl PeerStats for Snap {
    fn peer_count(&self) -> usize {
        self.view.peer_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_is_the_best_header_and_syncing_is_true() {
        let view = Handle::new();
        let snap = Snap::new(view.clone());
        assert!(snap.syncing());
        assert_eq!(snap.peer_count(), 0);
        let h = Header {
            number: 7,
            ..Default::default()
        };
        view.set_head(&h);
        assert_eq!(snap.head().unwrap().number, 7);
        assert_eq!(snap.head().unwrap().hash, h.hash().0);
        // A second board sharing the handle sees the same head; nothing is process-global.
        let other = Snap::new(view);
        assert_eq!(other.head().unwrap().number, 7);
        // headers only during snap sync: the size is unknown and reported as 0
        assert_eq!(snap.head().unwrap().size, 0);
    }
}
