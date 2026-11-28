//! In-process live chain-event hooks for indexers (#187). Import never waits on a hook
//! and a hook error never changes the chain.

use alloy_primitives::{Bytes, B256};
use xone_primitives::Header;

/// A canonical block just published, or a block a reorg took off (`removed`).
pub struct ChainEvent<'a> {
    pub number: u64,
    pub hash: B256,
    pub header: &'a Header,
    pub transactions: &'a [Bytes],
    pub receipts: &'a [Bytes],
    pub removed: bool,
}

/// Receives committed chain events inside the process (live tracer / indexer).
pub trait LiveHooks: Send + Sync {
    fn on_block(&self, ev: ChainEvent<'_>);
}

/// Delivers `blocks` to every hook. A panic in a hook is not caught: hooks must not panic.
pub fn notify(hooks: &[std::sync::Arc<dyn LiveHooks>], evs: &[ChainEvent<'_>]) {
    for ev in evs {
        for h in hooks {
            h.on_block(ChainEvent {
                number: ev.number,
                hash: ev.hash,
                header: ev.header,
                transactions: ev.transactions,
                receipts: ev.receipts,
                removed: ev.removed,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use xone_primitives::Header;

    struct Rec(Mutex<Vec<(u64, bool)>>);

    impl LiveHooks for Rec {
        fn on_block(&self, ev: ChainEvent<'_>) {
            self.0.lock().unwrap().push((ev.number, ev.removed));
        }
    }

    #[test]
    fn hooks_see_canonical_and_removed_blocks_in_order() {
        let rec = Arc::new(Rec(Mutex::new(vec![])));
        let hooks: Vec<Arc<dyn LiveHooks>> = vec![rec.clone()];
        let h1 = Header {
            number: 1,
            ..Default::default()
        };
        let h2 = Header {
            number: 2,
            ..Default::default()
        };
        let evs = [
            ChainEvent {
                number: 1,
                hash: B256::ZERO,
                header: &h1,
                transactions: &[],
                receipts: &[],
                removed: false,
            },
            ChainEvent {
                number: 2,
                hash: B256::ZERO,
                header: &h2,
                transactions: &[],
                receipts: &[],
                removed: false,
            },
        ];
        notify(&hooks, &evs);
        notify(
            &hooks,
            &[ChainEvent {
                number: 2,
                hash: B256::ZERO,
                header: &h2,
                transactions: &[],
                receipts: &[],
                removed: true,
            }],
        );
        assert_eq!(
            *rec.0.lock().unwrap(),
            vec![(1, false), (2, false), (2, true)]
        );
    }
}
