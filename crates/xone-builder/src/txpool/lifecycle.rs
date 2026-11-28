//! Bounded transaction lifecycle events (#810).
//!
//! Admission, replacement, eviction, mining, invalidation and reorg reinjection produce one
//! event each. A replacement is one linked old/new event. Only hashes and a reason are
//! retained, never transaction bodies. The buffer is bounded: a slow observer cannot delay
//! admission or grow the retained set.

use alloy_primitives::B256;
use std::collections::{HashMap, VecDeque};

/// Default events kept if the observer has not drained them.
pub const CAP: usize = 1024;
/// Latest status retained per hash for `txpool_getLifecycle` (#1182).
pub const HISTORY_CAP: usize = 4096;

/// Lifecycle status of one hash, as `txpool_getLifecycle` and `txLifecycle` name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Queued,
    Pending,
    Replaced,
    Evicted,
    Mined,
    Invalid,
    Reinjected,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Pending => "pending",
            Self::Replaced => "replaced",
            Self::Evicted => "evicted",
            Self::Mined => "mined",
            Self::Invalid => "invalid",
            Self::Reinjected => "reinjected",
        }
    }

    /// The transaction left the pool and this hash will not change status again, unless a reorg
    /// reinjects a mined one.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Replaced | Self::Evicted | Self::Mined | Self::Invalid
        )
    }
}

/// Last known lifecycle status of one hash. No transaction body is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub status: Status,
    pub replaced_by: Option<B256>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Queued(B256),
    Pending(B256),
    /// The new transaction replaced `old`.
    Replaced {
        old: B256,
        new: B256,
    },
    Evicted(B256),
    Mined(B256),
    Invalid(B256),
    Reinjected(B256),
}

impl Event {
    pub fn status(&self) -> Status {
        match self {
            Self::Queued(_) => Status::Queued,
            Self::Pending(_) => Status::Pending,
            Self::Replaced { .. } => Status::Replaced,
            Self::Evicted(_) => Status::Evicted,
            Self::Mined(_) => Status::Mined,
            Self::Invalid(_) => Status::Invalid,
            Self::Reinjected(_) => Status::Reinjected,
        }
    }

    pub fn hash(&self) -> B256 {
        match *self {
            Self::Queued(h)
            | Self::Pending(h)
            | Self::Evicted(h)
            | Self::Mined(h)
            | Self::Invalid(h)
            | Self::Reinjected(h) => h,
            Self::Replaced { new, .. } => new,
        }
    }
}

#[derive(Debug)]
pub struct Bus {
    events: VecDeque<Event>,
    cap: usize,
    dropped: u64,
    history: HashMap<B256, Record>,
    order: VecDeque<B256>,
    history_cap: usize,
}

impl Default for Bus {
    fn default() -> Self {
        Self::new(CAP)
    }
}

impl Bus {
    pub fn new(cap: usize) -> Self {
        Self {
            events: VecDeque::new(),
            cap: cap.max(1),
            dropped: 0,
            history: HashMap::new(),
            order: VecDeque::new(),
            history_cap: HISTORY_CAP,
        }
    }

    /// Push `ev`. If the buffer is full the oldest event is dropped (never a body).
    pub fn emit(&mut self, ev: Event) {
        if self.events.len() >= self.cap {
            self.events.pop_front();
            self.dropped += 1;
        }
        self.remember(&ev);
        self.events.push_back(ev);
    }

    fn remember(&mut self, ev: &Event) {
        match ev {
            Event::Replaced { old, new } => {
                self.put(
                    *old,
                    Record {
                        status: Status::Replaced,
                        replaced_by: Some(*new),
                    },
                );
                self.put(
                    *new,
                    Record {
                        status: Status::Pending,
                        replaced_by: None,
                    },
                );
            }
            ev => {
                self.put(
                    ev.hash(),
                    Record {
                        status: ev.status(),
                        replaced_by: None,
                    },
                );
            }
        }
    }

    fn put(&mut self, hash: B256, rec: Record) {
        if self.history.insert(hash, rec).is_none() {
            self.order.push_back(hash);
        }
        while self.order.len() > self.history_cap {
            if let Some(old) = self.order.pop_front() {
                self.history.remove(&old);
            }
        }
    }

    /// Latest recorded status for `hash`, if still retained.
    pub fn lookup(&self, hash: B256) -> Option<&Record> {
        self.history.get(&hash)
    }

    pub fn take(&mut self) -> Vec<Event> {
        self.events.drain(..).collect()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_bus_drops_the_oldest_and_never_holds_bodies() {
        let mut b = Bus::new(2);
        b.emit(Event::Queued(B256::repeat_byte(1)));
        b.emit(Event::Pending(B256::repeat_byte(2)));
        b.emit(Event::Evicted(B256::repeat_byte(3)));
        assert_eq!(b.dropped(), 1);
        let ev = b.take();
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0], Event::Pending(B256::repeat_byte(2)));
        assert_eq!(ev[1], Event::Evicted(B256::repeat_byte(3)));
        assert!(b.take().is_empty());
    }

    #[test]
    fn lookup_keeps_replaced_lineage_within_the_bound() {
        let mut b = Bus::new(8);
        b.history_cap = 2;
        let a = B256::repeat_byte(1);
        let n = B256::repeat_byte(2);
        let c = B256::repeat_byte(3);
        b.emit(Event::Pending(a));
        b.emit(Event::Replaced { old: a, new: n });
        assert_eq!(b.lookup(a).unwrap().status, Status::Replaced);
        assert_eq!(b.lookup(a).unwrap().replaced_by, Some(n));
        assert_eq!(b.lookup(n).unwrap().status, Status::Pending);
        b.emit(Event::Mined(c));
        // cap 2: oldest hash evicted
        assert!(b.lookup(a).is_none());
        assert_eq!(b.lookup(c).unwrap().status, Status::Mined);
    }

    /// The wire names stay what `txpool_getLifecycle` and `txLifecycle` always sent.
    #[test]
    fn every_event_has_one_status_and_the_wire_names_are_unchanged() {
        let h = B256::repeat_byte(9);
        let cases = [
            (Event::Queued(h), "queued", false),
            (Event::Pending(h), "pending", false),
            (Event::Replaced { old: h, new: h }, "replaced", true),
            (Event::Evicted(h), "evicted", true),
            (Event::Mined(h), "mined", true),
            (Event::Invalid(h), "invalid", true),
            (Event::Reinjected(h), "reinjected", false),
        ];
        for (ev, name, terminal) in cases {
            assert_eq!(ev.status().as_str(), name);
            assert_eq!(ev.status().is_terminal(), terminal, "{name}");
        }
    }

    #[test]
    fn a_replacement_is_one_linked_event() {
        let ev = Event::Replaced {
            old: B256::repeat_byte(1),
            new: B256::repeat_byte(2),
        };
        assert_eq!(ev.status(), Status::Replaced);
        assert_eq!(ev.hash(), B256::repeat_byte(2));
        match ev {
            Event::Replaced { old, new } => {
                assert_eq!(old, B256::repeat_byte(1));
                assert_eq!(new, B256::repeat_byte(2));
            }
            _ => panic!("expected replaced"),
        }
    }
}
