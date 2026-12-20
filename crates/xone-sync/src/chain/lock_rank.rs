//! Debug-only lock-rank check: the store lock ranks before the node's history lock. A thread
//! that holds a history guard must not wait for the store lock, or a queued writer on the history
//! deadlocks it against the store writer. [`HistoryHeld`] marks a held guard; `Chain::rd`/`wr` assert.
//! Release builds carry nothing.

#[cfg(debug_assertions)]
thread_local! {
    static HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Lives as long as a history guard on this thread.
pub struct HistoryHeld {
    _p: (),
}

impl HistoryHeld {
    pub fn new() -> Self {
        #[cfg(debug_assertions)]
        HELD.with(|h| h.set(h.get() + 1));
        Self { _p: () }
    }
}

impl Default for HistoryHeld {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(debug_assertions)]
impl Drop for HistoryHeld {
    fn drop(&mut self) {
        HELD.with(|h| h.set(h.get() - 1));
    }
}

/// Panics (debug builds) when this thread holds a history guard.
#[inline]
pub(crate) fn assert_store_before_history() {
    #[cfg(debug_assertions)]
    assert_eq!(
        HELD.with(std::cell::Cell::get),
        0,
        "lock order: the store lock was taken while a history guard is held (store before history)"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "store before history")]
    fn store_wait_under_history_guard_fires() {
        let _h = HistoryHeld::new();
        assert_store_before_history();
    }

    #[test]
    fn store_wait_without_or_after_history_guard_passes() {
        assert_store_before_history();
        drop(HistoryHeld::new());
        assert_store_before_history();
    }
}
