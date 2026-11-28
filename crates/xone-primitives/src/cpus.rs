//! #2697: one CPU count for every compute pool. `--cpu-cores` caps it when xone shares a host
//! (geth uses `GOMAXPROCS`, reth `--engine.*-threads`, Nethermind `--Init.ProcessingThreads`);
//! unset, it is `available_parallelism()` as before. Set once at start by the binary.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// 0: no override.
static OVERRIDE: AtomicUsize = AtomicUsize::new(0);

/// Cap every pool at `n` cores; 0 clears the cap.
pub fn set_cpus(n: usize) {
    OVERRIDE.store(n, Relaxed);
}

/// The override when set, else the host's (cgroup-aware) parallelism, at least 1.
pub fn cpus() -> usize {
    match OVERRIDE.load(Relaxed) {
        0 => std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get),
        n => n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_wins_and_clears() {
        let host = cpus();
        assert!(host >= 1);
        set_cpus(2);
        assert_eq!(cpus(), 2);
        set_cpus(0);
        assert_eq!(cpus(), host);
    }
}
