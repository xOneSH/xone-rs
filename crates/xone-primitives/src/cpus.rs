//! one CPU count for every compute pool. `--cpu-cores` caps it when xone shares a host
//! (geth uses `GOMAXPROCS`, reth `--engine.*-threads`, Nethermind `--Init.ProcessingThreads`);
//! unset, it is `available_parallelism()`, read once per process. Set once at start by the binary.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// 0: no override.
static OVERRIDE: AtomicUsize = AtomicUsize::new(0);
/// ponytail: `available_parallelism` reads cgroup files (~23 µs) and `cpus` runs per block, so the
/// host value is read once; a CPU quota changed at runtime is not seen until restart.
static HOST: AtomicUsize = AtomicUsize::new(0);

/// Cap every pool at `n` cores; 0 clears the cap.
pub fn set_cpus(n: usize) {
    OVERRIDE.store(n, Relaxed);
}

/// The override when set, else the host's (cgroup-aware) parallelism, at least 1.
pub fn cpus() -> usize {
    match OVERRIDE.load(Relaxed) {
        0 => host(),
        n => n,
    }
}

/// 0 until the first read; two first reads race to store the same value.
fn host() -> usize {
    match HOST.load(Relaxed) {
        0 => {
            let n = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
            HOST.store(n, Relaxed);
            n
        }
        n => n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test: both cases share the process-wide statics.
    #[test]
    fn override_wins_and_host_is_read_once() {
        let host = cpus();
        assert!(host >= 1);
        set_cpus(2);
        assert_eq!(cpus(), 2);
        set_cpus(0);
        assert_eq!(cpus(), host);
        // a stored value no machine reports: returning it proves `host` did not re-read
        HOST.store(4093, Relaxed);
        assert_eq!(cpus(), 4093);
        HOST.store(host, Relaxed);
    }
}
