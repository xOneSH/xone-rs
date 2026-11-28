//! `debug_memStats` (#2037): the geth answer shape (`internal/debug/api.go` `MemStats`, a Go
//! `runtime.MemStats`) filled from what procfs reports for this process (a host without procfs answers -32000). There is no garbage
//! collector, so the GC fields are zero and `EnableGC` is false. `Alloc`, `TotalAlloc`,
//! `HeapAlloc` and `HeapInuse` are the resident anonymous memory (`RssAnon`, the heap and the
//! allocator arenas), `HeapSys` the data segment (`VmData`), `HeapIdle` the part of it not
//! resident, `Sys` the resident set (`VmRSS`) and `StackInuse`/`StackSys` the main stack (`VmStk`).
//! Counts the process does not keep (`Mallocs`, `Frees`, `Lookups`, `HeapObjects`) are zero; every
//! field is always present, as in geth.

use serde_json::{json, Value};

/// One `kB` field of `/proc/<pid>/status`, in bytes (zero when absent).
fn kb(status: &str, key: &str) -> u64 {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        .map_or(0, |k| k * 1024)
}

/// The answer from the text of `/proc/self/status`.
pub fn shape(status: &str) -> Value {
    let (rss, anon, data, stack) = (
        kb(status, "VmRSS:"),
        kb(status, "RssAnon:"),
        kb(status, "VmData:"),
        kb(status, "VmStk:"),
    );
    let zeros = vec![0u64; 256];
    let by_size: Vec<Value> = (0..61)
        .map(|_| json!({"Size": 0, "Mallocs": 0, "Frees": 0}))
        .collect();
    json!({
        "Alloc": anon, "TotalAlloc": anon, "Sys": rss,
        "Lookups": 0, "Mallocs": 0, "Frees": 0,
        "HeapAlloc": anon, "HeapSys": data, "HeapIdle": data.saturating_sub(anon),
        "HeapInuse": anon, "HeapReleased": 0, "HeapObjects": 0,
        "StackInuse": stack, "StackSys": stack,
        "MSpanInuse": 0, "MSpanSys": 0, "MCacheInuse": 0, "MCacheSys": 0,
        "BuckHashSys": 0, "GCSys": 0, "OtherSys": rss.saturating_sub(anon),
        "NextGC": 0, "LastGC": 0, "PauseTotalNs": 0, "PauseNs": zeros, "PauseEnd": zeros,
        "NumGC": 0, "NumForcedGC": 0, "GCCPUFraction": 0.0, "EnableGC": false, "DebugGC": false,
        "BySize": by_size,
    })
}

/// Byte counters of the binary's allocator (#2685): jemalloc `stats.*` after an epoch advance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocStats {
    pub allocated: u64,
    pub active: u64,
    pub metadata: u64,
    pub mapped: u64,
    pub resident: u64,
    pub retained: u64,
}

impl AllocStats {
    /// `(name, bytes)` in a fixed order, the `xone_jemalloc_<name>_bytes` series.
    pub fn fields(&self) -> [(&'static str, u64); 6] {
        [
            ("allocated", self.allocated),
            ("active", self.active),
            ("metadata", self.metadata),
            ("mapped", self.mapped),
            ("resident", self.resident),
            ("retained", self.retained),
        ]
    }
}

/// Allocator hooks the binary installs (#2685). Library crates keep the system allocator, so the
/// binary passes plain functions in at start; without them nothing changes.
#[derive(Clone, Copy, Debug)]
pub struct AllocHooks {
    pub stats: fn() -> Option<AllocStats>,
}

/// Set once by the binary at start (as the `engine` counters, a process-wide value).
static HOOKS: std::sync::Mutex<Option<AllocHooks>> = std::sync::Mutex::new(None);

/// Install the allocator hooks once; a second call is ignored.
pub fn set_allocator(h: AllocHooks) {
    if let Ok(mut g) = HOOKS.lock() {
        g.get_or_insert(h);
    }
}

/// The allocator counters now; `None` without hooks (system allocator, tests).
pub fn allocator_stats() -> Option<AllocStats> {
    let h = HOOKS.lock().ok().and_then(|g| *g)?;
    (h.stats)()
}

/// The procfs answer with the heap fields taken from the allocator: `Alloc`, `TotalAlloc` and
/// `HeapAlloc` are allocated bytes, `HeapInuse` active pages, `HeapSys` mapped, `HeapIdle`
/// mapped minus active, `HeapReleased` retained (unmapped but kept virtual).
pub fn with_alloc(mut v: Value, a: AllocStats) -> Value {
    for (k, n) in [
        ("Alloc", a.allocated),
        ("TotalAlloc", a.allocated),
        ("HeapAlloc", a.allocated),
        ("HeapInuse", a.active),
        ("HeapSys", a.mapped),
        ("HeapIdle", a.mapped.saturating_sub(a.active)),
        ("HeapReleased", a.retained),
    ] {
        v[k] = json!(n);
    }
    v
}

/// This process now; a host without procfs gets a server error, not invented numbers.
pub fn sample() -> crate::types::R {
    std::fs::read_to_string("/proc/self/status")
        .map(|s| match allocator_stats() {
            Some(a) => with_alloc(shape(&s), a),
            None => shape(&s),
        })
        .map_err(|e| crate::types::RpcError::server(format!("memory statistics: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_has_every_geth_field() {
        let v =
            shape("Name:\txone\nVmData:\t  10 kB\nVmStk:\t 1 kB\nVmRSS:\t 4 kB\nRssAnon:\t 3 kB\n");
        // every field of Go's runtime.MemStats, as geth's debug_memStats encodes it
        for k in [
            "Alloc",
            "TotalAlloc",
            "Sys",
            "Lookups",
            "Mallocs",
            "Frees",
            "HeapAlloc",
            "HeapSys",
            "HeapIdle",
            "HeapInuse",
            "HeapReleased",
            "HeapObjects",
            "StackInuse",
            "StackSys",
            "MSpanInuse",
            "MSpanSys",
            "MCacheInuse",
            "MCacheSys",
            "BuckHashSys",
            "GCSys",
            "OtherSys",
            "NextGC",
            "LastGC",
            "PauseTotalNs",
            "PauseNs",
            "PauseEnd",
            "NumGC",
            "NumForcedGC",
            "GCCPUFraction",
            "EnableGC",
            "DebugGC",
            "BySize",
        ] {
            assert!(v.get(k).is_some(), "{k}");
        }
        assert_eq!(v.as_object().unwrap().len(), 32);
        assert_eq!(v["HeapAlloc"], 3072);
        assert_eq!(v["HeapSys"], 10240);
        assert_eq!(v["HeapIdle"], 7168);
        assert_eq!(v["Sys"], 4096);
        assert_eq!(v["StackInuse"], 1024);
        assert_eq!(v["PauseNs"].as_array().unwrap().len(), 256);
        assert_eq!(v["BySize"].as_array().unwrap().len(), 61);
        assert_eq!(shape("")["Alloc"], 0);
    }

    #[test]
    fn allocator_counters_replace_the_heap_fields() {
        let a = AllocStats {
            allocated: 100,
            active: 120,
            metadata: 5,
            mapped: 200,
            resident: 150,
            retained: 30,
        };
        let v = with_alloc(shape("VmRSS:\t 4 kB\n"), a);
        assert_eq!(v["HeapAlloc"], 100);
        assert_eq!(v["Alloc"], 100);
        assert_eq!(v["HeapInuse"], 120);
        assert_eq!(v["HeapSys"], 200);
        assert_eq!(v["HeapIdle"], 80);
        assert_eq!(v["HeapReleased"], 30);
        assert_eq!(v["Sys"], 4096, "procfs fields stay");
        assert_eq!(v.as_object().unwrap().len(), 32);
        assert_eq!(allocator_stats(), None, "no hooks in a library test");
    }
}
