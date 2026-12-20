//! Process resource metrics: CPU time, memory, open descriptors, disk I/O and the cgroup
//! memory budget, read from procfs at scrape time.
//!
//! Every read is a small procfs or cgroupfs file, done on the metrics thread: nothing here takes a
//! lock of the node, so a scrape cannot delay import or consensus. A field the host does not
//! expose (another OS, a hardened procfs, no cgroup v2) is `None` and its series is omitted.

use std::path::Path;

/// Linux exports CPU times in `/proc` in USER_HZ, which the kernel fixes at 100 on every
/// architecture this node is built for (x86_64, aarch64).
const USER_HZ: f64 = 100.0;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcessStats {
    /// User plus system CPU time.
    pub cpu_seconds: Option<f64>,
    pub resident_bytes: Option<u64>,
    pub virtual_bytes: Option<u64>,
    pub open_fds: Option<u64>,
    pub max_fds: Option<u64>,
    /// Bytes this process caused to be read from and written to storage (`/proc/self/io`).
    pub disk_read_bytes: Option<u64>,
    pub disk_write_bytes: Option<u64>,
    /// cgroup v2 memory use and limit; the limit is `None` when it is `max` (unbounded).
    pub cgroup_memory_bytes: Option<u64>,
    pub cgroup_memory_limit_bytes: Option<u64>,
    /// Unix seconds the process started (`/proc/self/stat` field 22 plus `/proc/stat` btime).
    pub start_time_seconds: Option<u64>,
    /// OS threads of the process (`Threads:` of `/proc/self/status`).
    pub threads: Option<u64>,
    /// jemalloc counters when the binary installed its allocator hooks.
    pub alloc: Option<xone_rpc::memstats::AllocStats>,
}

/// The stats of this process now.
pub fn sample() -> ProcessStats {
    ProcessStats {
        alloc: xone_rpc::memstats::allocator_stats(),
        ..sample_at(Path::new("/proc/self"), Path::new("/sys/fs/cgroup"))
    }
}

/// The stats from a procfs directory of one process and a cgroup v2 mount (tests use fixtures).
pub fn sample_at(proc: &Path, cgroup_root: &Path) -> ProcessStats {
    let read = |p: &Path| std::fs::read_to_string(p).ok();
    let mut s = ProcessStats::default();
    if let Some(stat) = read(&proc.join("stat")) {
        // the command name (field 2) is in parentheses and may hold spaces: split after it
        if let Some((_, rest)) = stat.rsplit_once(')') {
            let f: Vec<&str> = rest.split_whitespace().collect();
            // rest[0] is field 3 (state): utime is field 14, stime 15, vsize 23
            let num = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok());
            if let (Some(u), Some(k)) = (num(11), num(12)) {
                s.cpu_seconds = Some((u + k) as f64 / USER_HZ);
            }
            s.virtual_bytes = num(20);
            // field 22, starttime, in clock ticks after boot
            let btime = read(&proc.join("..").join("stat")).and_then(|t| kv(&t, "btime"));
            if let (Some(st), Some(bt)) = (num(19), btime) {
                s.start_time_seconds = Some(bt + st / 100); // USER_HZ
            }
        }
    }
    if let Some(status) = read(&proc.join("status")) {
        s.resident_bytes = kv(&status, "VmRSS:").map(|kb| kb * 1024);
        s.threads = kv(&status, "Threads:");
    }
    if let Some(io) = read(&proc.join("io")) {
        s.disk_read_bytes = kv(&io, "read_bytes:");
        s.disk_write_bytes = kv(&io, "write_bytes:");
    }
    s.open_fds = std::fs::read_dir(proc.join("fd"))
        .ok()
        .map(|d| d.count() as u64);
    if let Some(limits) = read(&proc.join("limits")) {
        s.max_fds = limits
            .lines()
            .find(|l| l.starts_with("Max open files"))
            .and_then(|l| l.split_whitespace().nth(3))
            .and_then(|v| v.parse().ok());
    }
    // cgroup v2: `/proc/self/cgroup` is `0::<path>`
    if let Some(cg) = read(&proc.join("cgroup")) {
        if let Some(rel) = cg.lines().find_map(|l| l.strip_prefix("0::")) {
            let dir = cgroup_root.join(rel.trim_start_matches('/'));
            s.cgroup_memory_bytes =
                read(&dir.join("memory.current")).and_then(|v| v.trim().parse().ok());
        }
        // the same walk as `--cache` sizing: a parent slice may hold the limit, and v1 hosts
        s.cgroup_memory_limit_bytes = crate::doctor::cgroup_limit(&cg, cgroup_root).map(|(n, _)| n);
    }
    s
}

/// The number after `key` on its line (`VmRSS:   1234 kB` gives 1234).
fn kv(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fixture_procfs_is_read_field_by_field() {
        let d = std::env::temp_dir().join(format!("xone-proc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (p, cg) = (d.join("proc"), d.join("cg"));
        std::fs::create_dir_all(p.join("fd")).unwrap();
        std::fs::create_dir_all(cg.join("system.slice/xone.service")).unwrap();
        // a command name with spaces and a parenthesis must not shift the fields
        std::fs::write(
            p.join("stat"),
            "42 (xone (main) x) S 1 42 42 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 9 0 100 123456789 2000 18446744073709551615\n",
        )
        .unwrap();
        std::fs::write(p.join("status"), "Name:\txone\nVmRSS:\t  2048 kB\n").unwrap();
        std::fs::write(
            p.join("io"),
            "rchar: 9\nread_bytes: 4096\nwrite_bytes: 8192\n",
        )
        .unwrap();
        std::fs::write(
            p.join("limits"),
            "Limit                     Soft Limit           Hard Limit           Units\nMax open files            65536                65536                files\n",
        )
        .unwrap();
        for i in 0..3 {
            std::fs::write(p.join("fd").join(i.to_string()), "").unwrap();
        }
        std::fs::write(p.join("cgroup"), "0::/system.slice/xone.service\n").unwrap();
        std::fs::write(
            cg.join("system.slice/xone.service/memory.current"),
            "1000\n",
        )
        .unwrap();
        std::fs::write(cg.join("system.slice/xone.service/memory.max"), "max\n").unwrap();
        let s = sample_at(&p, &cg);
        assert_eq!(s.cpu_seconds, Some(3.0));
        assert_eq!(s.virtual_bytes, Some(123_456_789));
        assert_eq!(s.resident_bytes, Some(2048 * 1024));
        assert_eq!(
            (s.disk_read_bytes, s.disk_write_bytes),
            (Some(4096), Some(8192))
        );
        assert_eq!((s.open_fds, s.max_fds), (Some(3), Some(65536)));
        assert_eq!(s.cgroup_memory_bytes, Some(1000));
        // `max` is no limit: omitted rather than a fake number
        assert_eq!(s.cgroup_memory_limit_bytes, None);
        // a limit on the parent slice is the limit `--cache` sizing uses, so the metric shows it
        std::fs::write(cg.join("system.slice/memory.max"), "5000\n").unwrap();
        assert_eq!(sample_at(&p, &cg).cgroup_memory_limit_bytes, Some(5000));
        // a host without procfs: every field unavailable
        assert_eq!(sample_at(&d.join("none"), &cg), ProcessStats::default());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_reports_rss_and_cpu_that_move_under_load() {
        let a = sample();
        assert!(a.resident_bytes.is_some_and(|r| r > 0));
        assert!(a.open_fds.is_some_and(|n| n > 0));
        // allocate and touch 64 MiB, and burn CPU for a while
        let mut v = vec![0u8; 64 << 20];
        for i in (0..v.len()).step_by(4096) {
            v[i] = 1;
        }
        let t = std::time::Instant::now();
        let mut x = 0u64;
        while t.elapsed() < std::time::Duration::from_millis(300) {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        }
        let b = sample();
        std::hint::black_box((x, &v));
        assert!(b.resident_bytes > a.resident_bytes, "{a:?} {b:?}");
        assert!(b.cpu_seconds > a.cpu_seconds, "{a:?} {b:?}");
    }
}
