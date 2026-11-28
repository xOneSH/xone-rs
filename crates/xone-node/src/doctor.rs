//! `xone doctor` (#475): read-only checks of the host limits a long sync runs into, before it
//! starts. Descriptor limit, address-space limit against the MDBX map, `vm.max_map_count`, the
//! cgroup memory budget, the datadir's disk headroom and the system clock's synchronisation.
//!
//! Every check only reads procfs, cgroupfs or `df`: nothing is written, no kernel setting is
//! changed, no key or config secret is read. A value the platform does not expose is reported
//! as `unknown`, never guessed.

use std::path::{Path, PathBuf};

use crate::Config;

/// Open files the node keeps at once on a full peer set: the MDBX environment, the segment
/// chunks, the journal and checkpoint files, 50 peers, RPC and metrics sockets. Below the
/// minimum a sync fails with EMFILE; the recommendation leaves room for segment growth.
pub const NOFILE_MIN: u64 = 4_096;
pub const NOFILE_RECOMMENDED: u64 = 65_536;
/// Spare descriptors for the journal, checkpoint, log, metrics and config files, DNS and discovery.
pub const NOFILE_MARGIN: u64 = 256;

/// Descriptors the configuration can hold open at once (#2681): peers, segment readers, the
/// HTTP and WS connection caps and a fixed margin.
pub fn nofile_need(cfg: &Config) -> u64 {
    u64::from(cfg.p2p.max_peers)
        + cfg.sync.db_segment_readers as u64
        + u64::from(cfg.limits.rpc_http_connections)
        + u64::from(cfg.limits.rpc_ws_connections)
        + NOFILE_MARGIN
}

/// Raise the soft limit to the hard limit through `get` (soft, hard; `None` = unlimited) and
/// `set`; returns (from, to), or `None` when nothing needed raising or the raise failed.
/// ponytail: macOS caps at OPEN_MAX (10240) because setrlimit above it fails there.
fn raise_with(
    get: impl Fn() -> (Option<u64>, Option<u64>),
    set: impl FnOnce(u64) -> bool,
) -> Option<(u64, u64)> {
    let (soft, hard) = get();
    let from = soft?;
    let mut to = hard.unwrap_or(u64::MAX);
    if cfg!(target_os = "macos") {
        to = to.min(10_240);
    }
    (to > from && set(to)).then_some((from, to))
}

/// Raise the soft `RLIMIT_NOFILE` to the hard limit, as geth's fdlimit.Raise and reth do (#2681);
/// returns (from, to) when it changed. No-op off Unix.
pub fn raise_nofile() -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use rustix::process::{getrlimit, setrlimit, Resource};
        raise_with(
            || {
                let l = getrlimit(Resource::Nofile);
                (l.current, l.maximum)
            },
            |to| {
                let mut l = getrlimit(Resource::Nofile);
                l.current = Some(to);
                setrlimit(Resource::Nofile, l).is_ok()
            },
        )
    }
    #[cfg(not(unix))]
    None
}

/// The current soft `RLIMIT_NOFILE` (`None` = unlimited or unreadable).
pub fn nofile_soft() -> Option<u64> {
    #[cfg(unix)]
    {
        rustix::process::getrlimit(rustix::process::Resource::Nofile).current
    }
    #[cfg(not(unix))]
    None
}
/// Memory mappings: MDBX maps its file once, but segment readers map chunks; the kernel default
/// (65530) is enough, a hardened lower value is not.
pub const MAX_MAP_COUNT_MIN: u64 = 65_530;
/// cgroup memory below which a follower with the default cache is likely to be OOM-killed during
/// import of large blocks.
pub const CGROUP_MEMORY_MIN: u64 = 2 << 30;
pub const CGROUP_MEMORY_RECOMMENDED: u64 = 8 << 30;

/// Clock offset (seconds) above which a warning is given, and above which the check fails: XDPoS
/// refuses blocks from the future and a validator's late seal misses its turn (#643).
pub const CLOCK_WARN_S: f64 = 0.1;
pub const CLOCK_FAIL_S: f64 = 1.0;

/// What the host's time service says: each part `None` when it cannot be read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Clock {
    /// The kernel clock is synchronised (`timedatectl` NTPSynchronized).
    pub synced: Option<bool>,
    /// The time service that answered (chrony, systemd-timesyncd, ...).
    pub source: Option<String>,
    /// Measured offset from the reference in seconds (chrony's System time).
    pub offset_s: Option<f64>,
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new(cmd).args(args).output().ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Reads the clock state from `timedatectl` and `chronyc` when present; changes nothing.
pub fn host_clock() -> Clock {
    let mut c = Clock::default();
    if let Some(v) = run("timedatectl", &["show", "-p", "NTPSynchronized", "--value"]) {
        c.synced = match v.trim() {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        };
        c.source = run("timedatectl", &["show", "-p", "NTP", "--value"])
            .filter(|v| v.trim() == "yes")
            .map(|_| "systemd-timesyncd or another NTP client".into());
    }
    // chronyc -c tracking: ref id, name, stratum, ref time, system time offset (s), ...
    if let Some(t) = run("chronyc", &["-c", "tracking"]) {
        let f: Vec<&str> = t.trim().split(',').collect();
        c.source = Some(format!("chrony ({})", f.get(1).copied().unwrap_or("?")));
        c.offset_s = f.get(4).and_then(|s| s.parse().ok());
        let stratum: Option<u32> = f.get(2).and_then(|s| s.parse().ok());
        if c.synced.is_none() {
            c.synced = stratum.map(|s| s > 0 && s < 16);
        }
    }
    c
}

/// The clock finding (#643): reported before a sync or a signer starts, never corrected here.
pub fn clock_finding(c: &Clock) -> Finding {
    let src = c
        .source
        .clone()
        .unwrap_or_else(|| "no time service found".into());
    let fix =
        "see docs/ops/clock.md (enable chrony or systemd-timesyncd); xone never sets the clock";
    match (c.synced, c.offset_s.map(f64::abs)) {
        (Some(false), _) => Finding {
            check: "clock",
            status: Status::Fail,
            detail: format!("not synchronised ({src}): {fix}"),
        },
        (_, Some(o)) if o > CLOCK_FAIL_S => Finding {
            check: "clock",
            status: Status::Fail,
            detail: format!("offset {o:.3} s > {CLOCK_FAIL_S} s ({src}): {fix}"),
        },
        (_, Some(o)) if o > CLOCK_WARN_S => Finding {
            check: "clock",
            status: Status::Warn,
            detail: format!("offset {o:.3} s > {CLOCK_WARN_S} s ({src}): check the time source"),
        },
        (Some(true), o) => ok(
            "clock",
            match o {
                Some(o) => format!("synchronised, offset {o:.3} s ({src})"),
                None => format!("synchronised ({src})"),
            },
        ),
        (None, _) => unknown(
            "clock",
            "no timedatectl or chronyc answer; check the time service by hand",
        ),
    }
}

/// Distributions the release is qualified on (#678): the binary needs glibc 2.34 or newer, the
/// packages are tested on Debian 12, Ubuntu 22.04/24.04 and Rocky Linux 9 (ci/test-packaging.sh).
const SUPPORTED_OS: &[(&str, u32)] = &[
    ("debian", 12),
    ("ubuntu", 22),
    ("rocky", 9),
    ("almalinux", 9),
    ("rhel", 9),
];

fn os_release_field(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim().trim_matches('"').to_owned())
}

/// The operating system against the supported list (#678): unsupported is a warning, not a stop.
pub fn os_finding(root: &Path) -> Finding {
    let Some(text) = read(&root.join("etc/os-release")) else {
        return unknown("os", "/etc/os-release is not readable");
    };
    let id = os_release_field(&text, "ID").unwrap_or_default();
    let ver = os_release_field(&text, "VERSION_ID").unwrap_or_default();
    let name = os_release_field(&text, "PRETTY_NAME").unwrap_or_else(|| format!("{id} {ver}"));
    let major: Option<u32> = ver.split('.').next().and_then(|v| v.parse().ok());
    match SUPPORTED_OS.iter().find(|(i, _)| *i == id) {
        Some((_, min)) if major.is_some_and(|m| m >= *min) => ok("os", name),
        Some((_, min)) => Finding {
            check: "os",
            status: Status::Warn,
            detail: format!("{name}: older than the supported {id} {min}; upgrade the OS first"),
        },
        None => Finding {
            check: "os",
            status: Status::Warn,
            detail: format!("{name}: not a qualified distribution (Debian 12+, Ubuntu 22.04+, Rocky/Alma/RHEL 9+); it may work if glibc >= 2.34"),
        },
    }
}

/// A pending reboot, told apart from pending package updates (#678). Only reads the files the
/// package managers leave; never restarts anything.
pub fn reboot_finding(root: &Path) -> Finding {
    let updates = read(&root.join("var/lib/update-notifier/updates-available"))
        .map(|t| t.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|t| !t.is_empty());
    if !root.join("run").is_dir() {
        return unknown("reboot", "/run is not readable");
    }
    if root.join("run/reboot-required").exists() {
        let pkgs = read(&root.join("run/reboot-required.pkgs"))
            .map(|t| t.split_whitespace().collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        return Finding {
            check: "reboot",
            status: Status::Warn,
            detail: format!(
                "reboot pending{}: reboot before a long sync or signing, at a time you choose",
                if pkgs.is_empty() {
                    String::new()
                } else {
                    format!(" (for {pkgs})")
                }
            ),
        };
    }
    match updates {
        Some(u) => ok("reboot", format!("no reboot pending; package updates: {u}")),
        None => ok("reboot", "no reboot pending".into()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Unknown,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "FAIL",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub check: &'static str,
    pub status: Status,
    /// What was measured and, when not ok, what to change.
    pub detail: String,
}

/// Where the checks read: the real host, or fixtures in tests.
pub struct Host {
    pub proc_self: PathBuf,
    pub proc_sys: PathBuf,
    pub cgroup_root: PathBuf,
    /// `(total, free)` bytes of the filesystem holding a path.
    pub space: fn(&Path) -> std::io::Result<(u64, u64)>,
    /// The time service state (#643).
    pub clock: fn() -> Clock,
    /// Filesystem root for `etc/os-release`, `run/reboot-required` and the update notifier
    /// (#678); `/` on the real host.
    pub root: PathBuf,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            proc_self: "/proc/self".into(),
            proc_sys: "/proc/sys".into(),
            cgroup_root: "/sys/fs/cgroup".into(),
            space: crate::diskguard::space,
            clock: host_clock,
            root: "/".into(),
        }
    }
}

fn read(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// The soft limit of the `/proc/<pid>/limits` row `name`: `None` unreadable, `Some(None)` unlimited.
fn soft_limit(limits: &str, name: &str) -> Option<Option<u64>> {
    let rest = limits.lines().find_map(|l| l.strip_prefix(name))?;
    let soft = rest.split_whitespace().next()?;
    if soft == "unlimited" {
        return Some(None);
    }
    soft.parse().ok().map(Some)
}

/// The checks for `cfg` on `host`, in a fixed order.
pub fn check(cfg: &Config, host: &Host) -> Vec<Finding> {
    let limits = read(&host.proc_self.join("limits"));
    let mut out = Vec::new();

    out.push(match limits.as_deref().and_then(|l| soft_limit(l, "Max open files")) {
        None => unknown("open files", "/proc/self/limits is not readable"),
        Some(None) => ok("open files", "unlimited".into()),
        Some(Some(n)) if n < NOFILE_MIN => Finding {
            check: "open files",
            status: Status::Fail,
            detail: format!("soft limit {n} < {NOFILE_MIN}: raise it (LimitNOFILE={NOFILE_RECOMMENDED} in the unit, or ulimit -n)"),
        },
        Some(Some(n)) if n < NOFILE_RECOMMENDED => Finding {
            check: "open files",
            status: Status::Warn,
            detail: format!("soft limit {n} < {NOFILE_RECOMMENDED} recommended: set LimitNOFILE={NOFILE_RECOMMENDED}"),
        },
        Some(Some(n)) => ok("open files", format!("soft limit {n}")),
    });

    let map = cfg.sync.db_max_size;
    out.push(match limits.as_deref().and_then(|l| soft_limit(l, "Max address space")) {
        None => unknown("address space", "/proc/self/limits is not readable"),
        Some(None) => ok("address space", format!("unlimited (the MDBX map needs {map} bytes)")),
        Some(Some(n)) if n < map => Finding {
            check: "address space",
            status: Status::Fail,
            detail: format!("limit {n} bytes < the MDBX map of {map} (--db.max-size): remove the limit (LimitAS=infinity) or lower --db.max-size"),
        },
        Some(Some(n)) => ok("address space", format!("limit {n} bytes >= MDBX map {map}")),
    });

    out.push(
        match read(&host.proc_sys.join("vm/max_map_count")).and_then(|v| v.trim().parse::<u64>().ok()) {
            None => unknown("vm.max_map_count", "/proc/sys/vm/max_map_count is not readable"),
            Some(n) if n < MAX_MAP_COUNT_MIN => Finding {
                check: "vm.max_map_count",
                status: Status::Warn,
                detail: format!("{n} < {MAX_MAP_COUNT_MIN}: the host administrator can raise it (sysctl vm.max_map_count={MAX_MAP_COUNT_MIN}); this check never changes it"),
            },
            Some(n) => ok("vm.max_map_count", n.to_string()),
        },
    );

    out.push(cgroup_memory(host));
    out.push(disk(cfg, host));
    out.push(clock_finding(&(host.clock)()));
    out.push(os_finding(&host.root));
    out.push(reboot_finding(&host.root));
    out
}

fn ok(check: &'static str, detail: String) -> Finding {
    Finding {
        check,
        status: Status::Ok,
        detail,
    }
}

fn unknown(check: &'static str, why: &str) -> Finding {
    Finding {
        check,
        status: Status::Unknown,
        detail: why.to_owned(),
    }
}

/// Where [`effective_memory_limit`] found its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    CgroupV2,
    CgroupV1,
    HostMemory,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CgroupV2 => "cgroup-v2",
            Self::CgroupV1 => "cgroup-v1",
            Self::HostMemory => "host-memory",
        }
    }
}

/// The first numeric limit in `file` from `rel` up to `base` (a parent slice may hold it while
/// the leaf says `max`); values from 2^62 up are the kernel's "no limit" (#2683).
fn limit_up(base: &Path, rel: &str, file: &str) -> Option<u64> {
    let mut cur = Some(Path::new(rel.trim().trim_start_matches('/')));
    while let Some(r) = cur {
        if let Some(n) = read(&base.join(r).join(file)).and_then(|t| t.trim().parse::<u64>().ok()) {
            if n < 1 << 62 {
                return Some(n);
            }
        }
        cur = r.parent();
    }
    None
}

/// The effective memory limit in bytes and where it came from (#2683, geth `memlimit`): cgroup v2
/// `memory.max`, then cgroup v1 `memory.limit_in_bytes`, each walked up to the root, then
/// `MemTotal`. `/proc/meminfo` is read next to `proc_self`. Other OSes: `None`, as before.
pub fn effective_memory_limit(host: &Host) -> Option<(u64, Source)> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let cg = read(&host.proc_self.join("cgroup")).unwrap_or_default();
    let path = |pre: fn(&str) -> Option<&str>| cg.lines().find_map(pre).map(str::to_owned);
    if let Some(n) =
        path(|l| l.strip_prefix("0::")).and_then(|r| limit_up(&host.cgroup_root, &r, "memory.max"))
    {
        return Some((n, Source::CgroupV2));
    }
    let v1 = path(|l| {
        let mut f = l.splitn(3, ':');
        f.next()?;
        f.next()?.split(',').any(|c| c == "memory").then_some(())?;
        f.next()
    });
    if let Some(n) = v1.and_then(|r| {
        limit_up(
            &host.cgroup_root.join("memory"),
            &r,
            "memory.limit_in_bytes",
        )
    }) {
        return Some((n, Source::CgroupV1));
    }
    let info = read(&host.proc_self.parent()?.join("meminfo"))?;
    let kb: u64 = info
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    Some((kb << 10, Source::HostMemory))
}

fn cgroup_memory(host: &Host) -> Finding {
    const C: &str = "cgroup memory";
    let Some(rel) = read(&host.proc_self.join("cgroup")).and_then(|t| {
        t.lines()
            .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
    }) else {
        return unknown(C, "no cgroup v2 membership in /proc/self/cgroup");
    };
    let dir = host.cgroup_root.join(rel.trim().trim_start_matches('/'));
    match read(&dir.join("memory.max")).map(|v| v.trim().to_owned()) {
        None => unknown(C, "memory.max of the cgroup is not readable"),
        Some(v) if v == "max" => ok(C, "no limit".into()),
        Some(v) => match v.parse::<u64>() {
            Err(_) => unknown(C, "memory.max is not a number"),
            Ok(n) if n < CGROUP_MEMORY_MIN => Finding {
                check: C,
                status: Status::Fail,
                detail: format!("limit {n} bytes < {CGROUP_MEMORY_MIN}: give the container at least 2 GiB ({CGROUP_MEMORY_RECOMMENDED} recommended) or lower --cache"),
            },
            Ok(n) if n < CGROUP_MEMORY_RECOMMENDED => Finding {
                check: C,
                status: Status::Warn,
                detail: format!("limit {n} bytes < {CGROUP_MEMORY_RECOMMENDED} recommended for a long sync"),
            },
            Ok(n) => ok(C, format!("limit {n} bytes")),
        },
    }
}

/// The datadir, or its nearest existing ancestor when it is not made yet.
fn existing(p: &Path) -> Option<&Path> {
    p.ancestors().find(|a| a.exists())
}

fn disk(cfg: &Config, host: &Host) -> Finding {
    const C: &str = "disk headroom";
    let Some(at) = existing(&cfg.datadir) else {
        return unknown(C, "no existing directory on the datadir path");
    };
    let Ok((total, free)) = (host.space)(at) else {
        return unknown(
            C,
            "free space of the datadir filesystem cannot be read (df)",
        );
    };
    let Some(wm) = crate::disk::DiskWatermark::from_limits(total, &cfg.limits) else {
        return Finding {
            check: C,
            status: Status::Fail,
            detail: "limits.disk_*: exit < stop < resume does not hold".into(),
        };
    };
    if free < wm.stop_below() {
        return Finding {
            check: C,
            status: Status::Fail,
            detail: format!(
                "{free} bytes free < the import stop line {}: free space or move the datadir",
                wm.stop_below()
            ),
        };
    }
    if free < wm.resume_above() {
        return Finding {
            check: C,
            status: Status::Warn,
            detail: format!(
                "{free} bytes free, below the resume line {}: import may stop soon",
                wm.resume_above()
            ),
        };
    }
    ok(
        C,
        format!("{free} of {total} bytes free on {}", at.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nofile_need_sums_the_caps_and_the_margin() {
        // 50 peers + 16 segment readers + 256 HTTP + 128 WS + margin
        assert_eq!(
            nofile_need(&Config::default()),
            50 + 16 + 256 + 128 + NOFILE_MARGIN
        );
    }

    #[test]
    fn raise_goes_to_the_hard_limit_once() {
        let set = std::cell::Cell::new(0);
        let r = raise_with(
            || (Some(1024), Some(524_288)),
            |to| {
                set.set(to);
                true
            },
        );
        let to = if cfg!(target_os = "macos") {
            10_240
        } else {
            524_288
        };
        assert_eq!(r, Some((1024, to)));
        assert_eq!(set.get(), to);
        // already at the hard limit, unreadable, or refused: no change reported
        assert_eq!(raise_with(|| (Some(4096), Some(4096)), |_| panic!()), None);
        assert_eq!(raise_with(|| (None, None), |_| panic!()), None);
        assert_eq!(raise_with(|| (Some(1024), Some(4096)), |_| false), None);
    }

    fn fixture(
        name: &str,
        limits: &str,
        map_count: &str,
        mem_max: Option<&str>,
    ) -> (PathBuf, Host) {
        let d = std::env::temp_dir().join(format!("xone-doctor-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (p, sys, cg) = (d.join("self"), d.join("sys"), d.join("cg"));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::create_dir_all(sys.join("vm")).unwrap();
        std::fs::write(p.join("limits"), limits).unwrap();
        std::fs::write(sys.join("vm/max_map_count"), map_count).unwrap();
        if let Some(m) = mem_max {
            std::fs::create_dir_all(cg.join("box")).unwrap();
            std::fs::write(p.join("cgroup"), "0::/box\n").unwrap();
            std::fs::write(cg.join("box/memory.max"), m).unwrap();
        }
        std::fs::create_dir_all(d.join("etc")).unwrap();
        std::fs::create_dir_all(d.join("run")).unwrap();
        std::fs::write(d.join("etc/os-release"), "ID=debian\nVERSION_ID=\"12\"\n").unwrap();
        (
            d.clone(),
            Host {
                proc_self: p,
                proc_sys: sys,
                cgroup_root: cg,
                space: |_| Ok((1 << 40, 1 << 39)),
                clock: || Clock {
                    synced: Some(true),
                    source: Some("chrony (test)".into()),
                    offset_s: Some(0.001),
                },
                root: d,
            },
        )
    }

    const HDR: &str = "Limit                     Soft Limit           Hard Limit           Units\n";

    #[test]
    fn a_restricted_container_gets_actionable_findings() {
        let limits = format!("{HDR}Max open files            1024                 1024                 files\nMax address space         1073741824           1073741824           bytes\n");
        let (d, host) = fixture("restricted", &limits, "16384\n", Some("1073741824\n"));
        let cfg = Config {
            datadir: d.join("data"),
            ..Config::default()
        };
        let f = check(&cfg, &host);
        let by = |c: &str| f.iter().find(|x| x.check == c).unwrap().clone();
        assert_eq!(by("open files").status, Status::Fail);
        assert!(by("open files").detail.contains("LimitNOFILE"));
        assert_eq!(by("address space").status, Status::Fail);
        assert!(by("address space").detail.contains("--db.max-size"));
        assert_eq!(by("vm.max_map_count").status, Status::Warn);
        assert_eq!(by("cgroup memory").status, Status::Fail);
        assert_eq!(by("disk headroom").status, Status::Ok);
        // nothing was created on the datadir path
        assert!(!cfg.datadir.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_roomy_host_passes_and_missing_fields_are_unknown() {
        let limits = format!("{HDR}Max open files            1048576              1048576              files\nMax address space         unlimited            unlimited            bytes\n");
        let (d, host) = fixture("roomy", &limits, "262144\n", Some("max\n"));
        let cfg = Config {
            datadir: d.clone(),
            ..Config::default()
        };
        assert!(
            check(&cfg, &host).iter().all(|f| f.status == Status::Ok),
            "{:?}",
            check(&cfg, &host)
        );
        // a platform without procfs, cgroup v2 or df: every check is unknown, none guessed
        let bare = Host {
            proc_self: d.join("nope"),
            proc_sys: d.join("nope"),
            cgroup_root: d.join("nope"),
            space: |_| Err(std::io::Error::other("no df")),
            clock: Clock::default,
            root: "/nonexistent-root".into(),
        };
        assert!(check(&cfg, &bare)
            .iter()
            .all(|f| f.status == Status::Unknown));
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod cache_default_tests {
    use super::*;

    #[test]
    fn the_cache_default_follows_the_cgroup_limit() {
        use crate::config::default_cache_mb as c;
        assert_eq!(c(None), 4096);
        assert_eq!(c(Some(1 << 30)), 256);
        assert_eq!(c(Some(2 << 30)), 512);
        assert_eq!(c(Some(64 << 30)), 4096);
        let d = std::env::temp_dir().join(format!("xone-cg-{}", std::process::id()));
        let (p, cg) = (d.join("proc"), d.join("cg"));
        std::fs::create_dir_all(&p).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(cg.join("box")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(p.join("cgroup"), "0::/box\n").unwrap_or_else(|e| panic!("{e}"));
        let host = Host {
            proc_self: p,
            proc_sys: d.join("sys"),
            cgroup_root: cg.clone(),
            space: |_| Ok((1, 1)),
            clock: Clock::default,
            root: "/nonexistent-root".into(),
        };
        let lim = |h: &Host| effective_memory_limit(h).map(|(l, _)| l);
        std::fs::write(cg.join("box/memory.max"), "2147483648\n").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c(lim(&host)), 512);
        std::fs::write(cg.join("box/memory.max"), "max\n").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c(lim(&host)), 4096);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    /// #643: unsynchronised and far-off clocks are reported; a healthy one is ok; nothing known
    /// is unknown, not guessed.
    #[test]
    fn clock_states() {
        let f = |synced, offset_s| {
            clock_finding(&Clock {
                synced,
                source: Some("chrony (x)".into()),
                offset_s,
            })
            .status
        };
        assert_eq!(f(Some(false), None), Status::Fail);
        assert_eq!(f(Some(true), Some(2.0)), Status::Fail);
        assert_eq!(f(Some(true), Some(-0.5)), Status::Warn);
        assert_eq!(f(Some(true), Some(0.01)), Status::Ok);
        assert_eq!(f(Some(true), None), Status::Ok);
        assert_eq!(f(None, None), Status::Unknown);
    }
}

#[cfg(test)]
mod os_tests {
    use super::*;

    #[test]
    fn os_and_reboot_states() {
        let d = std::env::temp_dir().join(format!("xone-os678-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("etc")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(d.join("run")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(os_finding(&d.join("none")).status, Status::Unknown);
        let os = |t: &str| {
            std::fs::write(d.join("etc/os-release"), t).unwrap_or_else(|e| panic!("{e}"));
            os_finding(&d).status
        };
        assert_eq!(os("ID=ubuntu\nVERSION_ID=\"24.04\"\n"), Status::Ok);
        assert_eq!(os("ID=debian\nVERSION_ID=\"11\"\n"), Status::Warn);
        assert_eq!(os("ID=arch\n"), Status::Warn);
        assert_eq!(reboot_finding(&d).status, Status::Ok);
        std::fs::create_dir_all(d.join("var/lib/update-notifier"))
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(
            d.join("var/lib/update-notifier/updates-available"),
            "\n3 updates can be applied\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let f = reboot_finding(&d);
        assert!(
            f.status == Status::Ok && f.detail.contains("3 updates"),
            "{f:?}"
        );
        std::fs::write(d.join("run/reboot-required"), "").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(d.join("run/reboot-required.pkgs"), "linux-image\n")
            .unwrap_or_else(|e| panic!("{e}"));
        let f = reboot_finding(&d);
        assert!(
            f.status == Status::Warn && f.detail.contains("linux-image"),
            "{f:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod memory_limit_tests {
    use super::*;

    /// A fake `/proc/self`, `/proc/meminfo` and cgroup root.
    fn host(name: &str, cgroup: &str, files: &[(&str, &str)]) -> Host {
        let d = std::env::temp_dir().join(format!("xone-memlim-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("self")).unwrap();
        std::fs::write(d.join("self/cgroup"), cgroup).unwrap();
        std::fs::write(
            d.join("meminfo"),
            "MemTotal:        4194304 kB\nMemFree: 1 kB\n",
        )
        .unwrap();
        for (f, v) in files {
            let p = d.join("cg").join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, v).unwrap();
        }
        Host {
            proc_self: d.join("self"),
            proc_sys: d.join("sys"),
            cgroup_root: d.join("cg"),
            space: |_| Ok((1, 1)),
            clock: Clock::default,
            root: "/nonexistent-root".into(),
        }
    }

    #[test]
    fn limit_sources() {
        let g = 1u64 << 30;
        let v2 = "0::/a.slice/b.service\n";
        let h = host(
            "v2leaf",
            v2,
            &[("a.slice/b.service/memory.max", "3221225472\n")],
        );
        assert_eq!(effective_memory_limit(&h), Some((3 * g, Source::CgroupV2)));
        // leaf is max, the parent slice holds the limit
        let h = host(
            "v2parent",
            v2,
            &[
                ("a.slice/b.service/memory.max", "max\n"),
                ("a.slice/memory.max", "2147483648\n"),
            ],
        );
        assert_eq!(effective_memory_limit(&h), Some((2 * g, Source::CgroupV2)));
        let h = host(
            "v1",
            "4:cpu:/x\n3:cpu,memory:/m/n\n",
            &[
                ("memory/m/n/memory.limit_in_bytes", "9223372036854771712\n"),
                ("memory/m/memory.limit_in_bytes", "1073741824\n"),
            ],
        );
        assert_eq!(effective_memory_limit(&h), Some((g, Source::CgroupV1)));
        // unlimited everywhere: host memory
        let h = host(
            "free",
            v2,
            &[
                ("a.slice/b.service/memory.max", "max\n"),
                ("a.slice/memory.max", "max\n"),
            ],
        );
        assert_eq!(
            effective_memory_limit(&h),
            Some((4 * g, Source::HostMemory))
        );
        let h = host("nothing", "", &[]);
        assert_eq!(
            effective_memory_limit(&h).map(|x| x.1),
            Some(Source::HostMemory)
        );
        // 4 GB host: default 1024, --cache 8192 lowered to 1365, 1000 kept
        assert_eq!(crate::config::default_cache_mb(Some(4 * g)), 1024);
        assert_eq!(crate::config::capped_cache_mb(8192, 4 * g), Some(1365));
        assert_eq!(crate::config::capped_cache_mb(1000, 4 * g), None);
    }
}
