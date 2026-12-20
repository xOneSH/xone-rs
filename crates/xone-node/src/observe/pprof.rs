//! `--pprof`: a profiling listener, loopback by default (`--pprof.addr 127.0.0.1`,
//! `--pprof.port 6060`, as geth). `GET /debug/pprof/profile?seconds=N` samples the CPU of every
//! thread for N seconds (default 30, 1 to 300) at 100 Hz and answers the `profile.proto` that
//! `go tool pprof` reads. One profile runs at a time; another request meanwhile gets 429.
//! `/debug/pprof/heap` answers a pprof heap profile (in-use bytes) when the binary installs
//! a heap profiler ([`set_heap_profiler`]: jemalloc in a `profiling` build); the first request
//! turns sampling on and waits `seconds` (default 30) before the dump. Without one it answers 501.
//! `--pprof.push.url` ([`PprofPusher`]) pushes a CPU profile every interval, and the heap profile
//! when sampling is on, to a Pyroscope-compatible `/ingest`.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc, OnceLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::lifecycle::{Service, ServiceError};

/// Sampling rate of a CPU profile (geth `runtime.SetCPUProfileRate` default is 100 Hz too).
const HZ: i32 = 100;
const DEFAULT_SECS: u64 = 30;
const MAX_SECS: u64 = 300;

pub struct PprofServer {
    addr: String,
    port: u16,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
    bound: Option<SocketAddr>,
}

impl PprofServer {
    pub fn new(addr: &str, port: u16) -> Self {
        Self {
            addr: addr.to_owned(),
            port,
            stop: Arc::default(),
            th: None,
            bound: None,
        }
    }

    /// The bound address once started (port 0 picks one).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.bound
    }
}

/// An allocator heap profiler the binary installs.
pub trait HeapProfiler: Send + Sync {
    /// Whether allocation sampling is on.
    fn active(&self) -> bool;
    /// Turns allocation sampling on; it stays on.
    fn activate(&self) -> Result<(), String>;
    /// The in-use heap as `profile.proto` bytes.
    fn dump(&self) -> Result<Vec<u8>, String>;
}

static HEAP: OnceLock<Box<dyn HeapProfiler>> = OnceLock::new();

/// Installs the heap profiler once; later calls are ignored.
pub fn set_heap_profiler(p: Box<dyn HeapProfiler>) {
    let _ = HEAP.set(p);
}

fn heap() -> Option<&'static dyn HeapProfiler> {
    HEAP.get().map(|b| b.as_ref())
}

/// A heap profile; `None` when no profiler is installed. When sampling is off, it is turned on
/// and the dump waits `secs` (ending early on `stop`), so the profile holds that window.
pub fn heap_profile(secs: u64, stop: &AtomicBool) -> Option<Result<Vec<u8>, String>> {
    let h = heap()?;
    Some((|| {
        if !h.active() {
            h.activate()?;
            let end = Instant::now() + Duration::from_secs(secs);
            while Instant::now() < end && !stop.load(SeqCst) {
                thread::sleep(Duration::from_millis(20));
            }
        }
        h.dump()
    })())
}

/// `--pprof.push.*`: where and how often profiles are pushed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushCfg {
    pub url: String,
    pub interval_secs: u64,
    /// `{k=v,...}` labels of the application name (network, role, version).
    pub labels: Vec<(String, String)>,
    /// `--pprof.push.allow-plaintext`: send `XONE_PPROF_PUSH_AUTH` over `http://` to a
    /// non-loopback host (with a WARN). False refuses the start.
    pub allow_plaintext: bool,
}

/// The environment variable whose value is sent verbatim as the `Authorization` header of a
/// push (for example `Bearer <token>` or `Basic <base64>`); credentials never come from flags.
pub const PUSH_AUTH_ENV: &str = "XONE_PPROF_PUSH_AUTH";

fn urlenc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// One Pyroscope `POST <url>/ingest?name=..&from=..&until=..&format=pprof` with the profile as the
/// `profile` part of a multipart form. The answer must be 2xx.
pub fn push_profile(
    cfg: &PushCfg,
    auth: Option<&str>,
    from: u64,
    until: u64,
    profile: &[u8],
) -> Result<(), String> {
    let t = super::wire::parse_target(&cfg.url, ["https", "http"], "/")?;
    let labels: Vec<String> = cfg.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let name = format!("xone{{{}}}", labels.join(","));
    let base = t.path.trim_end_matches('/');
    let path = format!(
        "{base}/ingest?name={}&from={from}&until={until}&spyName=xone&format=pprof",
        urlenc(&name)
    );
    let boundary = "xone-pprof-7f3a9c";
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"profile\"; filename=\"profile.pprof\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(profile);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let (mut s, _) =
        super::wire::connect(&t, true, Duration::from_secs(10)).map_err(|e| e.to_string())?;
    let auth = auth
        .map(|a| format!("Authorization: {a}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\n{auth}Content-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        t.authority(),
        body.len()
    );
    s.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(&body).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let _ = (&mut s).take(64 << 10).read_to_end(&mut raw);
    let line = String::from_utf8_lossy(&raw);
    let line = line.lines().next().unwrap_or("");
    match line.split(' ').nth(1) {
        Some(c) if c.starts_with('2') => Ok(()),
        _ => Err(format!("push answered `{line}`")),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Pushes a CPU profile of each interval, then the heap profile when sampling is on.
/// A failed push is logged and the next interval runs.
pub struct PprofPusher {
    cfg: PushCfg,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
}

impl PprofPusher {
    pub fn new(cfg: PushCfg) -> Self {
        Self {
            cfg,
            stop: Arc::default(),
            th: None,
        }
    }
}

impl Service for PprofPusher {
    fn name(&self) -> &str {
        "pprof-push"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let t = super::wire::parse_target(&self.cfg.url, ["https", "http"], "/")
            .map_err(|e| ServiceError(format!("--pprof.push.url: {e}")))?;
        let (cfg, stop) = (self.cfg.clone(), self.stop.clone());
        let auth = std::env::var(PUSH_AUTH_ENV).ok().filter(|v| !v.is_empty());
        if auth.is_some() && !t.tls {
            crate::endpoints::guard_secret_in_clear(
                "pprof.push",
                &t.host,
                self.cfg.allow_plaintext,
            )
            .map_err(ServiceError)?;
        }
        let th = thread::Builder::new()
            .name("pprof-push".into())
            .spawn(move || {
                let mut said = false;
                while !stop.load(SeqCst) {
                    let from = unix_now();
                    let cpu = cpu_profile(cfg.interval_secs, &stop);
                    if stop.load(SeqCst) {
                        return;
                    }
                    let until = unix_now();
                    let mut r =
                        cpu.and_then(|b| push_profile(&cfg, auth.as_deref(), from, until, &b));
                    if r.is_ok() && heap().is_some_and(|h| h.active()) {
                        if let Some(h) = heap_profile(0, &stop) {
                            r = h
                                .and_then(|b| push_profile(&cfg, auth.as_deref(), from, until, &b));
                        }
                    }
                    match r {
                        Err(e) if !said => {
                            eprintln!("pprof: push failed: {e} (said once until it works again)");
                            said = true;
                        }
                        Ok(()) => said = false,
                        Err(_) => {}
                    }
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, SeqCst);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

fn reply(s: &mut TcpStream, code: &str, ctype: &str, body: &[u8]) {
    let _ = write!(
        s,
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(body);
}

/// `seconds=N` of a query string; default 30, at most 300, `Err` on a bad value.
fn seconds(query: &str) -> Result<u64, String> {
    match query.split('&').find_map(|kv| kv.strip_prefix("seconds=")) {
        None => Ok(DEFAULT_SECS),
        Some(v) => match v.parse::<u64>() {
            Ok(n) if (1..=MAX_SECS).contains(&n) => Ok(n),
            _ => Err(format!("seconds={v}: 1 to {MAX_SECS}\n")),
        },
    }
}

/// A CPU profile of `secs` seconds as `profile.proto` bytes; ends early when `stop` is set.
pub fn cpu_profile(secs: u64, stop: &AtomicBool) -> Result<Vec<u8>, String> {
    use pprof::protos::Message;
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(HZ)
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .map_err(|e| e.to_string())?;
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end && !stop.load(SeqCst) {
        thread::sleep(Duration::from_millis(20));
    }
    let report = guard.report().build().map_err(|e| e.to_string())?;
    let profile = report.pprof().map_err(|e| e.to_string())?;
    Ok(profile.encode_to_vec())
}

/// The longest `debug_cpuProfile` that blocks the request (the C3 deadline is 30 s); longer runs
/// use `debug_startCPUProfile` and `debug_stopCPUProfile`.
pub const RPC_MAX_SECS: u64 = 25;

/// A profile started by `debug_startCPUProfile`: its stop flag, output file and sampler thread.
type Active = (Arc<AtomicBool>, String, JoinHandle<Result<Vec<u8>, String>>);

fn write_profile(file: &str, bytes: &[u8]) -> Result<(), xone_rpc::types::RpcError> {
    std::fs::write(file, bytes)
        .map_err(|e| xone_rpc::types::RpcError::server(format!("{file}: {e}")))
}

/// geth `debug_cpuProfile(file, nsec)`, `debug_startCPUProfile(file)` and `debug_stopCPUProfile()`
/// over the same sampler as `--pprof`: a `profile.proto` file `go tool pprof` reads,
/// written on the node's host. Registered only where the `debug` namespace is served.
pub fn register_rpc(reg: &mut xone_rpc::server::Registry) {
    use serde_json::Value;
    use std::sync::Mutex;
    use xone_rpc::{server::Cost, types::RpcError};
    let active: Arc<Mutex<Option<Active>>> = Arc::default();
    let busy = |a: &Mutex<Option<Active>>| {
        a.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    };
    let a = active.clone();
    reg.add("debug_cpuProfile", Cost::C3, move |c, p| {
        let file = p.str(0)?;
        let secs = p
            .opt(1)
            .and_then(Value::as_u64)
            .filter(|s| (1..=RPC_MAX_SECS).contains(s))
            .ok_or_else(|| {
                RpcError::invalid_params(format!(
                    "nsec must be 1 to {RPC_MAX_SECS}; use debug_startCPUProfile for longer"
                ))
            })?;
        if busy(&a) {
            return Err(RpcError::server("CPU profiling already in progress"));
        }
        let bytes = cpu_profile(secs, c.cancel).map_err(RpcError::server)?;
        write_profile(file, &bytes)?;
        Ok(Value::Null)
    });
    let a = active.clone();
    reg.add("debug_startCPUProfile", Cost::C0, move |_, p| {
        let file = p.str(0)?.to_owned();
        let mut g = a.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_some() {
            return Err(RpcError::server("CPU profiling already in progress"));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        // a forgotten profile ends after a day, as a bound on the sampler thread
        let th = thread::Builder::new()
            .name("rpc-cpuprofile".into())
            .spawn(move || cpu_profile(86_400, &s2))
            .map_err(|e| RpcError::server(e.to_string()))?;
        *g = Some((stop, file, th));
        Ok(Value::Null)
    });
    let a = active;
    reg.add("debug_stopCPUProfile", Cost::C1, move |_, _| {
        let taken = a
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some((stop, file, th)) = taken else {
            return Err(RpcError::server("CPU profiling not in progress"));
        };
        stop.store(true, SeqCst);
        let bytes = th
            .join()
            .map_err(|_| RpcError::server("profiler thread panicked"))?
            .map_err(RpcError::server)?;
        write_profile(&file, &bytes)?;
        Ok(Value::Null)
    });
}

/// Connections served at once.
const MAX_CONNS: usize = 8;
/// Whole time a client has to send the request head.
const HEAD_DEADLINE: Duration = Duration::from_secs(2);

fn serve_one(mut s: TcpStream, busy: &AtomicBool, stop: &AtomicBool) {
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let deadline = std::time::Instant::now() + HEAD_DEADLINE;
    let mut buf = [0u8; 2048];
    let mut n = 0;
    // the whole head: the Host header is checked
    while n < buf.len() && !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match s.read(&mut buf[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    let head = String::from_utf8_lossy(&buf[..n]);
    let text = "text/plain; charset=utf-8";
    if !crate::endpoints::host_header_is_local(&head) {
        return reply(&mut s, "403 Forbidden", text, b"invalid host\n");
    }
    let line = head.split("\r\n").next().unwrap_or("");
    let mut p = line.split(' ');
    let (method, target) = (p.next().unwrap_or(""), p.next().unwrap_or(""));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("GET", "/debug/pprof" | "/debug/pprof/") => reply(
            &mut s,
            "200 OK",
            text,
            b"profile: CPU profile, /debug/pprof/profile?seconds=N (1-300, default 30), profile.proto for go tool pprof\nheap: in-use heap, /debug/pprof/heap?seconds=N (the first request turns sampling on and waits N s; 501 without a heap profiler)\n",
        ),
        ("GET", "/debug/pprof/profile") => {
            let secs = match seconds(query) {
                Ok(n) => n,
                Err(e) => return reply(&mut s, "400 Bad Request", text, e.as_bytes()),
            };
            if busy.swap(true, SeqCst) {
                return reply(&mut s, "429 Too Many Requests", text, b"a profile is already running\n");
            }
            let r = cpu_profile(secs, stop);
            busy.store(false, SeqCst);
            match r {
                Ok(b) => reply(&mut s, "200 OK", "application/octet-stream", &b),
                Err(e) => reply(&mut s, "500 Internal Server Error", text, format!("{e}\n").as_bytes()),
            }
        }
        ("GET", "/debug/pprof/heap") => {
            let secs = match seconds(query) {
                Ok(n) => n,
                Err(e) => return reply(&mut s, "400 Bad Request", text, e.as_bytes()),
            };
            match heap_profile(secs, stop) {
                None => reply(
                    &mut s,
                    "501 Not Implemented",
                    text,
                    b"heap profiles need an allocator profiler, which this build does not have\n",
                ),
                Some(Ok(b)) => reply(&mut s, "200 OK", "application/octet-stream", &b),
                Some(Err(e)) => reply(&mut s, "500 Internal Server Error", text, format!("{e}\n").as_bytes()),
            }
        }
        _ => reply(&mut s, "404 Not Found", text, b"not found\n"),
    }
}

impl Service for PprofServer {
    fn name(&self) -> &str {
        "pprof"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let l = TcpListener::bind((self.addr.as_str(), self.port))
            .map_err(|e| ServiceError(format!("pprof bind {}:{}: {e}", self.addr, self.port)))?;
        crate::endpoints::warn_unless_loopback("pprof", &self.addr);
        l.set_nonblocking(true)
            .map_err(|e| ServiceError(e.to_string()))?;
        self.bound = l.local_addr().ok();
        if let Some(a) = self.bound {
            eprintln!("pprof: listening on http://{a}/debug/pprof/");
        }
        let stop = self.stop.clone();
        let th = thread::Builder::new()
            .name("pprof".into())
            .spawn(move || {
                let busy = Arc::new(AtomicBool::new(false));
                let slots = crate::endpoints::ConnSlots::new(MAX_CONNS);
                while !stop.load(SeqCst) {
                    match l.accept() {
                        Ok((s, _)) => {
                            // over the cap the stream is dropped, which closes it
                            let Some(slot) = slots.take() else { continue };
                            let _ = s.set_nonblocking(false);
                            let (busy, stop) = (busy.clone(), stop.clone());
                            let _ =
                                thread::Builder::new()
                                    .name("pprof-conn".into())
                                    .spawn(move || {
                                        let _slot = slot;
                                        serve_one(s, &busy, &stop);
                                    });
                        }
                        Err(_) => thread::sleep(Duration::from_millis(20)),
                    }
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, SeqCst);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(addr: SocketAddr, path: &str) -> (String, Vec<u8>) {
        get_as(addr, path, "localhost")
    }

    fn get_as(addr: SocketAddr, path: &str, host: &str) -> (String, Vec<u8>) {
        let mut s = TcpStream::connect(addr).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&out[..at]).into_owned();
        (head, out[at + 4..].to_vec())
    }

    #[test]
    fn seconds_are_bounded() {
        assert_eq!(seconds(""), Ok(30));
        assert_eq!(seconds("seconds=5"), Ok(5));
        assert!(seconds("seconds=0").is_err());
        assert!(seconds("seconds=301").is_err());
        assert!(seconds("seconds=x").is_err());
    }

    /// A one-second CPU profile of a busy thread decodes as `profile.proto` with samples.
    #[test]
    fn the_listener_serves_a_cpu_profile() {
        use pprof::protos::Message;
        let mut srv = PprofServer::new("127.0.0.1", 0);
        srv.start().unwrap();
        let a = srv.local_addr().unwrap();
        let spin = Arc::new(AtomicBool::new(true));
        let s2 = spin.clone();
        let busy = thread::spawn(move || {
            let mut x = 0u64;
            while s2.load(SeqCst) {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            x
        });
        let (head, body) = get(a, "/debug/pprof/profile?seconds=1");
        spin.store(false, SeqCst);
        let _ = busy.join();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let p = pprof::protos::Profile::decode(body.as_slice()).unwrap();
        assert!(!p.sample.is_empty());
        assert!(!p.sample_type.is_empty());
        assert!(get(a, "/debug/pprof/profile?seconds=0")
            .0
            .starts_with("HTTP/1.1 400"));
        assert!(get(a, "/debug/pprof/heap").0.starts_with("HTTP/1.1 501"));
        assert!(get(a, "/debug/pprof/").0.starts_with("HTTP/1.1 200"));
        assert!(get(a, "/other").0.starts_with("HTTP/1.1 404"));
        // DNS rebinding
        assert!(get_as(a, "/debug/pprof/", "attacker.example")
            .0
            .starts_with("HTTP/1.1 403"));
        srv.stop();
    }

    /// a push is a Pyroscope `/ingest` with the labelled name, the window, the
    /// `Authorization` value verbatim and the profile in the `profile` part; a non-2xx answer fails.
    #[test]
    fn push_sends_a_pyroscope_ingest() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        thread::spawn(move || {
            for (k, s) in l.incoming().flatten().enumerate() {
                let mut s = s;
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(n) = s.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.ends_with(b"--\r\n") {
                        break;
                    }
                }
                seen2
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                let code = if k == 0 { "200 OK" } else { "401 Unauthorized" };
                let _ = write!(s, "HTTP/1.1 {code}\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let cfg = PushCfg {
            url: format!("http://{a}/pyro/"),
            interval_secs: 1,
            labels: vec![
                ("network".into(), "1".into()),
                ("role".into(), "node".into()),
            ],
            allow_plaintext: true,
        };
        push_profile(&cfg, Some("Bearer t0k"), 10, 20, b"PROFILE").unwrap();
        let e = push_profile(&cfg, None, 10, 20, b"PROFILE").unwrap_err();
        assert!(e.contains("401"), "{e}");
        let got = seen.lock().unwrap().clone();
        assert!(got[0].starts_with(
            "POST /pyro/ingest?name=xone%7Bnetwork%3D1%2Crole%3Dnode%7D&from=10&until=20&spyName=xone&format=pprof HTTP/1.1"
        ), "{}", got[0]);
        assert!(got[0].contains("Authorization: Bearer t0k\r\n"));
        assert!(got[0].contains("name=\"profile\"") && got[0].contains("PROFILE"));
        assert!(!got[1].contains("Authorization"));
    }
}
