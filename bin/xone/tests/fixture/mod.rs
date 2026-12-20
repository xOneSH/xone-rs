//! A disposable `xone --dev` process for integration tests: the real binary, isolated
//! ports (all `:0`, read back from `--dev.connection-file`) and an own datadir, readiness with a
//! deadline, bounded logs on failure, and the child killed and reaped when the value is dropped
//! (also when the test panics). In-process `NodeBuilder` tests stay separate.
//!
//! ```ignore
//! mod fixture;
//! let node = fixture::DevNode::start("my-test", &[]).unwrap();
//! let id = node.rpc("eth_chainId", "[]");
//! ```
//! A test process killed with SIGKILL cannot run `Drop`; the child then outlives it (no
//! platform-independent parent-death signal in std).

#![allow(dead_code)]

use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// Bytes of the child's log kept in an error.
const LOG_TAIL: usize = 4096;

pub struct DevNode {
    child: Child,
    pub dir: PathBuf,
    pub datadir: PathBuf,
    pub http: String,
    pub ws: Option<String>,
    pub chain_id: u64,
}

fn tail(path: &std::path::Path) -> String {
    let b = std::fs::read(path).unwrap_or_default();
    let s = &b[b.len().saturating_sub(LOG_TAIL)..];
    String::from_utf8_lossy(s).into_owned()
}

impl DevNode {
    /// Starts `xone --dev` with `extra` flags and waits (30 s at most) until it serves.
    pub fn start(name: &str, extra: &[&str]) -> Result<Self, String> {
        Self::start_in(name, extra, None)
    }

    /// Like [`Self::start`], on an existing `datadir` when one is given (a resumed `--dev --dev.seed` chain).
    pub fn start_in(
        name: &str,
        extra: &[&str],
        existing: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("xone-fixture-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let (datadir, conn, log) = (
            existing.map_or_else(|| dir.join("data"), std::path::Path::to_path_buf),
            dir.join("connection.json"),
            dir.join("node.log"),
        );
        let logf = std::fs::File::create(&log).map_err(|e| e.to_string())?;
        let child = Command::new(env!("CARGO_BIN_EXE_xone"))
            .args(["--dev", "--datadir"])
            .arg(&datadir)
            .args([
                "--http.port",
                "0",
                "--ws",
                "--ws.port",
                "0",
                "--port",
                "0",
                "--authrpc.port",
                "0",
            ])
            .args(if extra.contains(&"--metrics.port") {
                &[][..]
            } else {
                &["--metrics.port", "0"][..]
            })
            .arg("--dev.connection-file")
            .arg(&conn)
            .args(extra)
            .stdin(Stdio::null())
            .stdout(logf.try_clone().map_err(|e| e.to_string())?)
            .stderr(logf)
            .spawn()
            .map_err(|e| format!("spawn xone: {e}"))?;
        let mut node = Self {
            child,
            dir,
            datadir,
            http: String::new(),
            ws: None,
            chain_id: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(t) = std::fs::read_to_string(&conn) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
                    node.http = v["endpoints"]["http"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    node.ws = v["endpoints"]["ws"].as_str().map(str::to_owned);
                    node.chain_id = v["chainId"].as_u64().unwrap_or_default();
                    if !node.http.is_empty() {
                        return Ok(node);
                    }
                }
            }
            if let Ok(Some(st)) = node.child.try_wait() {
                return Err(format!(
                    "xone exited with {st} before serving; log tail:\n{}",
                    tail(&log)
                ));
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "xone did not serve within 30 s; log tail:\n{}",
                    tail(&log)
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// `kill -9` the node and hand its datadir to the caller (moved out of the node's own directory).
    pub fn kill_keep(mut self) -> PathBuf {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // short: the IPC socket path (datadir/xone.ipc) must fit in SUN_LEN
        static K: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let keep = std::env::temp_dir().join(format!(
            "xk{}-{}",
            std::process::id(),
            K.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&keep);
        if std::fs::rename(&self.datadir, &keep).is_err() {
            return self.datadir.clone();
        }
        keep
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn log_tail(&self) -> String {
        tail(&self.dir.join("node.log"))
    }

    /// One JSON-RPC call over HTTP; returns the `result` (or the whole reply on error). A
    /// `-32005` refusal (the node's per-client rate bucket, which a test's own workers can empty)
    /// is asked again after the retry delay the node names, for 30 s at most.
    pub fn rpc(&self, method: &str, params: &str) -> serde_json::Value {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let v = self.rpc_once(method, params);
            if v["error"]["code"] != -32005 || Instant::now() > end {
                return v;
            }
            let secs = v["error"]["data"].as_f64().unwrap_or(1.0).clamp(0.1, 2.0);
            std::thread::sleep(Duration::from_secs_f64(secs));
        }
    }

    fn rpc_once(&self, method: &str, params: &str) -> serde_json::Value {
        let hostport = self
            .http
            .trim_start_matches("http://")
            .trim_end_matches('/');
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let mut s = TcpStream::connect(hostport).expect("connect rpc");
        s.set_read_timeout(Some(Duration::from_secs(30))).ok();
        write!(
            s,
            "POST / HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("write rpc");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("read rpc");
        let json = out.split("\r\n\r\n").nth(1).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(json).unwrap_or(serde_json::Value::Null);
        v.get("result").cloned().unwrap_or(v)
    }
}

impl Drop for DevNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
