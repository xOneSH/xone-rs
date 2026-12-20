//! `xone engine replay <record.jsonl>`: feeds the `engine_*` calls recorded by
//! `--debug.engine-record` to a node started on a COPY of a datadir, and compares each response
//! with the recorded one.
//!
//! The node runs as a child process of this command with the global flags given before `engine`
//! (`xone --chain hoodi --datadir /copy --authrpc.port 18551 engine replay rec.jsonl`), so the
//! calls go through the same Engine API path a consensus client uses. Nothing is intercepted. The
//! datadir must not be in use: a live node holds `<datadir>/xone/LOCK`, and this command refuses
//! it before any child starts. Use a copy of the datadir taken while the node was stopped, and
//! free ports (`--authrpc.port`, `--http.port`, `--port`) if a node runs on this host.

use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    path::Path,
    process::{Child, Command, ExitCode, Stdio},
    time::{Duration, Instant},
};

use clap::ArgMatches;
use serde_json::{json, Value};
use xone_node::{
    rpc_follow::{Endpoint, Http},
    services::rpc::{authrpc_jwt_path, load_authrpc_jwt_secret},
};

use super::fail;
use crate::GuardedSpawn;

/// One recorded exchange: `seq` is the 1-based line number in the file.
#[derive(Debug, PartialEq)]
struct Rec {
    seq: usize,
    method: String,
    params: Value,
    response: Value,
}

/// The `engine_*` lines of a record file, up to line `to`.
fn load(text: &str, to: Option<usize>) -> Result<Vec<Rec>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let seq = i + 1;
        if to.is_some_and(|t| seq > t) {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).map_err(|e| format!("line {seq}: {e}"))?;
        let method = v
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("line {seq}: no method"))?;
        let response = v.get("response").cloned().ok_or_else(|| {
            format!("line {seq}: no response (not an --debug.engine-record file)")
        })?;
        out.push(Rec {
            seq,
            method: method.to_owned(),
            params: v.get("params").cloned().unwrap_or(Value::Null),
            response,
        });
    }
    Ok(out)
}

/// A JSON-RPC response as `Http::call` returns it: the result, or the error as
/// `<method>: <message>`.
fn outcome(method: &str, response: &Value) -> Result<Value, String> {
    if let Some(e) = response.get("error") {
        let msg = e.get("message").and_then(Value::as_str).unwrap_or("error");
        return Err(format!("{method}: {msg}"));
    }
    response
        .get("result")
        .cloned()
        .ok_or_else(|| format!("{method}: no result"))
}

/// A report line when the answer differs from the recorded one.
fn diff(r: &Rec, got: &Result<Value, String>) -> Option<String> {
    let want = outcome(&r.method, &r.response);
    if &want == got {
        return None;
    }
    let show = |x: &Result<Value, String>| {
        let s = match x {
            Ok(v) => v.to_string(),
            Err(e) => e.clone(),
        };
        s.chars().take(300).collect::<String>()
    };
    Some(format!(
        "seq {} {}: recorded {}, now {}",
        r.seq,
        r.method,
        show(&want),
        show(got)
    ))
}

/// Whether another process holds the datadir's lock. A missing lock file means a new datadir.
fn in_use(datadir: &Path) -> bool {
    match OpenOptions::new()
        .write(true)
        .open(datadir.join("xone").join("LOCK"))
    {
        Ok(f) => matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        Err(_) => false,
    }
}

/// Whether something already listens on the Engine API address. The replay node must be the only
/// answer there: a copied datadir shares its JWT secret with the live node.
fn port_busy(addr: &str, port: u16) -> bool {
    std::net::TcpStream::connect((addr, port)).is_ok()
}

/// The arguments before the `engine` subcommand: the node flags the child starts with.
fn node_args(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    args.into_iter()
        .skip(1)
        .take_while(|a| a != "engine")
        .collect()
}

pub fn engine(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let Some(("replay", s)) = m.subcommand() else {
        return fail("xone engine: expected `replay`");
    };
    match replay(s, cfg) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(1),
        Err(e) => fail(e),
    }
}

/// Stops the child on every exit: SIGTERM, then a kill after 30 s.
struct Node(Child);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(self.0.id().to_string())
            .guarded_status();
        let end = Instant::now() + Duration::from_secs(30);
        while Instant::now() < end {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn replay(s: &ArgMatches, cfg: &xone_node::Config) -> Result<usize, String> {
    let path = s.get_one::<String>("record").map_or("", String::as_str);
    let to = s
        .get_one::<String>("to")
        .map(|t| t.parse::<usize>().map_err(|e| format!("--to: {e}")))
        .transpose()?;
    let recs = load(
        &std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?,
        to,
    )?;
    if recs.is_empty() {
        return Err(format!("{path}: no recorded calls"));
    }
    if cfg.mining.mine {
        return Err("replay does not run with --mine".into());
    }
    if in_use(&cfg.datadir) {
        return Err(format!(
            "datadir {} is in use by another process; replay needs a stopped copy",
            cfg.datadir.display()
        ));
    }
    if port_busy(&cfg.authrpc.addr.to_string(), cfg.authrpc.port) {
        return Err(format!(
            "{}:{} already accepts connections; pass a free --authrpc.port so the replay cannot reach another node",
            cfg.authrpc.addr, cfg.authrpc.port
        ));
    }
    let jwt_path = authrpc_jwt_path(cfg, cfg.ethereum_chain.is_some())
        .ok_or("the Engine API needs --authrpc.jwtsecret on this chain")?;
    std::fs::create_dir_all(&cfg.datadir).map_err(|e| format!("{}: {e}", cfg.datadir.display()))?;
    let log_path = cfg.datadir.join("engine-replay.log");
    let log = File::create(&log_path).map_err(|e| format!("{}: {e}", log_path.display()))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new(exe);
    child
        .args(node_args(std::env::args_os()))
        .env("XONE_NODISCOVER", "true")
        .env("XONE_MAXPEERS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
        .stderr(Stdio::from(log));
    let mut node = Node(
        child
            .guarded_spawn()
            .map_err(|e| format!("start the node: {e}"))?,
    );
    let url = format!("http://{}:{}/", cfg.authrpc.addr, cfg.authrpc.port);
    let end = Instant::now() + Duration::from_secs(120);
    let ready = || -> Result<Http, String> {
        let jwt = load_authrpc_jwt_secret(&jwt_path)?;
        let h = Http::new(&url, Some(jwt))?;
        h.call("eth_chainId", json!([]))?;
        Ok(h)
    };
    let http = loop {
        if let Some(st) = node.0.try_wait().map_err(|e| e.to_string())? {
            return Err(format!(
                "the node exited ({st}); see {}",
                log_path.display()
            ));
        }
        match ready() {
            Ok(h) => break h,
            Err(e) if Instant::now() > end => {
                return Err(format!("the Engine API did not answer in 120 s: {e}"))
            }
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    };
    let mut diffs = 0;
    for r in &recs {
        let got = http.call(&r.method, r.params.clone());
        if let Some(d) = diff(r, &got) {
            println!("{d}");
            diffs += 1;
        }
    }
    println!("replayed {} calls, {diffs} differ", recs.len());
    Ok(diffs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REC: &str = concat!(
        r#"{"t":1,"ms":2,"method":"engine_newPayloadV3","params":[1],"response":{"jsonrpc":"2.0","id":1,"result":{"status":"VALID"}}}"#,
        "\n\n",
        r#"{"t":3,"ms":2,"method":"engine_forkchoiceUpdatedV3","params":[2],"response":{"jsonrpc":"2.0","id":1,"error":{"code":-38003,"message":"bad"}}}"#,
        "\n",
    );

    #[test]
    fn load_keeps_order_and_honours_to() {
        let all = load(REC, None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!((all[0].seq, all[1].seq), (1, 3));
        assert_eq!(load(REC, Some(1)).unwrap().len(), 1);
        assert!(load(r#"{"method":"engine_x"}"#, None).is_err());
    }

    #[test]
    fn diff_names_the_first_changed_response() {
        let r = load(REC, None).unwrap();
        let same = Ok(json!({"status":"VALID"}));
        assert_eq!(diff(&r[0], &same), None);
        let d = diff(&r[0], &Ok(json!({"status":"SYNCING"}))).unwrap();
        assert!(d.starts_with("seq 1 engine_newPayloadV3: recorded "), "{d}");
        assert_eq!(
            diff(&r[1], &Err("engine_forkchoiceUpdatedV3: bad".into())),
            None
        );
        assert!(diff(&r[1], &Ok(json!(null))).is_some());
    }

    #[test]
    fn a_listening_port_is_busy() {
        // The socket holds its port for the whole test: bound but not listening, a connect is
        // refused; listening, it is accepted. Freeing the port between the two checks let a
        // parallel test bind it and made the "free" check fail.
        use socket2::{Domain, Socket, Type};
        let s = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        let any: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        s.bind(&any.into()).unwrap();
        let port = s.local_addr().unwrap().as_socket().unwrap().port();
        assert!(!port_busy("127.0.0.1", port));
        s.listen(1).unwrap();
        assert!(port_busy("127.0.0.1", port));
    }

    #[test]
    fn a_locked_datadir_is_in_use() {
        let _no_spawn = crate::no_spawns_during_test();
        let d = std::env::temp_dir().join(format!("xone-engine-replay-{}", std::process::id()));
        std::fs::create_dir_all(d.join("xone")).unwrap();
        assert!(!in_use(&d));
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(d.join("xone").join("LOCK"))
            .unwrap();
        assert!(!in_use(&d));
        f.try_lock().unwrap();
        assert!(in_use(&d));
        drop(f);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_child_gets_the_flags_before_engine() {
        let a = ["xone", "--datadir", "/c", "engine", "replay", "r"].map(OsString::from);
        assert_eq!(node_args(a), ["--datadir", "/c"].map(OsString::from));
    }
}
