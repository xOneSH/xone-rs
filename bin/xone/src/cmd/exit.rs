//! `xone exit --wait-for-restart-window [--min-idle <s>]` (#2304 / GAP-0449):
//! wait until the producer schedule has no own turn or epoch switch within `--min-idle` seconds,
//! then signal the running node with SIGTERM (or print the window with `--dry-run`).

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::{Duration, Instant},
};

use clap::ArgMatches;
use serde_json::{json, Value};

fn ipc_call(path: &Path, method: &str, timeout: Duration) -> Result<Value, String> {
    let mut s = UnixStream::connect(path).map_err(|e| format!("{}: {e}", path.display()))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": [],
    });
    let body = format!(
        "{req}
"
    );
    s.write_all(body.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut line = String::new();
    let mut reader = BufReader::new(s);
    reader
        .read_line(&mut line)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let v: Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("invalid json-rpc reply: {e}"))?;
    if let Some(err) = v.get("error") {
        return Err(format!("rpc error: {err}"));
    }
    v.get("result")
        .cloned()
        .ok_or_else(|| "missing result in json-rpc reply".to_owned())
}

fn parse_u64(m: &ArgMatches, name: &str) -> Result<u64, String> {
    let raw = m
        .get_one::<String>(name)
        .ok_or_else(|| format!("missing --{name}"))?;
    raw.parse::<u64>()
        .map_err(|_| format!("invalid --{name}: {raw}"))
}

fn resolve_ipc_path(m: &ArgMatches) -> PathBuf {
    if let Some(p) = m.get_one::<String>("ipcpath") {
        return PathBuf::from(p);
    }
    let datadir = m
        .get_one::<String>("datadir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("xone-data"));
    datadir.join("xone.ipc")
}

fn resolve_pid(m: &ArgMatches, reply: &Value, datadir: &Path) -> Result<u32, String> {
    if let Some(p) = m.get_one::<String>("pid") {
        let pid = p
            .parse::<u32>()
            .map_err(|_| format!("invalid --pid: {p}"))?;
        if pid == 0 {
            return Err("invalid --pid: 0".to_owned());
        }
        return Ok(pid);
    }
    if let Some(pid) = reply
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 0)
    {
        return Ok(pid);
    }
    let pid_file = datadir.join("xone.pid");
    if let Ok(raw) = std::fs::read_to_string(&pid_file) {
        if let Ok(pid) = raw.trim().parse::<u32>() {
            if pid > 0 {
                return Ok(pid);
            }
        }
    }
    Err("could not determine node pid (pass --pid or ensure xone.pid exists)".to_owned())
}

fn send_sigterm(pid: u32) -> Result<(), String> {
    let st = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .map_err(|e| format!("failed to invoke kill for pid {pid}: {e}"))?;
    if !st.success() {
        return Err(format!("kill -TERM {pid} exited with {st}"));
    }
    Ok(())
}

fn is_window_open(reply: &Value, min_idle: u64) -> Result<bool, String> {
    let validator = reply
        .get("validator")
        .and_then(Value::as_bool)
        .ok_or_else(|| "xone_restartWindow missing validator boolean".to_owned())?;
    if !validator {
        return Ok(true);
    }
    let idle = reply
        .get("idleSeconds")
        .and_then(Value::as_u64)
        .ok_or_else(|| "xone_restartWindow missing idleSeconds".to_owned())?;
    Ok(idle >= min_idle)
}

pub fn exit_cmd(m: &ArgMatches) -> ExitCode {
    let wait_window = m.get_flag("wait-for-restart-window");
    let min_idle = if wait_window {
        match parse_u64(m, "min-idle") {
            Ok(v) => v,
            Err(e) => return super::fail(e),
        }
    } else {
        0
    };
    let timeout_s = match parse_u64(m, "timeout") {
        Ok(v) => v,
        Err(e) => return super::fail(e),
    };
    let interval_ms = match m.get_one::<String>("interval") {
        Some(s) => match s.parse::<u64>() {
            Ok(v) if v > 0 => v.saturating_mul(1000),
            _ => return super::fail(format!("invalid --interval: {s}")),
        },
        None => 1000,
    };
    let ipc = resolve_ipc_path(m);
    let datadir = m
        .get_one::<String>("datadir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("xone-data"));
    let dry_run = m.get_flag("dry-run");
    let json_out = m.get_flag("json");

    run_exit_loop(
        &ipc,
        &datadir,
        m,
        wait_window,
        min_idle,
        Duration::from_secs(timeout_s),
        Duration::from_millis(interval_ms),
        dry_run,
        json_out,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "CLI exit loop takes the IPC path, datadir, parsed args and poll parameters directly"
)]
fn run_exit_loop(
    ipc: &Path,
    datadir: &Path,
    m: &ArgMatches,
    wait_window: bool,
    min_idle: u64,
    timeout: Duration,
    interval: Duration,
    dry_run: bool,
    json_out: bool,
) -> ExitCode {
    let deadline = Instant::now() + timeout;
    loop {
        match ipc_call(ipc, "xone_restartWindow", Duration::from_secs(5)) {
            Ok(reply) => {
                let open = if wait_window {
                    match is_window_open(&reply, min_idle) {
                        Ok(b) => b,
                        Err(e) => return super::fail(e),
                    }
                } else {
                    true
                };
                if open {
                    if dry_run {
                        if json_out {
                            println!("{reply}");
                        } else {
                            println!("restart window open: {reply}");
                        }
                        return ExitCode::SUCCESS;
                    }
                    let pid = match resolve_pid(m, &reply, datadir) {
                        Ok(p) => p,
                        Err(e) => return super::fail(e),
                    };
                    if let Err(e) = send_sigterm(pid) {
                        return super::fail(e);
                    }
                    if json_out {
                        println!("{}", json!({"signaled": pid, "window": reply}));
                    } else {
                        println!("sent SIGTERM to pid {pid}");
                    }
                    return ExitCode::SUCCESS;
                }
            }
            Err(e) if Instant::now() >= deadline => return super::fail(e),
            Err(_) => {}
        }

        if Instant::now() >= deadline {
            return super::fail(format!(
                "timed out after {}s waiting for safe restart window (min-idle {min_idle}s)",
                timeout.as_secs()
            ));
        }
        let sleep_for = interval.min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            std::thread::sleep(sleep_for);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::net::UnixListener,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        thread,
    };

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "xone-exit-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn spawn_mock_ipc(path: &Path, replies: Vec<Value>) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(path).unwrap();
        let idx = Arc::new(AtomicUsize::new(0));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut line = String::new();
                let mut r = BufReader::new(&s);
                if r.read_line(&mut line).is_err() || line.is_empty() {
                    continue;
                }
                let i = idx.fetch_add(1, Ordering::SeqCst);
                let reply = replies
                    .get(i)
                    .unwrap_or_else(|| replies.last().unwrap())
                    .clone();
                let resp = json!({"jsonrpc": "2.0", "id": 1, "result": reply});
                let _ = s.write_all(
                    format!(
                        "{resp}
"
                    )
                    .as_bytes(),
                );
                if i + 1 >= replies.len() && replies.len() > 1 {
                    // keep serving the last reply if needed
                }
            }
        })
    }

    #[test]
    fn scripted_schedule_waits_for_min_idle_and_signals_child() {
        let dir = scratch("window");
        let sock = dir.join("xone.ipc");
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let child_pid = child.id();

        let _srv = spawn_mock_ipc(
            &sock,
            vec![
                json!({"pid": child_pid, "validator": true, "idleSeconds": 4}),
                json!({"pid": child_pid, "validator": true, "idleSeconds": 6}),
                json!({"pid": child_pid, "validator": true, "idleSeconds": 45}),
            ],
        );

        let matches = crate::flags::command().get_matches_from([
            "xone",
            "exit",
            "--wait-for-restart-window",
            "--min-idle",
            "30",
            "--timeout",
            "5",
            "--interval",
            "1",
            "--ipcpath",
            sock.to_str().unwrap(),
            "--datadir",
            dir.to_str().unwrap(),
        ]);
        let sub = matches.subcommand_matches("exit").unwrap();
        let code = exit_cmd(sub);
        assert_eq!(code, ExitCode::SUCCESS);
        let status = child.wait().unwrap();
        assert!(!status.success(), "child should have terminated on SIGTERM");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_validator_exits_at_once() {
        let dir = scratch("follower");
        let sock = dir.join("xone.ipc");
        let _srv = spawn_mock_ipc(
            &sock,
            vec![json!({"pid": 999999u32, "validator": false, "idleSeconds": 31_536_000u64})],
        );
        let matches = crate::flags::command().get_matches_from([
            "xone",
            "exit",
            "--wait-for-restart-window",
            "--min-idle",
            "30",
            "--dry-run",
            "--ipcpath",
            sock.to_str().unwrap(),
            "--datadir",
            dir.to_str().unwrap(),
        ]);
        let sub = matches.subcommand_matches("exit").unwrap();
        assert_eq!(exit_cmd(sub), ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeout_returns_nonzero_when_no_window_opens() {
        let dir = scratch("timeout");
        let sock = dir.join("xone.ipc");
        let _srv = spawn_mock_ipc(
            &sock,
            vec![json!({"pid": 1u32, "validator": true, "idleSeconds": 2})],
        );
        let matches = crate::flags::command().get_matches_from([
            "xone",
            "exit",
            "--wait-for-restart-window",
            "--min-idle",
            "30",
            "--timeout",
            "1",
            "--interval",
            "1",
            "--dry-run",
            "--ipcpath",
            sock.to_str().unwrap(),
            "--datadir",
            dir.to_str().unwrap(),
        ]);
        let sub = matches.subcommand_matches("exit").unwrap();
        assert_ne!(exit_cmd(sub), ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
