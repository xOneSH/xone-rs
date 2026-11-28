//! `xone signer set-identity` and `xone signer clear-identity` (#2300 / GAP-0444):
//! switch or clear a running node's validator signing identity over local IPC without a restart.

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::ArgMatches;
use serde_json::{json, Value};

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

fn ipc_call(path: &Path, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
    let mut s = UnixStream::connect(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let body = format!("{req}\n");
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

fn abs_existing_file(raw: &str, label: &str) -> Result<String, String> {
    let p = Path::new(raw);
    if !p.is_file() {
        return Err(format!("{label} does not exist as a file: {}", p.display()));
    }
    let abs = std::fs::canonicalize(p).map_err(|e| format!("{label} {}: {e}", p.display()))?;
    Ok(abs.to_string_lossy().into_owned())
}

pub fn signer_cmd(m: &ArgMatches) -> ExitCode {
    match run(m) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xone signer: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(m: &ArgMatches) -> Result<(), String> {
    match m.subcommand() {
        Some(("set-identity", s)) => {
            let ipc = resolve_ipc_path(s);
            let source = s
                .get_one::<String>("source")
                .ok_or_else(|| "missing keystore path or remote signer URL".to_owned())?;
            let is_remote = source.starts_with("http://") || source.starts_with("https://");
            let handover = s.get_one::<u64>("handover").copied();
            let params = if is_remote {
                if s.get_one::<String>("password").is_some() {
                    return Err(
                        "--password applies to local keystore files, not remote URLs".to_owned(),
                    );
                }
                match (s.get_one::<String>("address"), handover) {
                    (Some(addr), Some(h)) => json!([source, addr, h]),
                    (Some(addr), None) => json!([source, addr]),
                    (None, Some(h)) => json!([source, null, h]),
                    (None, None) => json!([source]),
                }
            } else {
                if s.get_one::<String>("address").is_some() {
                    return Err("--address applies to remote signer URLs only".to_owned());
                }
                let ks = abs_existing_file(source, "keystore")?;
                let pw_arg = s.get_one::<String>("password").ok_or_else(|| {
                    "--password <file> is required for a local keystore".to_owned()
                })?;
                let pw = abs_existing_file(pw_arg, "password file")?;
                match handover {
                    Some(h) => json!([ks, pw, h]),
                    None => json!([ks, pw]),
                }
            };
            let res = ipc_call(&ipc, "xone_setSigner", params, Duration::from_secs(30))?;
            if s.get_flag("json") {
                println!("{res}");
            } else {
                let signer = res.get("signer").and_then(Value::as_str).unwrap_or("none");
                let prev = res
                    .get("previousSigner")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let qw = res.get("quietWindow").and_then(Value::as_u64).unwrap_or(0);
                println!("active signer: {signer} (previous: {prev}, quiet window: {qw}s)");
                if handover == Some(qw) {
                    println!("WARNING: handover mode: the quiet window is below the default. A signature of this key seen from another peer closes the fence for the full window.");
                }
            }
            Ok(())
        }
        Some(("clear-identity", s)) => {
            let ipc = resolve_ipc_path(s);
            let res = ipc_call(&ipc, "xone_clearSigner", json!([]), Duration::from_secs(30))?;
            if s.get_flag("json") {
                println!("{res}");
            } else {
                let prev = res
                    .get("previousSigner")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                println!("signer cleared (standby mode; previous: {prev})");
            }
            Ok(())
        }
        _ => Err("expected `set-identity` or `clear-identity`".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::net::UnixListener, thread};

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "xone-signer-cli-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn ipc_round_trip_set_and_clear_identity() {
        let dir = scratch("ipc");
        let ipc = dir.join("xone.ipc");
        let ks = dir.join("ks.json");
        let pw = dir.join("pw.txt");
        std::fs::write(&ks, "{}").unwrap();
        std::fs::write(&pw, "secret\n").unwrap();

        let listener = UnixListener::bind(&ipc).unwrap();
        let h = thread::spawn(move || {
            for (idx, stream) in listener.incoming().take(2).enumerate() {
                let mut s = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&s).read_line(&mut line).unwrap();
                let req: Value = serde_json::from_str(line.trim()).unwrap();
                let resp = if idx == 0 {
                    assert_eq!(req["method"], "xone_setSigner");
                    json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {
                            "active": true,
                            "signer": "0x1111111111111111111111111111111111111111",
                            "previousSigner": null,
                            "quietWindow": 4
                        }
                    })
                } else {
                    assert_eq!(req["method"], "xone_clearSigner");
                    json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {
                            "active": false,
                            "signer": null,
                            "previousSigner": "0x1111111111111111111111111111111111111111",
                            "quietWindow": 4
                        }
                    })
                };
                s.write_all(format!("{resp}\n").as_bytes()).unwrap();
            }
        });

        let cmd = crate::flags::command();
        let m1 = cmd
            .clone()
            .try_get_matches_from([
                "xone",
                "signer",
                "set-identity",
                ks.to_str().unwrap(),
                "--password",
                pw.to_str().unwrap(),
                "--ipcpath",
                ipc.to_str().unwrap(),
                "--json",
            ])
            .unwrap();
        run(m1.subcommand_matches("signer").unwrap()).unwrap();

        let m2 = cmd
            .try_get_matches_from([
                "xone",
                "signer",
                "clear-identity",
                "--ipcpath",
                ipc.to_str().unwrap(),
            ])
            .unwrap();
        run(m2.subcommand_matches("signer").unwrap()).unwrap();
        h.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_keystore_requires_existing_password_file() {
        let dir = scratch("pw");
        let ks = dir.join("ks.json");
        std::fs::write(&ks, "{}").unwrap();
        let cmd = crate::flags::command();
        let m = cmd
            .try_get_matches_from([
                "xone",
                "signer",
                "set-identity",
                ks.to_str().unwrap(),
                "--password",
                dir.join("missing.txt").to_str().unwrap(),
            ])
            .unwrap();
        let err = run(m.subcommand_matches("signer").unwrap()).unwrap_err();
        assert!(err.contains("password file does not exist"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
