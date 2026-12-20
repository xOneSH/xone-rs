//! `--pidfile` on a node start: the file holds the node pid while it runs, a second start on
//! the same file is refused, and the file is gone after a clean stop.
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn dev(datadir: &str, pidfile: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_xone"));
    c.args([
        "--dev",
        "--dev.period",
        "1",
        "--datadir",
        datadir,
        "--pidfile",
        pidfile,
    ])
    .args(["--port", "0", "--http.port", "0", "--authrpc.port", "0"]);
    c
}

#[test]
fn a_node_start_writes_the_pidfile_and_a_clean_stop_removes_it() {
    let d = std::env::temp_dir().join(format!("xone-pidfile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let pidfile = d.join("node.pid");
    let (pf, a, b) = (
        pidfile.to_str().unwrap(),
        d.join("a").to_str().unwrap().to_owned(),
        d.join("b").to_str().unwrap().to_owned(),
    );
    let mut child = dev(&a, pf)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let t = Instant::now();
    loop {
        let l = lines.next().and_then(Result::ok).unwrap_or_default();
        if l.starts_with("started chain") {
            break;
        }
        assert!(
            !l.is_empty() && t.elapsed() < Duration::from_secs(60),
            "no start line: {l:?}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(&pidfile).unwrap().trim(),
        child.id().to_string()
    );
    // a second start on the same file is refused and leaves the first node's file alone
    let second = dev(&b, pf).stdout(Stdio::null()).output().unwrap();
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("already owned by running process"),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&pidfile).unwrap().trim(),
        child.id().to_string()
    );
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(child.wait().unwrap().success());
    assert!(!pidfile.exists(), "the pid file is removed on a clean stop");
    let _ = std::fs::remove_dir_all(&d);
}
