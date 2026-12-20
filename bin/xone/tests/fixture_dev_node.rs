//! the disposable process fixture itself.
mod fixture;

use fixture::DevNode;

#[test]
fn parallel_nodes_get_isolated_ports_and_datadirs() {
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| DevNode::start("par-a", &[]).unwrap());
        let b = s.spawn(|| DevNode::start("par-b", &[]).unwrap());
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_ne!(a.http, b.http);
    assert_ne!(a.datadir, b.datadir);
    assert_eq!(a.chain_id, 1337);
    assert_eq!(a.rpc("eth_chainId", "[]"), serde_json::json!("0x539"));
    assert_eq!(b.rpc("eth_chainId", "[]"), serde_json::json!("0x539"));
}

#[test]
fn startup_error_carries_a_bounded_log() {
    let Err(e) = DevNode::start("bad", &["--dev.period", "0"]) else {
        panic!("started with a bad flag")
    };
    assert!(e.contains("before serving") && e.contains("period"), "{e}");
    assert!(e.len() < 5000, "log not bounded: {} bytes", e.len());
}

#[test]
fn drop_leaves_no_process() {
    let n = DevNode::start("drop", &[]).unwrap();
    let pid = n.pid();
    let dir = n.dir.clone();
    drop(n);
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "child {pid} still running"
    );
    assert!(!dir.exists());
}

/// More calls than the node's per-client rate bucket holds (burst 400, 200/s): every call still
/// gets its answer, because `DevNode::rpc` asks again after a `-32005` refusal.
#[test]
fn rpc_answers_every_call_past_the_rate_limit() {
    let n = DevNode::start("burst", &[]).unwrap();
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for i in 0..300 {
                    let v = n.rpc("eth_chainId", "[]");
                    assert_eq!(v, serde_json::json!("0x539"), "call {i}: {v}");
                }
            });
        }
    });
}
