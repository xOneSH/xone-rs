#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! A scripted hostile peer against a real `xone --dev` node on loopback.
//!
//! Needs a built node, named at compile time: `XONE_BIN=/path/to/xone cargo test -p xone-net --test hostile_peer -- --nocapture`.
//! Without `XONE_BIN` every test returns at once. Each case prints how the node reacted; the test fails
//! only if the node dies, grows past a bound, or stops accepting a valid peer afterwards.

use std::{
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use secp256k1::SecretKey;
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
use xone_net::eth::status62::Status62;
use xone_net::rlpx::{peer_id, Cap, Conn, LocalHello};

struct Victim {
    child: Child,
    port: u16,
    dir: PathBuf,
    key: SecretKey,
}

impl Drop for Victim {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn rss_mb(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        })
        .map_or(0, |kb| kb / 1024)
}

fn key(seed: u8) -> SecretKey {
    SecretKey::from_secret_bytes([seed; 32]).unwrap()
}

fn hello() -> LocalHello {
    LocalHello {
        name: "hostile".into(),
        caps: vec![Cap::eth(100)],
    }
}

fn start() -> Option<Victim> {
    start_with(&[])
}

fn start_with(extra: &[&str]) -> Option<Victim> {
    let bin = option_env!("XONE_BIN")?;
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = std::env::temp_dir().join(format!("xone-hostile-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let child = Command::new(bin)
        .args(["--dev", "--nodiscover", "--p2p.addr", "127.0.0.1", "--port"])
        .arg(port.to_string())
        .args(extra)
        .arg("--datadir")
        .arg(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    let key = loop {
        if t.elapsed() > Duration::from_secs(30) {
            panic!("the node did not come up");
        }
        if let Ok(hex) = std::fs::read_to_string(dir.join("nodekey")) {
            if let Ok(b) = alloy_primitives::hex::decode(hex.trim()) {
                if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    break SecretKey::from_secret_bytes(b.try_into().unwrap()).unwrap();
                }
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    Some(Victim {
        child,
        port,
        dir,
        key,
    })
}

async fn valid_peer(v: &Victim, seed: u8) -> Conn<TcpStream> {
    let io = TcpStream::connect(("127.0.0.1", v.port)).await.unwrap();
    timeout(
        Duration::from_secs(10),
        Conn::connect(io, key(seed), peer_id(&v.key), &hello()),
    )
    .await
    .expect("handshake timed out")
    .expect("a valid peer is refused")
}

fn alive(v: &mut Victim) -> bool {
    v.child.try_wait().unwrap().is_none()
}

/// How long until the node ends the session, or `None` if it is still open after `max`.
async fn closed_within(c: &mut Conn<TcpStream>, max: Duration) -> Option<Duration> {
    let t = Instant::now();
    loop {
        match timeout(max.saturating_sub(t.elapsed()), c.recv()).await {
            Err(_) => return None,
            Ok(Err(_)) => return Some(t.elapsed()),
            Ok(Ok(_)) => {}
        }
    }
}

fn verdict(v: &mut Victim, name: &str, what: &str) {
    let pid = v.child.id();
    assert!(alive(v), "{name}: the node died");
    println!("{name}: {what}; node alive, rss {} MB", rss_mb(pid));
}

#[tokio::test]
async fn hostile_peer_cases() {
    let Some(mut v) = start() else { return };
    let base = rss_mb(v.child.id());
    println!("baseline rss {base} MB");

    // A: garbage Status
    let mut c = valid_peer(&v, 1).await;
    c.send(0, &[0xff; 64]).await.unwrap();
    let r = closed_within(&mut c, Duration::from_secs(10)).await;
    verdict(&mut v, "A garbage Status", &format!("closed after {r:?}"));

    // B: 20,000 unsolicited small eth messages of each response code
    let mut c = valid_peer(&v, 2).await;
    let mut sent = 0u32;
    'b: for round in 0..20_000u32 {
        for code in [1u64, 4, 6, 8, 10, 12, 14] {
            if c.send(code, &[0xc0]).await.is_err() {
                break 'b;
            }
            sent += 1;
        }
        if round % 500 == 0 {
            tokio::task::yield_now().await;
        }
    }
    let r = closed_within(&mut c, Duration::from_secs(10)).await;
    verdict(
        &mut v,
        "B unsolicited responses",
        &format!("{sent} sent, closed after {r:?}"),
    );

    // C: a message body over every cap (compresses to a few KB)
    let mut c = valid_peer(&v, 3).await;
    let big = vec![0u8; 40 << 20];
    let sent = c.send(0, &big).await;
    let r = closed_within(&mut c, Duration::from_secs(10)).await;
    verdict(
        &mut v,
        "C 40 MiB body",
        &format!("send {:?}, closed after {r:?}", sent.is_ok()),
    );

    // D: 2,000 pings in a burst
    let mut c = valid_peer(&v, 4).await;
    let mut pings = 0u32;
    for _ in 0..2_000 {
        if c.ping().await.is_err() {
            break;
        }
        pings += 1;
    }
    let r = closed_within(&mut c, Duration::from_millis(500)).await;
    verdict(
        &mut v,
        "D ping burst",
        &format!("{pings} pings, closed after {r:?}"),
    );

    // E: random bytes where the ECIES auth belongs
    let mut s = TcpStream::connect(("127.0.0.1", v.port)).await.unwrap();
    let junk: Vec<u8> = (0..10_000u32)
        .map(|i| u8::try_from((i.wrapping_mul(2_654_435_761) >> 13) & 0xff).unwrap_or(0))
        .collect();
    let _ = s.write_all(&junk).await;
    let t = Instant::now();
    let mut buf = [0u8; 16];
    let r = timeout(
        Duration::from_secs(20),
        tokio::io::AsyncReadExt::read(&mut s, &mut buf),
    )
    .await;
    verdict(
        &mut v,
        "E junk handshake",
        &format!("{:?} after {:?}", r.is_ok(), t.elapsed()),
    );

    // F: a silent connection (no bytes at all)
    let mut s = TcpStream::connect(("127.0.0.1", v.port)).await.unwrap();
    let t = Instant::now();
    let r = timeout(
        Duration::from_secs(40),
        tokio::io::AsyncReadExt::read(&mut s, &mut buf),
    )
    .await;
    verdict(
        &mut v,
        "F silent connection",
        &format!("closed by the node: {}, after {:?}", r.is_ok(), t.elapsed()),
    );

    // G: 600 silent connections at once, then a valid peer
    let mut socks = Vec::new();
    for _ in 0..600 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", v.port)).await {
            socks.push(s);
        }
    }
    let ok = timeout(Duration::from_secs(10), async {
        let io = TcpStream::connect(("127.0.0.1", v.port)).await.ok()?;
        Conn::connect(io, key(9), peer_id(&v.key), &hello())
            .await
            .ok()
    })
    .await
    .ok()
    .flatten()
    .is_some();
    verdict(
        &mut v,
        "G 600 silent connections",
        &format!(
            "{} held; a valid peer {}",
            socks.len(),
            if ok { "connects" } else { "is refused" }
        ),
    );
    drop(socks);

    // I: pending-session pressure. 30 peers complete Hello and then never send Status. They hold
    // no peer slot (slots are taken after Status), so the node must end every one of them on its
    // Status timeout, not keep them. The established-slot caps (inbound share, per-prefix limit,
    // dial reserve) need a matching Status and are covered by the unit tests in `peers/trusted.rs`.
    let mut held = Vec::new();
    for i in 0..30u8 {
        let io = TcpStream::connect(("127.0.0.1", v.port)).await.unwrap();
        if let Ok(Ok(c)) = timeout(
            Duration::from_secs(5),
            Conn::connect(io, key(100 + i), peer_id(&v.key), &hello()),
        )
        .await
        {
            held.push(c);
        }
    }
    let t = Instant::now();
    let mut open = 0;
    for c in &mut held {
        if closed_within(c, Duration::from_secs(30).saturating_sub(t.elapsed()))
            .await
            .is_none()
        {
            open += 1;
        }
    }
    verdict(
        &mut v,
        "I pending sessions",
        &format!(
            "{} completed Hello, {open} still open after {:?}",
            held.len(),
            t.elapsed()
        ),
    );
    assert_eq!(
        open, 0,
        "{open} sessions without a Status were never closed"
    );
    drop(held);

    // H: after all of it, a valid peer connects and the node is within 400 MB of baseline
    tokio::time::sleep(Duration::from_secs(3)).await;
    let _ = valid_peer(&v, 10).await;
    let now = rss_mb(v.child.id());
    println!("final rss {now} MB (baseline {base} MB)");
    assert!(now < base + 400, "memory grew from {base} to {now} MB");
}

fn rpc(port: u16, method: &str, params: &str) -> String {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Take the first quoted string after `"key":`.
fn field(text: &str, key: &str) -> String {
    let at = text
        .find(&format!("\"{key}\":"))
        .unwrap_or_else(|| panic!("field {key} missing in {text:.300}"))
        + key.len()
        + 3;
    text[at..]
        .trim_start_matches('"')
        .split('"')
        .next()
        .unwrap()
        .to_string()
}

/// Eclipse pressure on the established slots: 40 peers from one source, each with a matching
/// Status, against `--maxpeers 10`. The node must keep no more than the inbound share (7, and 5
/// per prefix), and must still be running and answering afterwards.
#[tokio::test]
async fn an_inbound_flood_with_valid_status_is_capped() {
    let hp = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let Some(mut v) = start_with(&["--maxpeers", "10", "--http", "--http.port", &hp.to_string()])
    else {
        return;
    };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", hp)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let genesis = field(&rpc(hp, "eth_getBlockByNumber", r#"["0x0",false]"#), "hash");
    let net: u64 = field(&rpc(hp, "net_version", "[]"), "result")
        .parse()
        .unwrap();
    let status = alloy_rlp::encode(Status62 {
        version: 100,
        network_id: net,
        td: alloy_primitives::U256::from(1u8),
        head: genesis.parse().unwrap(),
        genesis: genesis.parse().unwrap(),
    });
    let mut held = Vec::new();
    let mut refused = 0;
    for i in 0..40u8 {
        let io = TcpStream::connect(("127.0.0.1", v.port)).await.unwrap();
        let Ok(Ok(mut c)) = timeout(
            Duration::from_secs(5),
            Conn::connect(io, key(100 + i), peer_id(&v.key), &hello()),
        )
        .await
        else {
            refused += 1;
            continue;
        };
        if c.send(0, &status).await.is_err() {
            refused += 1;
            continue;
        }
        held.push(c);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut kept = 0;
    for c in &mut held {
        if closed_within(c, Duration::from_millis(300)).await.is_none() {
            kept += 1;
        }
    }
    verdict(
        &mut v,
        "J inbound flood with Status",
        &format!("40 tried, {refused} refused at Hello, {kept} held after Status"),
    );
    assert!(
        kept <= 7,
        "{kept} inbound sessions held against an inbound cap of 7"
    );
    assert!(rpc(hp, "eth_blockNumber", "[]").contains("result"));
}
