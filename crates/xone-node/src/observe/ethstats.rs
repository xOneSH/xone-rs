//! ethstats client. Wire format of geth-XDC `ethstats/ethstats.go` at the pin
//! (see spec/ops/ethstats.md): `{"emit":[event,payload]}` text frames, newline-terminated like
//! gorilla's `WriteJSON`, hello then ready, then `node-ping`/`latency`, `block`, `pending`,
//! `stats` and `history`. Key order is the Go struct order, or sorted for Go maps.

use std::{
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tungstenite::{Message, WebSocket};

use super::{hex0x, wire, BlockInfo, ChainStats, PeerStats};
use crate::lifecycle::{Service, ServiceError};
use xone_primitives::limits::TokenBucket;

const HISTORY_MAX: usize = 50; // geth historyUpdateRange
const FULL_REPORT: Duration = Duration::from_secs(15); // geth fullReport ticker
const TICK: Duration = Duration::from_millis(500);
/// A session that receives no frame for this long is ended and redialled. A live server
/// answers every `node-ping` (sent with each full report), so it is a few report periods.
const IDLE_LIMIT: Duration = Duration::from_secs(60);

/// Static facts of the hello frame. `node` and `client` carry the one build stamp.
#[derive(Clone, Debug)]
pub struct Identity {
    pub node: String,
    pub client: String,
    pub port: u16,
    pub net: String,
    pub protocol: String,
    pub os: String,
    pub os_v: String,
    pub sync_mode: String,
    pub gc_mode: String,
    pub state_scheme: String,
}

#[derive(Clone)]
pub struct EthstatsCfg {
    /// `name:secret@host[:port]`, host optionally `ws://` or `wss://` prefixed. The secret
    /// comes from the env file, never a default.
    pub url: String,
    /// Private devnets only. Without it a `ws://` URL is refused.
    pub allow_plaintext: bool,
    pub identity: Identity,
}

impl fmt::Debug for EthstatsCfg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The URL holds the secret: never printed.
        f.debug_struct("EthstatsCfg")
            .field("url", &"<redacted>")
            .field("allow_plaintext", &self.allow_plaintext)
            .field("identity", &self.identity)
            .finish()
    }
}

struct Parsed {
    name: String,
    secret: String,
    target: wire::Target,
}

/// The checks a start makes on `--ethstats`, shared with `xone checkconfig`. The error
/// never echoes the URL, which carries the stats secret.
pub fn check_url(url: &str, allow_plaintext: bool) -> Result<(), String> {
    let p = parse(url)?;
    if !p.target.tls && !allow_plaintext {
        return Err(
            "plaintext ethstats refused: use wss://, or --ethstats.allow-plaintext on a private devnet"
                .into(),
        );
    }
    Ok(())
}

fn parse(url: &str) -> Result<Parsed, String> {
    // geth: last '@' splits the host, last ':' of the left part splits the secret.
    let (pre, host) = url.rsplit_once('@').ok_or("missing '@' in ethstats URL")?;
    let (name, secret) = pre.rsplit_once(':').unwrap_or((pre, ""));
    if name.is_empty() {
        return Err("empty ethstats node name".into());
    }
    Ok(Parsed {
        name: name.to_owned(),
        secret: secret.to_owned(),
        target: wire::parse_target(host, ["wss", "ws"], "/api")?,
    })
}

// ---- frames: pure, byte-compared with the recorded geth output ----

/// JSON string as Go's encoding/json writes it (it escapes <, > and & too).
fn js(s: &str) -> String {
    serde_json::to_string(s)
        .unwrap_or_default()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

fn emit(event: &str, payload: &str) -> String {
    format!("{{\"emit\":[\"{event}\",{payload}]}}")
}

pub fn hello(id: &str, secret: &str, i: &Identity, signer: Option<[u8; 20]>) -> String {
    // Zero address and "follower" when not sealing: the board matches a full 40-hex address.
    let (coinbase, role) = match signer.filter(|a| *a != [0u8; 20]) {
        Some(a) => (hex0x(&a), "validator"),
        None => (hex0x(&[0u8; 20]), "follower"),
    };
    emit(
        "hello",
        &format!(
            "{{\"id\":{id},\"info\":{{\"name\":{id},\"node\":{node},\"port\":{port},\"net\":{net},\
\"protocol\":{proto},\"api\":\"No\",\"os\":{os},\"os_v\":{osv},\"client\":{client},\
\"canUpdateHistory\":true,\"coinbase\":\"{coinbase}\",\"role\":\"{role}\",\"syncMode\":{sm},\
\"gcMode\":{gm},\"stateScheme\":{ss}}},\"secret\":{secret}}}",
            id = js(id),
            node = js(&i.node),
            port = i.port,
            net = js(&i.net),
            proto = js(&i.protocol),
            os = js(&i.os),
            osv = js(&i.os_v),
            client = js(&i.client),
            sm = js(&i.sync_mode),
            gm = js(&i.gc_mode),
            ss = js(&i.state_scheme),
            secret = js(secret),
        ),
    )
}

pub fn node_ping(id: &str, client_time: &str) -> String {
    emit(
        "node-ping",
        &format!("{{\"clientTime\":{},\"id\":{}}}", js(client_time), js(id)),
    )
}

pub fn latency(id: &str, ms: u64) -> String {
    emit(
        "latency",
        &format!("{{\"id\":{},\"latency\":\"{ms}\"}}", js(id)),
    )
}

fn block_json(b: &BlockInfo) -> String {
    let txs: Vec<String> = b
        .tx_hashes
        .iter()
        .map(|h| format!("{{\"hash\":\"{}\"}}", hex0x(h)))
        .collect();
    format!(
        "{{\"number\":{},\"hash\":\"{}\",\"parentHash\":\"{}\",\"timestamp\":{},\"miner\":\"{}\",\
\"gasUsed\":{},\"gasLimit\":{},\"difficulty\":\"{}\",\"totalDifficulty\":\"0\",\
\"transactions\":[{}],\"transactionsRoot\":\"{}\",\"stateRoot\":\"{}\",\"uncles\":[],\
\"size\":{}}}",
        b.number,
        hex0x(&b.hash),
        hex0x(&b.parent_hash),
        b.timestamp,
        hex0x(&b.miner),
        b.gas_used,
        b.gas_limit,
        b.difficulty,
        txs.join(","),
        hex0x(&b.tx_root),
        hex0x(&b.state_root),
        b.size,
    )
}

pub fn block(id: &str, b: &BlockInfo) -> String {
    emit(
        "block",
        &format!("{{\"block\":{},\"id\":{}}}", block_json(b), js(id)),
    )
}

pub fn pending(id: &str, n: usize) -> String {
    emit(
        "pending",
        &format!("{{\"id\":{},\"stats\":{{\"pending\":{n}}}}}", js(id)),
    )
}

pub fn stats(id: &str, syncing: bool, peers: usize, gas_price: u64) -> String {
    emit(
        "stats",
        &format!(
            "{{\"id\":{},\"stats\":{{\"active\":true,\"syncing\":{syncing},\"peers\":{peers},\
\"gasPrice\":{gas_price},\"uptime\":100}}}}",
            js(id)
        ),
    )
}

/// What the `pq-transport` frame reports: the configured `--rlpx.pq` mode, the connected peers by
/// negotiated transport and the cumulative handshake counters, all read from state that already
/// exists (`docs/ops/pq-monitoring.md`). Nothing here is written back to the handshake.
#[cfg(feature = "pq-devnet")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PqTransport {
    pub mode: xone_net::rlpx::PqMode,
    pub peers_pq: u64,
    pub peers_legacy: u64,
    /// `xone_p2p_rlpx_handshakes_total{kind="pq"|"legacy"|"failed"}`.
    pub handshakes: [u64; 3],
    /// `xone_p2p_rlpx_refusals_total{reason="pq_required"|"invalid_pq_extension"|"hello"}`.
    pub refusals: [u64; 3],
    /// `xone_p2p_rlpx_downgrade_total`.
    pub downgrades: u64,
}

#[cfg(feature = "pq-devnet")]
impl PqTransport {
    /// The mode, the peer table and the counters now. Without `rlpx-pq` there are no counters and
    /// the mode is always `off`, so no frame is built.
    pub fn read(peers: &dyn PeerStats) -> Self {
        let (peers_pq, peers_legacy) = peers.transport_counts();
        #[cfg(feature = "rlpx-pq")]
        let (handshakes, refusals, downgrades) = {
            use xone_net::ecies_pq::kem::counters as c;
            (
                [c::pq(), c::legacy(), c::failed()],
                [c::pq_required(), c::invalid_pq_extension(), c::hello()],
                c::downgrade(),
            )
        };
        #[cfg(not(feature = "rlpx-pq"))]
        let (handshakes, refusals, downgrades) = ([0; 3], [0; 3], 0);
        Self {
            mode: xone_net::rlpx::pq_mode(),
            peers_pq,
            peers_legacy,
            handshakes,
            refusals,
            downgrades,
        }
    }
}

/// The `pq-transport` frame (devnet PQ builds only; `spec/ops/ethstats.md`). `None` for
/// `--rlpx.pq off`: such a node sends nothing, so the board reads its row as Unknown. `at` is Unix
/// seconds. Keys are in this order, as the board reads them by name.
#[cfg(feature = "pq-devnet")]
pub fn pq_transport(id: &str, at: u64, t: &PqTransport) -> Option<String> {
    use xone_net::rlpx::PqMode;
    if t.mode == PqMode::Off {
        return None;
    }
    let [hs_pq, hs_legacy, hs_failed] = t.handshakes;
    let [r_required, r_invalid, r_hello] = t.refusals;
    Some(emit(
        "pq-transport",
        &format!(
            "{{\"id\":{id},\"at\":{at},\"rlpx\":{{\"mode\":\"{mode}\",\"group\":\"X25519MLKEM768\",\
\"peersPq\":{pp},\"peersLegacy\":{pl},\"handshakes\":{{\"pq\":{hs_pq},\"legacy\":{hs_legacy},\"failed\":{hs_failed}}},\
\"refusals\":{{\"pq_required\":{r_required},\"invalid_pq_extension\":{r_invalid},\"hello\":{r_hello}}},\
\"downgrades\":{dg}}},\"build\":{{\"rlpxPq\":{rp}}}}}",
            id = js(id),
            mode = t.mode.as_str(),
            pp = t.peers_pq,
            pl = t.peers_legacy,
            dg = t.downgrades,
            rp = cfg!(feature = "rlpx-pq"),
        ),
    ))
}

/// geth `reportHistory`: the reply lists the found blocks newest first and stops at the first
/// unknown number.
pub fn history(id: &str, blocks_in_request_order: &[BlockInfo]) -> String {
    let b: Vec<String> = blocks_in_request_order
        .iter()
        .rev()
        .map(block_json)
        .collect();
    emit(
        "history",
        &format!("{{\"history\":[{}],\"id\":{}}}", b.join(","), js(id)),
    )
}

/// Go `time.Time.String()` without the monotonic suffix, UTC.
fn go_time(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (secs, nanos) = (d.as_secs(), d.subsec_nanos());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Hinnant).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{nanos:09} +0000 UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

// ---- session ----

type Ws = WebSocket<Box<dyn wire::Io>>;

fn send(ws: &mut Ws, frame: &str) -> Result<(), String> {
    // gorilla's WriteJSON ends the message with the encoder's newline.
    ws.send(Message::text(format!("{frame}\n")))
        .map_err(|e| e.to_string())
}

fn is_idle(e: &tungstenite::Error) -> bool {
    matches!(e, tungstenite::Error::Io(io)
        if matches!(io.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
}

struct Session<'a> {
    id: &'a str,
    chain: &'a dyn ChainStats,
    peers: &'a dyn PeerStats,
    ping_at: Option<Instant>,
}

impl Session<'_> {
    fn report_block(&self, ws: &mut Ws) -> Result<(), String> {
        match self.chain.head() {
            Some(b) => send(ws, &block(self.id, &b)),
            None => Ok(()),
        }
    }
    fn report_pending(&self, ws: &mut Ws) -> Result<(), String> {
        send(ws, &pending(self.id, self.chain.pending_txs()))
    }
    fn report_stats(&self, ws: &mut Ws) -> Result<(), String> {
        send(
            ws,
            &stats(
                self.id,
                self.chain.syncing(),
                self.peers.peer_count(),
                self.chain.gas_price(),
            ),
        )
    }
    /// The `pq-transport` frame after `stats`, with every full report; nothing for `--rlpx.pq off`.
    #[cfg(feature = "pq-devnet")]
    fn report_pq_transport(&self, ws: &mut Ws) -> Result<(), String> {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        match pq_transport(self.id, at, &PqTransport::read(self.peers)) {
            Some(f) => send(ws, &f),
            None => Ok(()),
        }
    }
    /// geth `report`: latency ping, block, pending, stats.
    fn report(&mut self, ws: &mut Ws) -> Result<(), String> {
        send(ws, &node_ping(self.id, &go_time(SystemTime::now())))?;
        self.ping_at = Some(Instant::now());
        self.report_block(ws)?;
        self.report_pending(ws)?;
        self.report_stats(ws)?;
        #[cfg(feature = "pq-devnet")]
        self.report_pq_transport(ws)?;
        Ok(())
    }

    fn history(&self, ws: &mut Ws, list: Vec<u64>) -> Result<(), String> {
        let list = history_numbers(list, || self.chain.head().map_or(0, |b| b.number));
        let mut found = vec![];
        for n in list {
            match self.chain.block(n) {
                Some(b) => found.push(b),
                None => break,
            }
        }
        send(ws, &history(self.id, &found))
    }

    fn on_text(&mut self, ws: &mut Ws, text: &str) -> Result<(), String> {
        if let Some(ts) = text.trim().strip_prefix("\"primus::ping::") {
            // A bare JSON string; the pong echoes it.
            let pong = format!("\"primus::pong::{ts}");
            return ws.send(Message::text(pong)).map_err(|e| e.to_string());
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
            return Ok(());
        };
        let Some(emit) = v.get("emit").and_then(|e| e.as_array()) else {
            return Ok(());
        };
        match emit.first().and_then(|e| e.as_str()) {
            Some("node-pong") => {
                if let Some(t) = self.ping_at.take() {
                    let ms = u64::try_from(t.elapsed().as_millis() / 2).unwrap_or(u64::MAX);
                    send(ws, &latency(self.id, ms))?;
                }
            }
            Some("history") => {
                let list = emit
                    .get(1)
                    .and_then(|r| r.get("list"))
                    .and_then(|l| l.as_array())
                    .map(|l| l.iter().filter_map(|n| n.as_u64()).collect())
                    .unwrap_or_default();
                self.history(ws, list)?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// The blocks a `history` request is answered with: the last [`HISTORY_MAX`] up to the head for an
/// empty list, else the first [`HISTORY_MAX`] of the list. A stats server cannot make the
/// node read and send an unbounded number of blocks.
fn history_numbers(list: Vec<u64>, head: impl FnOnce() -> u64) -> Vec<u64> {
    if list.is_empty() {
        let head = head();
        let start = (head + 1).saturating_sub(HISTORY_MAX as u64);
        (start..=head).collect()
    } else {
        list.into_iter().take(HISTORY_MAX).collect()
    }
}

/// Returns true when the server closes the session and false on local shutdown.
fn session(
    p: &Parsed,
    cfg: &EthstatsCfg,
    chain: &dyn ChainStats,
    peers: &dyn PeerStats,
    stop: &AtomicBool,
    idle_limit: Duration,
) -> Result<bool, String> {
    let (stream, _) = wire::connect_with(
        &p.target,
        cfg.allow_plaintext,
        Duration::from_secs(1),
        TICK,
        &|| stop.load(SeqCst),
    )
    .map_err(|e| format!("connect or TLS: {}", e.kind()))?;
    let req = format!(
        "{}://{}:{}{}",
        if p.target.tls { "wss" } else { "ws" },
        p.target.url_host(),
        p.target.port,
        p.target.path
    );
    let mut hs = tungstenite::client(req.as_str(), stream);
    let hs_deadline = Instant::now() + Duration::from_secs(10);
    let (mut ws, _) = loop {
        match hs {
            Ok(r) => break r,
            Err(tungstenite::HandshakeError::Interrupted(m))
                if !stop.load(SeqCst) && Instant::now() < hs_deadline =>
            {
                hs = m.handshake()
            }
            Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(response))) => {
                return Err(format!(
                    "WebSocket handshake returned HTTP {}",
                    response.status()
                ));
            }
            Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Io(e))) => {
                return Err(format!("WebSocket handshake: {}", e.kind()));
            }
            Err(_) => return Err("WebSocket handshake failed or timed out".into()),
        }
    };
    send(
        &mut ws,
        &hello(&p.name, &p.secret, &cfg.identity, chain.signer()),
    )?;
    // Wait for ready; only a bare ping may come first.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if Instant::now() > deadline || stop.load(SeqCst) {
            return Err("no ready from server".into());
        }
        match ws.read() {
            Ok(Message::Text(t)) => {
                if t.trim().starts_with("\"primus::ping::") {
                    let pong = t.trim().replacen("primus::ping::", "primus::pong::", 1);
                    ws.send(Message::text(pong)).map_err(|e| e.to_string())?;
                    continue;
                }
                let v: serde_json::Value = serde_json::from_str(&t).map_err(|_| "bad ack")?;
                if v == serde_json::json!({"emit": ["ready"]}) {
                    tracing::info!(target: "xone_node::ethstats", "ethstats: logged in as {}", p.name);
                    break;
                }
                return Err("unauthorized".into());
            }
            Ok(_) => {}
            Err(e) if is_idle(&e) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    let mut s = Session {
        id: &p.name,
        chain,
        peers,
        ping_at: None,
    };
    s.report(&mut ws)?;
    let mut last_hash = chain.head().map(|b| b.hash);
    let mut last_full = Instant::now();
    let t0 = Instant::now();
    // Head reports are bounded: 10 burst, 5 per second, whatever the chain does.
    let mut bucket = TokenBucket::new(10, 5, 0);
    let mut last_rx = Instant::now();
    while !stop.load(SeqCst) {
        match ws.read() {
            Ok(Message::Text(t)) => {
                last_rx = Instant::now();
                s.on_text(&mut ws, &t)?
            }
            Ok(Message::Close(_)) => return Ok(true),
            Ok(_) => last_rx = Instant::now(),
            Err(e) if is_idle(&e) => {}
            Err(e) => return Err(e.to_string()),
        }
        // a silent path (no FIN, no RST) never errors: end the session so it is redialled
        if last_rx.elapsed() > idle_limit {
            return Err(format!("no traffic for {} s", idle_limit.as_secs()));
        }
        let now_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let head = chain.head().map(|b| b.hash);
        if head != last_hash && bucket.try_take(now_ms, 1) {
            last_hash = head;
            s.report_block(&mut ws)?;
            s.report_pending(&mut ws)?;
        }
        if last_full.elapsed() >= FULL_REPORT {
            last_full = Instant::now();
            s.report(&mut ws)?;
        }
    }
    let _ = ws.close(None);
    Ok(false)
}

/// The start line: the node name the board shows and whether the link is TLS. Never the URL or the
/// secret (the URL carries the secret before the `@`).
fn log_start(p: &Parsed) {
    if p.target.tls {
        tracing::info!(target: "xone_node::ethstats", "ethstats: reporting as {} (TLS)", p.name);
    } else {
        tracing::warn!(
            target: "xone_node::ethstats",
            "ethstats: reporting as {} without TLS (--ethstats.allow-plaintext): the stats secret and node data go in clear",
            p.name
        );
    }
}

/// One line per ended session, unless the node is stopping: a clean close by the server at INFO, a
/// failure with its reason at WARN. The reasons carry no URL, secret or handshake body.
fn log_outcome(outcome: &Result<bool, String>, stopping: bool) {
    match outcome {
        Ok(true) if !stopping => {
            tracing::info!(target: "xone_node::ethstats", "ethstats: server closed session; reconnecting");
        }
        Err(reason) if !stopping => {
            tracing::warn!(target: "xone_node::ethstats", "ethstats: session failed: {reason}; reconnecting");
        }
        _ => {}
    }
}

pub struct Ethstats {
    cfg: EthstatsCfg,
    chain: Arc<dyn ChainStats>,
    peers: Arc<dyn PeerStats>,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
    idle_limit: Duration,
}

impl Ethstats {
    pub fn new(cfg: EthstatsCfg, chain: Arc<dyn ChainStats>, peers: Arc<dyn PeerStats>) -> Self {
        Self {
            cfg,
            chain,
            peers,
            stop: Arc::default(),
            th: None,
            idle_limit: IDLE_LIMIT,
        }
    }
}

fn nap(stop: &AtomicBool, d: Duration) {
    let end = Instant::now() + d;
    while !stop.load(SeqCst) && Instant::now() < end {
        thread::sleep(Duration::from_millis(100));
    }
}

impl Service for Ethstats {
    fn name(&self) -> &str {
        "ethstats"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        check_url(&self.cfg.url, self.cfg.allow_plaintext).map_err(ServiceError)?;
        let p = parse(&self.cfg.url).map_err(ServiceError)?;
        log_start(&p);
        let (cfg, chain, peers, stop, idle_limit) = (
            self.cfg.clone(),
            self.chain.clone(),
            self.peers.clone(),
            self.stop.clone(),
            self.idle_limit,
        );
        let th = thread::Builder::new()
            .name("ethstats".into())
            .spawn(move || {
                let mut backoff = Duration::from_secs(1);
                while !stop.load(SeqCst) {
                    let began = Instant::now();
                    let outcome = session(&p, &cfg, &*chain, &*peers, &stop, idle_limit);
                    log_outcome(&outcome, stop.load(SeqCst));
                    // A session that lasted resets the wait; quick failures back off to 60 s.
                    backoff = if began.elapsed() > Duration::from_secs(30) {
                        Duration::from_secs(1)
                    } else {
                        (backoff * 2).min(Duration::from_secs(60))
                    };
                    nap(&stop, backoff);
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, SeqCst);
        // Joined, so the thread drops its `Arc<Core>` (checkpoint flush) before the node exits.
        // Every wait in a session is bounded by TICK or the connect timeout and checks the flag.
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::testutil::{block as tblock, Fake};
    use std::{net::TcpListener, sync::Mutex};

    fn golden() -> Vec<(String, String)> {
        include_str!("../../tests/fixtures/ethstats/golden.tsv")
            .lines()
            .map(|l| {
                let (n, f) = l.split_once('\t').unwrap();
                (n.to_owned(), f.to_owned())
            })
            .collect()
    }
    fn g(name: &str) -> String {
        golden().into_iter().find(|(n, _)| n == name).unwrap().1
    }
    fn ident() -> Identity {
        Identity {
            node: "xone/v0.1.0-abc1234".into(),
            client: "xone/v0.1.0-abc1234".into(),
            port: 30303,
            net: "51".into(),
            protocol: "eth/63, xdpos/100".into(),
            os: "linux".into(),
            os_v: "amd64".into(),
            sync_mode: "full".into(),
            gc_mode: "full".into(),
            state_scheme: "hash".into(),
        }
    }
    const ADDR: [u8; 20] = [
        0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xab, 0xcd, 0xef, 0x01,
    ];

    /// Byte for byte against frames produced by the pinned geth marshalling
    /// (tests/fixtures/ethstats/golden_gen.go.txt).
    #[test]
    fn frames_equal_recorded_geth_frames() {
        let id = "xone-test";
        assert_eq!(hello(id, "s3cret", &ident(), Some(ADDR)), g("hello"));
        assert_eq!(
            node_ping(id, "2026-11-11 10:00:00.123456789 +0000 UTC"),
            g("node-ping")
        );
        assert_eq!(latency(id, 12), g("latency"));
        assert_eq!(block(id, &tblock(12345, 2)), g("block"));
        assert_eq!(block(id, &tblock(7, 0)), g("block_empty"));
        assert_eq!(pending(id, 5), g("pending"));
        assert_eq!(stats(id, false, 9, 250_000_000), g("stats"));
        assert_eq!(history(id, &[tblock(1, 1), tblock(2, 0)]), g("history"));
    }

    /// `block` and `history` frames carry `size`, the RLP block size in bytes, as a JSON number
    /// after `uncles`; the rest of each block object is the recorded geth frame.
    #[test]
    fn block_and_history_frames_carry_the_block_size() {
        let id = "xone-test";
        let mut b = tblock(12345, 2);
        b.size = 12845;
        let frame = block(id, &b);
        assert_eq!(frame, g("block"));
        assert!(frame.contains(r#""uncles":[],"size":12845},"#), "{frame}");
        b.size = 0;
        assert!(block(id, &b).contains(r#""uncles":[],"size":0},"#));
        let (mut h1, mut h2) = (tblock(1, 1), tblock(2, 0));
        h1.size = 501;
        h2.size = 502;
        assert_eq!(history(id, &[h1, h2]), g("history"));
    }

    #[test]
    fn follower_hello_has_zero_coinbase() {
        let h = hello("n", "", &ident(), None);
        assert!(h.contains(
            "\"coinbase\":\"0x0000000000000000000000000000000000000000\",\"role\":\"follower\""
        ));
        assert_eq!(hello("n", "", &ident(), Some([0; 20])), h);
    }

    #[test]
    fn go_time_format() {
        assert_eq!(
            go_time(UNIX_EPOCH + Duration::new(1_794_391_200, 123_456_789)),
            "2026-11-11 10:00:00.123456789 +0000 UTC"
        );
    }

    #[test]
    fn url_and_secret_handling() {
        let p = parse("n:p:w@host.example:3000").unwrap();
        assert_eq!((p.name.as_str(), p.secret.as_str()), ("n:p", "w")); // geth: last ':' of the left part
        assert!(parse("nohost").is_err());
        let cfg = EthstatsCfg {
            url: "n:topsecret@h".into(),
            allow_plaintext: false,
            identity: ident(),
        };
        assert!(!format!("{cfg:?}").contains("topsecret"));
        let mut svc = Ethstats::new(
            EthstatsCfg {
                url: "n:topsecret@ws://127.0.0.1:1".into(),
                ..cfg
            },
            Arc::new(Fake::new(1)),
            Arc::new(Fake::new(1)),
        );
        let e = svc.start().unwrap_err();
        assert!(!e.0.contains("topsecret"), "{}", e.0);
        // the refusal names the flag the operator can set
        assert!(e.0.contains("--ethstats.allow-plaintext"), "{}", e.0);
    }

    use crate::observe::testutil::pq_mode_lock;

    /// Fake server: accepts one client, records frames, answers hello with ready and node-ping
    /// with node-pong, and sends a primus ping first.
    #[test]
    fn session_against_fake_server() {
        let _g = pq_mode_lock();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let srv = thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut ws = tungstenite::accept(s).unwrap();
            loop {
                let m = match ws.read() {
                    Ok(m) => m,
                    Err(_) => return,
                };
                let Message::Text(t) = m else { continue };
                let t = t.to_string();
                if t.contains("\"hello\"") {
                    ws.send(Message::text("\"primus::ping::1\"")).unwrap();
                    ws.send(Message::text("{\"emit\":[\"ready\"]}")).unwrap();
                } else if t.contains("\"node-ping\"") {
                    ws.send(Message::text("{\"emit\":[\"node-pong\",{}]}"))
                        .unwrap();
                    ws.send(Message::text("{\"emit\":[\"history\",{\"list\":[1,2]}]}"))
                        .unwrap();
                }
                seen2.lock().unwrap().push(t);
            }
        });
        let chain = Arc::new(Fake {
            signer: Some(ADDR),
            ..Fake::new(12345)
        });
        let cfg = EthstatsCfg {
            url: format!("xone-test:s3cret@ws://127.0.0.1:{port}"),
            allow_plaintext: true,
            identity: ident(),
        };
        let mut svc = Ethstats::new(cfg, chain.clone(), chain.clone());
        svc.start().unwrap();
        let t0 = Instant::now();
        while seen.lock().unwrap().len() < 6 && t0.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(20));
        }
        // A new head is reported without waiting for the 15 s timer.
        chain.head.store(12346, SeqCst);
        chain.salt.store(1, SeqCst);
        while !seen
            .lock()
            .unwrap()
            .iter()
            .any(|f| f.contains("\"number\":12346"))
            && t0.elapsed() < Duration::from_secs(8)
        {
            thread::sleep(Duration::from_millis(20));
        }
        svc.stop();
        drop(srv);
        let f = seen.lock().unwrap().clone();
        assert_eq!(f[0], format!("{}\n", g("hello")));
        assert!(f[1].starts_with("\"primus::pong::1"), "{}", f[1]);
        assert!(f[2].starts_with("{\"emit\":[\"node-ping\",{\"clientTime\":\""));
        assert_eq!(f[3], format!("{}\n", g("block")));
        assert_eq!(f[4], format!("{}\n", g("pending")));
        assert_eq!(f[5], format!("{}\n", g("stats")));
        assert!(f
            .iter()
            .any(|x| x.starts_with("{\"emit\":[\"latency\",{\"id\":\"xone-test\",\"latency\":\"")));
        assert!(
            f.iter().any(|x| x.contains("\"history\":[{\"number\":2,")),
            "{f:?}"
        );
        assert!(f.iter().any(|x| x.contains("\"number\":12346")));
        // `--rlpx.pq off` (the default), and every build without `pq-devnet`: the frames are the
        // geth set, no `pq-transport`.
        assert!(!f.iter().any(|x| x.contains("pq-transport")), "{f:?}");
    }

    /// The `pq-transport` frame, byte for byte. There is no geth frame to record: the board reads it
    /// by key name (`spec/ops/ethstats.md`).
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_transport_frame_bytes_and_modes() {
        use xone_net::rlpx::PqMode;
        let t = PqTransport {
            mode: PqMode::Strict,
            peers_pq: 4,
            peers_legacy: 0,
            handshakes: [31, 0, 2],
            refusals: [3, 1, 0],
            downgrades: 0,
        };
        let rp = cfg!(feature = "rlpx-pq");
        assert_eq!(
            pq_transport("xone-test", 1_796_789_000, &t).unwrap(),
            format!(
                "{{\"emit\":[\"pq-transport\",{{\"id\":\"xone-test\",\"at\":1796789000,\"rlpx\":{{\"mode\":\"strict\",\
\"group\":\"X25519MLKEM768\",\"peersPq\":4,\"peersLegacy\":0,\"handshakes\":{{\"pq\":31,\"legacy\":0,\"failed\":2}},\
\"refusals\":{{\"pq_required\":3,\"invalid_pq_extension\":1,\"hello\":0}},\"downgrades\":0}},\
\"build\":{{\"rlpxPq\":{rp}}}}}]}}"
            )
        );
        // the mode string follows the configured mode; `off` sends nothing
        for (m, name) in [
            (PqMode::Compat, "compat"),
            (PqMode::On, "on"),
            (PqMode::Strict, "strict"),
        ] {
            let f = pq_transport("n", 1, &PqTransport { mode: m, ..t }).unwrap();
            let v: serde_json::Value = serde_json::from_str(&f).unwrap();
            assert_eq!(v["emit"][0], "pq-transport");
            assert_eq!(v["emit"][1]["rlpx"]["mode"], name);
        }
        assert_eq!(pq_transport("n", 1, &PqTransport::default()), None);
        assert_eq!(
            pq_transport(
                "n",
                1,
                &PqTransport {
                    mode: PqMode::Off,
                    ..t
                }
            ),
            None
        );
    }

    /// The report reads the configured mode, the peer table and the handshake counters, nothing
    /// else. A source without a transport table counts every peer as legacy.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_transport_reads_the_mode_the_peers_and_the_counters() {
        use xone_net::rlpx::{set_pq_mode, PqMode};
        let _g = pq_mode_lock();
        for m in [PqMode::Compat, PqMode::On, PqMode::Strict, PqMode::Off] {
            set_pq_mode(m);
            #[cfg(feature = "rlpx-pq")]
            let before = xone_net::ecies_pq::kem::counters::pq();
            let t = PqTransport::read(&Fake::new(1));
            assert_eq!(t.mode, m);
            assert_eq!((t.peers_pq, t.peers_legacy), (0, 9));
            // the counters are process-wide and other tests move them: bound, do not equal
            #[cfg(feature = "rlpx-pq")]
            assert!((before..=xone_net::ecies_pq::kem::counters::pq()).contains(&t.handshakes[0]));
            #[cfg(not(feature = "rlpx-pq"))]
            assert_eq!(
                (t.handshakes, t.refusals, t.downgrades),
                ([0; 3], [0; 3], 0)
            );
        }
        set_pq_mode(PqMode::Off);
    }

    /// A reporting node under `--rlpx.pq strict` sends the frame right after `stats`, with the
    /// peer table's split, and sends it again with the next full report; under `off` it sends none.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_transport_follows_the_configured_mode_in_a_session() {
        use xone_net::rlpx::{set_pq_mode, PqMode};
        struct Split(Fake);
        impl ChainStats for Split {
            fn head(&self) -> Option<BlockInfo> {
                self.0.head()
            }
            fn block(&self, n: u64) -> Option<BlockInfo> {
                self.0.block(n)
            }
            fn syncing(&self) -> bool {
                self.0.syncing()
            }
            fn gas_price(&self) -> u64 {
                self.0.gas_price()
            }
            fn pending_txs(&self) -> usize {
                self.0.pending_txs()
            }
            fn signer(&self) -> Option<[u8; 20]> {
                self.0.signer()
            }
        }
        impl PeerStats for Split {
            fn peer_count(&self) -> usize {
                4
            }
            fn transport_counts(&self) -> (u64, u64) {
                (3, 1)
            }
        }
        let _g = pq_mode_lock();
        let run = |mode: PqMode| -> Vec<String> {
            set_pq_mode(mode);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let seen = Arc::new(Mutex::new(Vec::<String>::new()));
            let seen2 = seen.clone();
            let srv = thread::spawn(move || {
                let (s, _) = l.accept().unwrap();
                let mut ws = tungstenite::accept(s).unwrap();
                while let Ok(m) = ws.read() {
                    let Message::Text(t) = m else { continue };
                    let t = t.to_string();
                    if t.contains("\"hello\"") {
                        ws.send(Message::text("{\"emit\":[\"ready\"]}")).unwrap();
                    }
                    seen2.lock().unwrap().push(t);
                }
            });
            let chain = Arc::new(Split(Fake::new(12345)));
            let cfg = EthstatsCfg {
                url: format!("xone-test:s3cret@ws://127.0.0.1:{port}"),
                allow_plaintext: true,
                identity: ident(),
            };
            let mut svc = Ethstats::new(cfg, chain.clone(), chain);
            svc.start().unwrap();
            let t0 = Instant::now();
            // hello, node-ping, block, pending, stats, and the pq-transport frame when sent
            let want = if mode == PqMode::Off { 5 } else { 6 };
            while seen.lock().unwrap().len() < want && t0.elapsed() < Duration::from_secs(5) {
                thread::sleep(Duration::from_millis(20));
            }
            thread::sleep(Duration::from_millis(300));
            svc.stop();
            drop(srv);
            let guard = seen.lock().unwrap();
            guard.clone()
        };
        let strict = run(PqMode::Strict);
        let off = run(PqMode::Off);
        set_pq_mode(PqMode::Off);
        let k = strict
            .iter()
            .position(|x| x.contains("\"pq-transport\""))
            .expect("a strict node reports its transport");
        assert!(
            strict[k - 1].contains("\"stats\""),
            "right after stats: {strict:?}"
        );
        let v: serde_json::Value = serde_json::from_str(&strict[k]).unwrap();
        let r = &v["emit"][1]["rlpx"];
        assert_eq!(v["emit"][1]["id"], "xone-test");
        assert_eq!(r["mode"], "strict");
        assert_eq!(
            (r["peersPq"].as_u64(), r["peersLegacy"].as_u64()),
            (Some(3), Some(1))
        );
        // the node's own peer count equals pq + legacy, the board's cross-check
        assert!(strict[k - 1].contains("\"peers\":4"));
        assert!(!off.iter().any(|x| x.contains("pq-transport")), "{off:?}");
    }

    /// a history request names at most HISTORY_MAX blocks.
    #[test]
    fn audit_gap1322_history_requests_are_capped() {
        let many: Vec<u64> = (0..1_000_000).collect();
        assert_eq!(history_numbers(many, || 0).len(), HISTORY_MAX);
        assert_eq!(
            history_numbers(vec![], || 100),
            (51..=100).collect::<Vec<_>>()
        );
        assert_eq!(history_numbers(vec![], || 3), vec![0, 1, 2, 3]);
        assert_eq!(history_numbers(vec![7, 9], || 0), vec![7, 9]);
    }

    /// a server that goes silent after ready (no FIN, no RST) is redialled.
    #[test]
    fn a_silent_session_is_redialled() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let hellos = Arc::new(Mutex::new(0u32));
        let h2 = hellos.clone();
        let srv = thread::spawn(move || {
            let mut held = Vec::new();
            for _ in 0..2 {
                let Ok((s, _)) = l.accept() else { return };
                let mut ws = tungstenite::accept(s).unwrap();
                if ws.read().is_ok() {
                    *h2.lock().unwrap() += 1;
                }
                ws.send(Message::text("{\"emit\":[\"ready\"]}")).unwrap();
                // silent from here: the socket stays open, nothing is read or sent
                held.push(ws);
            }
            thread::sleep(Duration::from_secs(1));
        });
        let chain = Arc::new(Fake::new(1));
        let cfg = EthstatsCfg {
            url: format!("xone-test:s3cret@ws://127.0.0.1:{port}"),
            allow_plaintext: true,
            identity: ident(),
        };
        let mut svc = Ethstats::new(cfg, chain.clone(), chain);
        svc.idle_limit = Duration::from_secs(1);
        svc.start().unwrap();
        let t0 = Instant::now();
        while *hellos.lock().unwrap() < 2 && t0.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(50));
        }
        svc.stop();
        assert_eq!(*hellos.lock().unwrap(), 2, "no redial after the idle limit");
        let _ = srv.join();
    }

    /// A server that accepts and then never answers hello must not hold up the node's stop (the stop
    /// joins the thread, so Core is released inside it).
    #[test]
    fn stop_is_prompt_while_the_server_is_silent() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut ws = tungstenite::accept(s).unwrap();
            let _ = ws.read();
            thread::sleep(Duration::from_secs(3)); // never sends ready
        });
        let f = Arc::new(Fake::new(1));
        let cfg = EthstatsCfg {
            url: format!("n:s@ws://127.0.0.1:{port}"),
            allow_plaintext: true,
            identity: ident(),
        };
        let mut svc = Ethstats::new(cfg, f.clone(), f);
        svc.start().unwrap();
        thread::sleep(Duration::from_millis(500)); // inside the wait for ready
        let t0 = Instant::now();
        svc.stop();
        assert!(
            t0.elapsed() < Duration::from_millis(1500),
            "{:?}",
            t0.elapsed()
        );
        drop(srv);
    }

    /// A dropped connection is re-dialled after a backoff and logs in again.
    #[test]
    fn reconnects_after_a_drop() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let hellos = Arc::new(Mutex::new(0u32));
        let h2 = hellos.clone();
        let srv = thread::spawn(move || {
            for round in 0..2 {
                let Ok((s, _)) = l.accept() else { return };
                let mut ws = tungstenite::accept(s).unwrap();
                if ws.read().is_ok() {
                    *h2.lock().unwrap() += 1;
                }
                if round == 0 {
                    continue; // drop without ready
                }
                ws.send(Message::text("{\"emit\":[\"ready\"]}")).unwrap();
                while ws.read().is_ok() {}
            }
        });
        let f = Arc::new(Fake::new(1));
        let cfg = EthstatsCfg {
            url: format!("n:s@ws://127.0.0.1:{port}"),
            allow_plaintext: true,
            identity: ident(),
        };
        let mut svc = Ethstats::new(cfg, f.clone(), f);
        svc.start().unwrap();
        let t0 = Instant::now();
        while *hellos.lock().unwrap() < 2 && t0.elapsed() < Duration::from_secs(8) {
            thread::sleep(Duration::from_millis(50));
        }
        svc.stop();
        assert_eq!(*hellos.lock().unwrap(), 2);
        drop(srv);
    }

    /// Every event of the current thread as "LEVEL message", for the log-line tests.
    #[derive(Clone, Default)]
    struct Cap(Arc<Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Cap {
        fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            struct V(String);
            impl tracing::field::Visit for V {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    use std::fmt::Write;
                    let _ = write!(self.0, " {}={v:?}", f.name());
                }
            }
            let mut v = V(e.metadata().level().to_string());
            e.record(&mut v);
            self.0.lock().unwrap().push(v.0);
        }
    }

    fn captured(f: impl FnOnce()) -> Vec<String> {
        use tracing_subscriber::layer::SubscriberExt;
        let cap = Cap::default();
        tracing::subscriber::with_default(
            tracing_subscriber::Registry::default().with(cap.clone()),
            f,
        );
        let lines = cap.0.lock().unwrap().clone();
        lines
    }

    /// A one-session fake board: reads the hello, answers with "answer", then closes.
    fn one_shot_board(answer: &'static str) -> (u16, JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let Ok((s, _)) = l.accept() else { return };
            let mut ws = tungstenite::accept(s).unwrap();
            if ws.read().is_err() {
                return;
            }
            let _ = ws.send(Message::text(answer));
            let _ = ws.close(None);
            while ws.read().is_ok() {}
        });
        (port, srv)
    }

    /// The start line names the node and the link kind, never the URL or the secret.
    #[test]
    fn start_logs_the_node_name_and_never_the_secret() {
        let lines =
            captured(|| log_start(&parse("xone-a:s3cret@wss://stats.example:443").unwrap()));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("INFO"), "{lines:?}");
        assert!(
            lines[0].contains("ethstats: reporting as xone-a (TLS)"),
            "{lines:?}"
        );
        let lines = captured(|| log_start(&parse("xone-b:s3cret@ws://127.0.0.1:1").unwrap()));
        assert!(lines[0].starts_with("WARN"), "{lines:?}");
        assert!(
            lines[0].contains("ethstats: reporting as xone-b without TLS"),
            "{lines:?}"
        );
        let both = captured(|| {
            log_start(&parse("n:s3cret@wss://stats.example:443").unwrap());
            log_start(&parse("n:s3cret@ws://127.0.0.1:1").unwrap());
        });
        assert!(
            both.iter()
                .all(|l| !l.contains("s3cret") && !l.contains("stats.example")),
            "{both:?}"
        );
    }

    /// The board's ready is logged at INFO with the node name and without the secret.
    #[test]
    fn login_is_logged_with_the_node_name() {
        let (port, srv) = one_shot_board("{\"emit\":[\"ready\"]}");
        let p = parse(&format!("xone-login:s3cret@ws://127.0.0.1:{port}")).unwrap();
        let cfg = EthstatsCfg {
            url: format!("xone-login:s3cret@ws://127.0.0.1:{port}"),
            allow_plaintext: true,
            identity: ident(),
        };
        let f = Fake::new(7);
        let stop = AtomicBool::new(false);
        let mut out = None;
        let lines =
            captured(|| out = Some(session(&p, &cfg, &f, &f, &stop, Duration::from_secs(5))));
        srv.join().unwrap();
        assert_eq!(out, Some(Ok(true)), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("INFO") && l.contains("ethstats: logged in as xone-login")),
            "{lines:?}"
        );
        assert!(lines.iter().all(|l| !l.contains("s3cret")), "{lines:?}");
    }

    /// A refused login fails the session with "unauthorized", logged at WARN with the reason;
    /// a clean close logs at INFO; nothing is logged while the node stops.
    #[test]
    fn a_refused_login_and_a_close_are_logged_with_their_reason() {
        let (port, srv) = one_shot_board("{\"emit\":[\"error\",\"wrong secret\"]}");
        let url = format!("xone-x:bad@ws://127.0.0.1:{port}");
        let p = parse(&url).unwrap();
        let cfg = EthstatsCfg {
            url,
            allow_plaintext: true,
            identity: ident(),
        };
        let f = Fake::new(7);
        let stop = AtomicBool::new(false);
        let out = session(&p, &cfg, &f, &f, &stop, Duration::from_secs(5));
        srv.join().unwrap();
        assert_eq!(out, Err("unauthorized".to_owned()));
        let lines = captured(|| log_outcome(&out, false));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("WARN"), "{lines:?}");
        assert!(
            lines[0].contains("ethstats: session failed: unauthorized; reconnecting"),
            "{lines:?}"
        );
        let lines = captured(|| log_outcome(&Ok(true), false));
        assert!(
            lines.len() == 1
                && lines[0].starts_with("INFO")
                && lines[0].contains("server closed session"),
            "{lines:?}"
        );
        let quiet = captured(|| {
            log_outcome(&Err("x".into()), true);
            log_outcome(&Ok(true), true);
            log_outcome(&Ok(false), false);
        });
        assert!(quiet.is_empty(), "{quiet:?}");
    }

    proptest::proptest! {
        /// Property: whatever list or head a stats server sends, the answer is at most
        /// `HISTORY_MAX` blocks, the list's own prefix, or the run that ends at the head.
        #[test]
        fn prop_history_numbers_stay_within_the_cap(
            list in proptest::collection::vec(proptest::prelude::any::<u64>(), 0..200),
            head in 0u64..u64::MAX,
        ) {
            let got = history_numbers(list.clone(), || head);
            proptest::prop_assert!(got.len() <= HISTORY_MAX);
            if list.is_empty() {
                proptest::prop_assert_eq!(got.last().copied(), Some(head));
                proptest::prop_assert!(got.windows(2).all(|w| w[1] == w[0] + 1));
                proptest::prop_assert_eq!(got.len() as u64, (head + 1).min(HISTORY_MAX as u64));
            } else {
                proptest::prop_assert_eq!(&got[..], &list[..list.len().min(HISTORY_MAX)]);
            }
        }
    }
}
