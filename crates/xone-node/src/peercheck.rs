//! `xone p2p check`: why a node finds no useful peers. Probes only the peers it is given
//! (explicit enodes, a network's built-in seeds, a datadir's static/trusted files), one at a
//! time with a deadline each, and reports the step that failed: the enode itself, name
//! resolution, the TCP port, the RLPx handshake, or protocol compatibility. Nothing is scanned,
//! no peer table or file is written; the probe uses a throwaway node key.

use std::{net::SocketAddr, time::Duration};

use alloy_primitives::B512;
use xone_net::{
    rlpx::{Cap, Conn, DisconnectReason, LocalHello},
    NetError,
};

use crate::enode::Enode;
pub use xone_net::eth::{BlockBody, Origin};

/// At most this many peers per run: a diagnostic, not a crawler.
pub const MAX_TARGETS: usize = 64;

/// What one probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Not an enode URL.
    BadEnode(String),
    /// The host name does not resolve.
    Unresolved,
    /// Nothing listens on the port (connection refused).
    Refused(SocketAddr),
    /// No answer before the deadline: a firewall or a dead host.
    Unreachable(SocketAddr),
    /// TCP connected but the encrypted handshake failed (wrong node id, not devp2p, or the
    /// peer dropped us, for example because it is full).
    Handshake(SocketAddr, String),
    /// Handshake done, but the peer speaks no eth version this node does.
    Incompatible(SocketAddr, String),
    /// A usable peer: its client name, the shared eth version and the caps it offers (a
    /// snap sync needs a peer that offers snap/1).
    Ok(SocketAddr, String, u64, String),
}

impl Outcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok(..))
    }

    /// One line for the report: a stable word and the detail.
    pub fn describe(&self) -> String {
        match self {
            Self::BadEnode(e) => format!("bad-enode: {e}"),
            Self::Unresolved => "unresolved: the host name does not resolve (check DNS)".into(),
            Self::Refused(a) => format!("refused: nothing listens on tcp {a}"),
            Self::Unreachable(a) => {
                format!("unreachable: no answer from tcp {a} (firewall, NAT or host down)")
            }
            Self::Handshake(a, e) => format!("handshake-failed: {a}: {e}"),
            Self::Incompatible(a, caps) => {
                format!("incompatible: {a} offers {caps}, no shared eth version")
            }
            Self::Ok(a, name, eth, caps) => format!("ok: {a} {name} eth/{eth} offers {caps}"),
        }
    }
}

/// `s` with each control character escaped: the remote peer chooses its client name and
/// capability names, and they go to the operator's terminal.
fn printable(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            let e: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            e
        })
        .collect()
}

fn caps(c: &[Cap]) -> String {
    let v: Vec<String> = c
        .iter()
        .map(|c| format!("{}/{}", printable(&c.name), c.version))
        .collect();
    if v.is_empty() {
        "nothing".into()
    } else {
        v.join(",")
    }
}

/// Probes one enode URL with `deadline` for each step.
pub async fn probe(url: &str, deadline: Duration) -> Outcome {
    let e: Enode = match url.parse() {
        Ok(e) => e,
        Err(err) => return Outcome::BadEnode(format!("{err}")),
    };
    let Ok(id) = e.id.parse::<B512>() else {
        return Outcome::BadEnode("node id is not 64 bytes of hex".into());
    };
    let addr =
        match tokio::time::timeout(deadline, tokio::net::lookup_host((e.host.as_str(), e.port)))
            .await
        {
            Ok(Ok(mut a)) => match a.next() {
                Some(a) => a,
                None => return Outcome::Unresolved,
            },
            _ => return Outcome::Unresolved,
        };
    let tcp = match tokio::time::timeout(deadline, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
            return Outcome::Refused(addr)
        }
        _ => return Outcome::Unreachable(addr),
    };
    let key = match crate::p2p::generate_key() {
        Ok(k) => k,
        Err(err) => return Outcome::Handshake(addr, err),
    };
    let local = LocalHello {
        name: format!("xone-p2p-check/{}", env!("CARGO_PKG_VERSION")),
        caps: vec![Cap::eth(101), Cap::eth(100)],
    };
    match tokio::time::timeout(deadline, Conn::connect(tcp, key, id, &local)).await {
        Err(_) => Outcome::Handshake(addr, "no answer before the deadline".into()),
        Ok(Err(NetError::NoSharedEth(c))) => Outcome::Incompatible(addr, caps(&c)),
        Ok(Err(err)) => Outcome::Handshake(addr, err.to_string()),
        Ok(Ok(mut conn)) => {
            let out = Outcome::Ok(
                addr,
                printable(&conn.hello.name),
                conn.eth_version,
                caps(&conn.hello.caps),
            );
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                conn.disconnect(DisconnectReason::Quitting),
            )
            .await;
            out
        }
    }
}

/// Probes each target in turn (at most [`MAX_TARGETS`]) and returns the outcomes in order.
pub fn check(targets: &[String], deadline: Duration) -> Result<Vec<(String, Outcome)>, String> {
    if targets.len() > MAX_TARGETS {
        return Err(format!(
            "{} peers: at most {MAX_TARGETS} per run",
            targets.len()
        ));
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    Ok(rt.block_on(async {
        let mut out = vec![];
        for t in targets {
            out.push((t.clone(), probe(t, deadline).await));
        }
        out
    }))
}

async fn next_event(
    rx: &mut tokio::sync::mpsc::Receiver<xone_net::peers::Event>,
    deadline: Duration,
    addr: SocketAddr,
    what: &str,
) -> Result<xone_net::peers::Event, String> {
    tokio::time::timeout(deadline, rx.recv())
        .await
        .map_err(|_| format!("{addr}: no {what} before the deadline"))?
        .ok_or_else(|| format!("{addr}: the session closed"))
}

/// what `xone p2p header` and `xone p2p body` got from one peer.
#[derive(Debug)]
pub struct Fetched {
    pub addr: SocketAddr,
    pub version: u64,
    pub header: xone_primitives::Header,
    pub body: Option<xone_net::eth::BlockBody>,
    /// Time from the request to the answer, header and body together.
    pub millis: u128,
}

/// `xone p2p header|body`: dials the peer at `url` with a throwaway key, completes the eth
/// Status of the chain `spec`/`genesis`, asks for the header at `origin` (and, with `body`, the
/// body of that header's hash), and returns what the peer sent. Each step has `deadline`.
pub fn fetch(
    url: &str,
    spec: &xone_chainspec::ChainSpec,
    genesis: &xone_primitives::Header,
    origin: xone_net::eth::Origin,
    body: bool,
    deadline: Duration,
) -> Result<Fetched, String> {
    use xone_net::eth::{GetHeaders, Message};
    use xone_net::peers::{Config, Event, Peers};
    let e: Enode = url.parse().map_err(|err| format!("bad enode: {err}"))?;
    let id =
        e.id.parse::<B512>()
            .map_err(|_| "bad enode: node id is not 64 bytes of hex".to_owned())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let addr =
            tokio::time::timeout(deadline, tokio::net::lookup_host((e.host.as_str(), e.port)))
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|mut a| a.next())
                .ok_or_else(|| format!("{}: does not resolve", e.host))?;
        let mut pc = Config::new(
            &format!("xone-p2p-fetch/{}", env!("CARGO_PKG_VERSION")),
            spec.chain_id,
            genesis.hash(),
        );
        pc.head = genesis.hash();
        pc.td = genesis.difficulty;
        pc.fork_schedule = spec.fork_schedule.clone();
        pc.genesis_time = spec.fork_schedule.genesis_time;
        pc.ethereum_rules = spec.ethereum_rules;
        if spec.ethereum_rules {
            pc.versions = xone_net::eth::PUBLIC_VERSIONS.to_vec();
        }
        pc.subnet = spec.xdpos.subnet;
        pc.handshake_timeout = deadline;
        pc.dial_timeout = deadline;
        pc.shutdown_grace = Duration::from_secs(1);
        let (peers, mut rx) = Peers::new(pc, crate::p2p::generate_key()?);
        let out = async {
            let peer = tokio::time::timeout(deadline, peers.dial(addr, id))
                .await
                .map_err(|_| format!("{addr}: no handshake before the deadline"))?
                .map_err(|err| format!("{addr}: {err}"))?;
            let version = loop {
                match next_event(&mut rx, deadline, addr, "Status").await? {
                    Event::Connected { version, .. } => break version,
                    Event::Disconnected { .. } => {
                        return Err(format!("{addr}: disconnected at Status"))
                    }
                    Event::Message { .. } => {}
                }
            };
            let rid = |n: u64| (version >= 66).then_some(n);
            let t0 = std::time::Instant::now();
            peers
                .send(
                    &peer,
                    Message::GetBlockHeaders {
                        id: rid(1),
                        query: GetHeaders {
                            origin,
                            amount: 1,
                            skip: 0,
                            reverse: false,
                        },
                    },
                )
                .map_err(|err| err.to_string())?;
            let header = loop {
                match next_event(&mut rx, deadline, addr, "BlockHeaders").await? {
                    Event::Message {
                        msg: Message::BlockHeaders { headers, .. },
                        ..
                    } => {
                        break headers
                            .into_iter()
                            .next()
                            .ok_or_else(|| format!("{addr}: the peer does not have that block"))?
                    }
                    Event::Disconnected { .. } => {
                        return Err(format!("{addr}: disconnected before the answer"))
                    }
                    _ => {}
                }
            };
            let body = if body {
                peers
                    .send(
                        &peer,
                        Message::GetBlockBodies {
                            id: rid(2),
                            hashes: vec![header.hash()],
                        },
                    )
                    .map_err(|err| err.to_string())?;
                Some(loop {
                    match next_event(&mut rx, deadline, addr, "BlockBodies").await? {
                        Event::Message {
                            msg: Message::BlockBodies { bodies, .. },
                            ..
                        } => {
                            break bodies.into_iter().next().ok_or_else(|| {
                                format!("{addr}: the peer does not have that body")
                            })?
                        }
                        Event::Disconnected { .. } => {
                            return Err(format!("{addr}: disconnected before the answer"))
                        }
                        _ => {}
                    }
                })
            } else {
                None
            };
            Ok(Fetched {
                addr,
                version,
                header,
                body,
                millis: t0.elapsed().as_millis(),
            })
        }
        .await;
        let _ = peers.shutdown().await;
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest::proptest! {
        /// Whatever the remote sends, the escaped text holds no control character.
        #[test]
        fn prop_printable_has_no_control_character(s in ".*") {
            proptest::prop_assert!(!printable(&s).chars().any(char::is_control));
        }
    }

    /// control characters in remote text are escaped, other text is kept.
    #[test]
    fn audit_gap1327_remote_text_is_printable() {
        assert_eq!(printable("Geth/v1.0\u{1b}[2J"), "Geth/v1.0\\u{1b}[2J");
        assert_eq!(printable("a\nb\rc"), "a\\nb\\rc");
        assert_eq!(
            printable("XDC/v2.6.8-stable/linux"),
            "XDC/v2.6.8-stable/linux"
        );
        let c = [Cap {
            name: "e\u{7}th".into(),
            version: 100,
        }];
        assert_eq!(caps(&c), "e\\u{7}th/100");
    }

    const ID: &str = "a979fb575495b8d6db44f750317d0f4622bf4c2aa3365d6af7c284339968eef29b69ad0dce72a4d8db5ebb4968de0e3bec910127f134779fbcb0cb6d3331163c";

    #[test]
    fn a_bad_seed_a_closed_port_and_an_incompatible_peer_differ() {
        let d = Duration::from_secs(3);
        // a bad seed
        let r = check(&["enode://zz@1.2.3.4:30303".into()], d).unwrap_or_default();
        assert!(matches!(r[0].1, Outcome::BadEnode(_)), "{:?}", r[0].1);
        // a closed port: bind then drop a listener, so nothing listens there
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .unwrap_or(1);
        let r = check(&[format!("enode://{ID}@127.0.0.1:{port}")], d).unwrap_or_default();
        assert!(matches!(r[0].1, Outcome::Refused(_)), "{:?}", r[0].1);
        // a listener that is not devp2p: the handshake fails
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let a = l.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let h = std::thread::spawn(move || {
            if let Ok((s, _)) = l.accept() {
                drop(s);
            }
        });
        let r = check(&[format!("enode://{ID}@{a}")], d).unwrap_or_default();
        assert!(matches!(r[0].1, Outcome::Handshake(..)), "{:?}", r[0].1);
        let _ = h.join();
        assert!(check(&vec![String::new(); MAX_TARGETS + 1], d).is_err());
    }

    /// An incompatible peer: a real RLPx listener that offers no eth version.
    #[test]
    fn a_peer_without_eth_is_incompatible() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("{e}"));
        rt.block_on(async {
            let key = crate::p2p::generate_key().unwrap_or_else(|e| panic!("{e}"));
            let id = xone_net::rlpx::peer_id(&key);
            let l = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            let a = l.local_addr().unwrap_or_else(|e| panic!("{e}"));
            tokio::spawn(async move {
                if let Ok((s, _)) = l.accept().await {
                    let local = LocalHello {
                        name: "other".into(),
                        caps: vec![Cap {
                            name: "les".into(),
                            version: 4,
                        }],
                    };
                    let _ = Conn::accept(s, key, &local).await;
                }
            });
            let url = format!("enode://{}@{a}", alloy_primitives::hex::encode(id));
            let o = probe(&url, Duration::from_secs(5)).await;
            assert!(matches!(o, Outcome::Incompatible(..)), "{o:?}");
        });
    }

    /// a bad enode and a closed port fail fast with the step that failed.
    #[test]
    fn fetch_names_the_step_that_failed() {
        let spec = xone_chainspec::Network::Apothem.spec();
        let g = xone_chainspec::Network::Apothem
            .genesis()
            .unwrap()
            .to_header(&spec)
            .unwrap();
        let d = Duration::from_secs(2);
        let o = || Origin::Number(0);
        let bad = fetch("enode://zz@127.0.0.1:1", &spec, &g, o(), false, d).unwrap_err();
        assert!(bad.contains("bad enode"), "{bad}");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let closed = fetch(
            &format!("enode://{ID}@127.0.0.1:{port}"),
            &spec,
            &g,
            o(),
            true,
            d,
        )
        .unwrap_err();
        assert!(closed.starts_with(&format!("127.0.0.1:{port}")), "{closed}");
    }
}
