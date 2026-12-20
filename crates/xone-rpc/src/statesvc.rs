//! Authenticated pinned-state protocol for a separate read-only RPC worker.
//!
//! The node remains the only chain writer (ADR-005). A worker process holds
//! only pinned view IDs. After a reorg the generation advances and every
//! earlier view ID is refused. Remote access requires a shared token; a
//! missing or wrong token is refused before any state is read. History
//! misses are returned as typed `missing-history` errors, not defaults.

use alloy_primitives::{Address, Bytes, B256};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
#[allow(
    clippy::disallowed_types,
    reason = "the process-wide view table that import publication bumps on a reorg; an injected handle replaces it with the other process statics"
)]
use std::sync::OnceLock;
use std::time::Instant;

/// Bound on concurrent pins on one node.
pub const MAX_PINS: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Hello {
        token: String,
    },
    Pin {
        block: Option<B256>,
    },
    Unpin {
        view: u64,
    },
    Account {
        view: u64,
        generation: u64,
        address: Address,
    },
    Storage {
        view: u64,
        generation: u64,
        address: Address,
        slot: B256,
    },
    Code {
        view: u64,
        generation: u64,
        hash: B256,
    },
    Head,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum Response {
    Hello {
        generation: u64,
    },
    Pinned {
        view: u64,
        generation: u64,
        block: B256,
        number: u64,
    },
    Account {
        nonce: u64,
        balance: String,
        storage_root: B256,
        code_hash: B256,
        present: bool,
    },
    Storage {
        value: B256,
    },
    Code {
        code: Option<Bytes>,
    },
    Head {
        hash: B256,
        number: u64,
        generation: u64,
    },
    Unpinned,
    Error {
        code: String,
        message: String,
    },
}

impl Response {
    pub fn error(code: &str, message: impl Into<String>) -> Self {
        Self::Error {
            code: code.to_owned(),
            message: message.into(),
        }
    }
}

/// A pin of one committed block at a reorg generation.
pub struct Pin {
    pub block: B256,
    pub number: u64,
    pub generation: u64,
    pub last: Instant,
}

/// In-process table of pins and the current reorg generation.
pub struct ViewTable {
    generation: AtomicU64,
    next_id: AtomicU64,
    pins: Mutex<HashMap<u64, Pin>>,
    token: String,
}

impl ViewTable {
    pub fn new(token: String) -> Self {
        Self {
            generation: AtomicU64::new(1),
            next_id: AtomicU64::new(1),
            pins: Mutex::new(HashMap::new()),
            token,
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Called when the canonical head is removed or replaced (a reorg or set-head).
    pub fn bump(&self) {
        // Leave pins in the map: `lookup` returns `Stale` when the pin's generation
        // no longer matches, which is the signal a view must not cross a reorg.
        // Clearing would make the same id look `Unknown`.
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    pub fn check_token(&self, token: &str) -> bool {
        // Length mismatch is a refusal; compare every byte of the expected token.
        let a = self.token.as_bytes();
        let b = token.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut n = 0u8;
        for (x, y) in a.iter().zip(b) {
            n |= x ^ y;
        }
        n == 0
    }

    pub fn pin(&self, block: B256, number: u64) -> Result<(u64, u64), &'static str> {
        let mut m = self.pins.lock().map_err(|_| "pin table")?;
        if m.len() >= MAX_PINS {
            if let Some((&old, _)) = m.iter().min_by_key(|(_, p)| p.last) {
                m.remove(&old);
            }
        }
        let gen = self.generation();
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        m.insert(
            id,
            Pin {
                block,
                number,
                generation: gen,
                last: Instant::now(),
            },
        );
        Ok((id, gen))
    }

    pub fn unpin(&self, view: u64) {
        if let Ok(mut m) = self.pins.lock() {
            m.remove(&view);
        }
    }

    /// `None` when the view is unknown or its generation is no longer current.
    pub fn lookup(&self, view: u64, generation: u64) -> Result<PinRef, LookupError> {
        let cur = self.generation();
        if generation != cur {
            return Err(LookupError::Stale);
        }
        let mut m = self.pins.lock().map_err(|_| LookupError::Stale)?;
        let p = m.get_mut(&view).ok_or(LookupError::Unknown)?;
        if p.generation != cur {
            return Err(LookupError::Stale);
        }
        p.last = Instant::now();
        Ok(PinRef {
            block: p.block,
            number: p.number,
            generation: p.generation,
        })
    }
}

#[derive(Clone, Copy)]
pub struct PinRef {
    pub block: B256,
    pub number: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    Stale,
    Unknown,
}

impl LookupError {
    pub fn response(self) -> Response {
        match self {
            Self::Stale => Response::error(
                "stale-view",
                "view id belongs to a previous reorg generation",
            ),
            Self::Unknown => Response::error("unknown-view", "view id is not pinned"),
        }
    }
}

#[allow(
    clippy::disallowed_types,
    reason = "the process-wide view table that import publication bumps on a reorg; an injected handle replaces it with the other process statics"
)]
static INSTALLED: OnceLock<std::sync::Arc<ViewTable>> = OnceLock::new();

/// Installs the process table so import publication can bump the generation.
pub fn install(table: std::sync::Arc<ViewTable>) {
    let _ = INSTALLED.set(table);
}

/// Advances the generation and drops pins. No-op when no table is installed.
pub fn on_reorg() {
    if let Some(t) = INSTALLED.get() {
        t.bump();
    }
}

pub fn installed() -> Option<std::sync::Arc<ViewTable>> {
    INSTALLED.get().cloned()
}

/// Write one framed JSON message.
/// the warning for a state-service TCP address (`host:port`) that is not loopback. The
/// protocol has no encryption, so the token of the `hello` and every reply cross the network in
/// clear. `None` for a loopback address or `localhost`.
pub fn plaintext_warning(side: &str, addr: &str) -> Option<String> {
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let local = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    (!local).then(|| {
        format!(
            "WARN {side}: {addr} is plain TCP to a non-loopback address: the state token and every reply travel unencrypted; use a Unix socket or an encrypted tunnel"
        )
    })
}

pub fn write_msg(w: &mut impl Write, v: &impl Serialize) -> std::io::Result<()> {
    let buf = serde_json::to_vec(v).map_err(std::io::Error::other)?;
    let n = u32::try_from(buf.len()).map_err(|_| std::io::Error::other("message too large"))?;
    w.write_all(&n.to_le_bytes())?;
    w.write_all(&buf)?;
    w.flush()
}

/// Largest framed message.
pub const MAX_MSG: usize = 1 << 20;
/// Largest message before the token is checked: the `hello` only.
pub const MAX_HELLO: usize = 4 << 10;

/// Read one framed JSON message.
pub fn read_msg<T: for<'de> Deserialize<'de>>(r: &mut impl Read) -> std::io::Result<T> {
    read_msg_max(r, MAX_MSG)
}

/// Read one framed JSON message of at most `max` bytes.
pub fn read_msg_max<T: for<'de> Deserialize<'de>>(
    r: &mut impl Read,
    max: usize,
) -> std::io::Result<T> {
    let mut n = [0u8; 4];
    r.read_exact(&mut n)?;
    let n = usize::try_from(u32::from_le_bytes(n)).unwrap_or(usize::MAX);
    if n > max {
        return Err(std::io::Error::other("message too large"));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(std::io::Error::other)
}

/// Client of a state service. The first request must be [`Request::Hello`].
pub struct Client<S> {
    io: S,
    pub generation: u64,
}

impl<S: Read + Write> Client<S> {
    pub fn connect(mut io: S, token: &str) -> std::io::Result<Self> {
        write_msg(
            &mut io,
            &Request::Hello {
                token: token.to_owned(),
            },
        )?;
        match read_msg::<Response>(&mut io)? {
            Response::Hello { generation } => Ok(Self { io, generation }),
            Response::Error { code, message } => {
                Err(std::io::Error::other(format!("{code}: {message}")))
            }
            _ => Err(std::io::Error::other("unexpected hello reply")),
        }
    }

    pub fn request(&mut self, req: &Request) -> std::io::Result<Response> {
        write_msg(&mut self.io, req)?;
        read_msg(&mut self.io)
    }
}

/// Encode a balance as `0x` hex (empty bytes as `0x0`).
pub fn balance_hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "0x0".into();
    }
    let mut s = String::from("0x");
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest::proptest! {
        /// The warning is absent exactly when the host is `localhost` or a loopback IP.
        #[test]
        fn prop_plaintext_warning_matches_loopback(a: std::net::Ipv4Addr, b: std::net::Ipv6Addr, port: u16) {
            proptest::prop_assert_eq!(plaintext_warning("s", &format!("{a}:{port}")).is_none(), a.is_loopback());
            proptest::prop_assert_eq!(plaintext_warning("s", &format!("[{b}]:{port}")).is_none(), b.is_loopback());
            let l = format!("localhost:{}", port);
            proptest::prop_assert!(plaintext_warning("s", &l).is_none());
        }
    }

    /// a frame above the cap is refused before its buffer is allocated.
    #[test]
    fn audit_sec1304_a_frame_above_the_cap_is_refused() {
        let big = u32::try_from(MAX_HELLO + 1)
            .unwrap_or(u32::MAX)
            .to_le_bytes();
        let mut r: &[u8] = &big;
        assert!(read_msg_max::<Request>(&mut r, MAX_HELLO).is_err());
        let mut buf = Vec::new();
        write_msg(&mut buf, &Request::Hello { token: "t".into() }).expect("write");
        let mut r: &[u8] = &buf;
        assert!(matches!(
            read_msg_max::<Request>(&mut r, MAX_HELLO),
            Ok(Request::Hello { .. })
        ));
    }

    /// plain TCP off loopback is warned about; loopback is not.
    #[test]
    fn audit_gap1321_plain_tcp_off_loopback_is_warned() {
        for a in ["127.0.0.1:8546", "[::1]:8546", "localhost:8546"] {
            assert!(plaintext_warning("x", a).is_none(), "{a}");
        }
        for a in [
            "0.0.0.0:8546",
            "10.0.0.5:8546",
            "[2001:db8::1]:8546",
            "state.example:8546",
        ] {
            let w = plaintext_warning("x", a).expect(a);
            assert!(w.contains("unencrypted"), "{w}");
        }
    }

    #[test]
    fn wrong_token_is_refused() {
        let t = ViewTable::new("secret".into());
        assert!(t.check_token("secret"));
        assert!(!t.check_token(""));
        assert!(!t.check_token("secre"));
        assert!(!t.check_token("secret!"));
    }

    #[test]
    fn view_cannot_cross_reorg_generation() {
        let t = ViewTable::new("t".into());
        let (id, gen) = t.pin(B256::ZERO, 1).expect("pin");
        assert!(t.lookup(id, gen).is_ok());
        t.bump();
        assert_eq!(t.lookup(id, gen).err(), Some(LookupError::Stale));
        assert_eq!(t.lookup(id, t.generation()).err(), Some(LookupError::Stale));
    }
}
