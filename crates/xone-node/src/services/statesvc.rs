//! Optional authenticated read-only state service for a remote RPC worker.
//!
//! The node process is the only chain writer. This service pins committed
//! state views and answers account, storage and code reads. A reorg bumps
//! the generation so a worker cannot keep using a stale view ID.

use std::{
    io,
    net::TcpListener,
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Sessions served at once (each one is a thread); a connection over the cap is closed.
const MAX_SESSIONS: usize = 64;
/// Time a client has to send its `hello`, however slowly it sends the bytes.
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// One session slot, given back when the session thread ends.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(live: &Arc<AtomicUsize>) -> Option<Self> {
        live.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_SESSIONS).then_some(n + 1)
        })
        .ok()
        .map(|_| Self(Arc::clone(live)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A reader that fails once `deadline` has passed, so a slow sender cannot hold a session
/// before it is authenticated.
struct Deadline<'a, R> {
    inner: &'a mut R,
    deadline: Instant,
}

impl<R: io::Read> io::Read for Deadline<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "hello deadline"));
        }
        self.inner.read(buf)
    }
}

use alloy_primitives::B256;
use xone_rpc::statesvc::{
    balance_hex, install, read_msg, read_msg_max, write_msg, Request, Response, ViewTable,
    MAX_HELLO,
};
use xone_state::StateRead;

use super::core::Core;
use crate::lifecycle::{Service, ServiceError};

/// Bumps the installed view generation. Called from [`Core::publish`] on a removal.
pub use xone_rpc::statesvc::on_reorg as bump_on_reorg;

enum Bind {
    Tcp(TcpListener),
    Unix {
        listener: UnixListener,
        path: PathBuf,
    },
}

pub struct StateService {
    core: Arc<Core>,
    table: Arc<ViewTable>,
    bind: Option<Bind>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    label: String,
}

impl StateService {
    pub fn new(core: Arc<Core>, listen: &str, token: String) -> Result<Self, String> {
        if token.is_empty() {
            return Err("rpc.state-token is required when --rpc.state-service is set".into());
        }
        let table = Arc::new(ViewTable::new(token));
        install(Arc::clone(&table));
        let (bind, label) = bind_addr(listen)?;
        Ok(Self {
            core,
            table,
            bind: Some(bind),
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
            label,
        })
    }
}

fn bind_addr(listen: &str) -> Result<(Bind, String), String> {
    if listen.contains('/') || listen.starts_with('.') {
        let path = PathBuf::from(listen);
        // Replace only a stale socket: never a data file, never a socket that still answers.
        use std::os::unix::fs::FileTypeExt;
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_socket() => {
                if UnixStream::connect(&path).is_ok() {
                    return Err(format!("{}: another process is listening", path.display()));
                }
                std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            Ok(_) => {
                return Err(format!(
                    "{}: exists and is not a socket; refusing to replace it",
                    path.display()
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
        }
        let listener = UnixListener::bind(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let _ = listener.set_nonblocking(true);
        Ok((
            Bind::Unix {
                listener,
                path: path.clone(),
            },
            path.display().to_string(),
        ))
    } else {
        let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
        let _ = listener.set_nonblocking(true);
        let at = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| listen.to_owned());
        if let Some(w) = xone_rpc::statesvc::plaintext_warning("state service", &at) {
            eprintln!("{w}");
        }
        Ok((Bind::Tcp(listener), at))
    }
}

/// What the accept loop does after an `accept` error.
#[derive(Debug, PartialEq, Eq)]
enum AcceptStep {
    /// No connection is waiting (`WouldBlock`).
    Idle,
    /// A passing failure (descriptors used up, a client that left, no buffers): log, wait, retry.
    Retry,
    /// The listener itself is unusable: stop.
    Stop,
}

fn after_accept_error(e: &io::Error) -> AcceptStep {
    // EBADF 9, EINVAL 22, ENOTSOCK 88 (Linux): the descriptor is not a listening socket
    match (e.kind(), e.raw_os_error()) {
        (io::ErrorKind::WouldBlock, _) => AcceptStep::Idle,
        (io::ErrorKind::InvalidInput | io::ErrorKind::NotConnected, _) | (_, Some(9 | 22 | 88)) => {
            AcceptStep::Stop
        }
        _ => AcceptStep::Retry,
    }
}

fn serve_loop(core: Arc<Core>, table: Arc<ViewTable>, bind: Bind, stop: Arc<AtomicBool>) {
    let mut failing = false;
    let live = Arc::new(AtomicUsize::new(0));
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let accepted = match &bind {
            Bind::Tcp(l) => l.accept().map(|(s, _)| Stream::Tcp(s)),
            Bind::Unix { listener, .. } => listener.accept().map(|(s, _)| Stream::Unix(s)),
        };
        let inc = match accepted {
            Ok(s) => {
                failing = false;
                Some(s)
            }
            Err(e) => match after_accept_error(&e) {
                AcceptStep::Idle => None,
                AcceptStep::Retry => {
                    // one line per run of failures, not one per 50 ms
                    if !failing {
                        eprintln!("state service: accept failed ({e}); retrying");
                    }
                    failing = true;
                    None
                }
                AcceptStep::Stop => {
                    eprintln!("state service: listener unusable ({e}); the service stops");
                    break;
                }
            },
        };
        if let Some(s) = inc {
            // Over the cap the stream is dropped here, which closes it.
            let Some(slot) = Slot::take(&live) else {
                continue;
            };
            let core = Arc::clone(&core);
            let table = Arc::clone(&table);
            let stop = Arc::clone(&stop);
            let _ = std::thread::Builder::new()
                .name("xone-state-svc".into())
                .spawn(move || {
                    let _slot = slot;
                    handle(core, table, s, stop);
                });
        } else {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    if let Bind::Unix { path, .. } = bind {
        let _ = std::fs::remove_file(path);
    }
}

enum Stream {
    Tcp(std::net::TcpStream),
    Unix(std::os::unix::net::UnixStream),
}

impl Stream {
    fn run(mut self, core: &Core, table: &ViewTable, stop: &AtomicBool) {
        match &mut self {
            Stream::Tcp(s) => {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                session(core, table, s, stop);
            }
            Stream::Unix(s) => {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                session(core, table, s, stop);
            }
        }
    }
}

fn handle(core: Arc<Core>, table: Arc<ViewTable>, s: Stream, stop: Arc<AtomicBool>) {
    s.run(&core, &table, &stop);
}

fn session(
    core: &Core,
    table: &ViewTable,
    io: &mut (impl io::Read + io::Write),
    stop: &AtomicBool,
) {
    let mut hello = Deadline {
        inner: io,
        deadline: Instant::now() + HELLO_DEADLINE,
    };
    let first: Request = match read_msg_max(&mut hello, MAX_HELLO) {
        Ok(r) => r,
        Err(_) => return,
    };
    let Request::Hello { token } = first else {
        let _ = write_msg(io, &Response::error("unauthenticated", "hello required"));
        return;
    };
    if !table.check_token(&token) {
        let _ = write_msg(io, &Response::error("unauthenticated", "invalid token"));
        return;
    }
    if write_msg(
        io,
        &Response::Hello {
            generation: table.generation(),
        },
    )
    .is_err()
    {
        return;
    }
    while !stop.load(Ordering::Relaxed) {
        let req: Request = match read_msg(io) {
            Ok(r) => r,
            Err(_) => break,
        };
        let resp = handle_req(core, table, req);
        if write_msg(io, &resp).is_err() {
            break;
        }
    }
}

fn handle_req(core: &Core, table: &ViewTable, req: Request) -> Response {
    match req {
        Request::Hello { .. } => Response::error("unauthenticated", "already authenticated"),
        Request::Head => {
            let (number, hash) = core.head();
            Response::Head {
                hash,
                number,
                generation: table.generation(),
            }
        }
        Request::Pin { block } => {
            let (hash, number) = match block {
                Some(h) if h != B256::ZERO => {
                    let n = match core.number_of(h) {
                        Some(n) => n,
                        None => {
                            return Response::error(
                                "missing-history",
                                format!("header {h} not found"),
                            )
                        }
                    };
                    (h, n)
                }
                _ => {
                    let (n, h) = core.head();
                    (h, n)
                }
            };
            match table.pin(hash, number) {
                Ok((view, generation)) => Response::Pinned {
                    view,
                    generation,
                    block: hash,
                    number,
                },
                Err(e) => Response::error("unavailable", e),
            }
        }
        Request::Unpin { view } => {
            table.unpin(view);
            Response::Unpinned
        }
        Request::Account {
            view,
            generation,
            address,
        } => match table.lookup(view, generation) {
            Err(e) => e.response(),
            Ok(pin) => match read_account(core, pin.block, address) {
                Ok(r) => r,
                Err(e) => e,
            },
        },
        Request::Storage {
            view,
            generation,
            address,
            slot,
        } => match table.lookup(view, generation) {
            Err(e) => e.response(),
            Ok(pin) => match read_storage(core, pin.block, address, slot) {
                Ok(r) => r,
                Err(e) => e,
            },
        },
        Request::Code {
            view,
            generation,
            hash,
        } => match table.lookup(view, generation) {
            Err(e) => e.response(),
            Ok(_) => {
                let code = core.code(hash);
                Response::Code { code }
            }
        },
    }
}

fn read_account(
    core: &Core,
    block: B256,
    address: alloy_primitives::Address,
) -> Result<Response, Response> {
    let mut out = None;
    with_state(core, block, &mut |v| {
        out = Some(match v.account(address) {
            Some(a) => Response::Account {
                nonce: a.nonce,
                balance: balance_hex(&a.balance.to_be_bytes()),
                storage_root: a.storage_root,
                code_hash: a.code_hash,
                present: true,
            },
            None => Response::Account {
                nonce: 0,
                balance: "0x0".into(),
                storage_root: alloy_primitives::B256::ZERO,
                code_hash: alloy_primitives::B256::ZERO,
                present: false,
            },
        });
    })?;
    // the flat row of a contract on disk state can hold an older storage root than the account
    // trie: the trie's is the answer, as `eth_getProof` gives it
    if let Some(Response::Account {
        storage_root,
        code_hash,
        present: true,
        ..
    }) = out.as_mut()
    {
        if core.disk_state && *code_hash != alloy_primitives::KECCAK256_EMPTY {
            let header = core
                .hist
                .read()
                .header_by_hash(block)
                .map(|h| h.into_owned());
            if let Some(h) = header {
                if let Ok(Some(p)) = core
                    .chain
                    .with_store(|s| s.disk_proof_at(h.number, h.state_root, address, &[]))
                {
                    *storage_root = p.storage_root;
                }
            }
        }
    }
    out.ok_or_else(|| Response::error("unavailable", "state not read"))
}

fn read_storage(
    core: &Core,
    block: B256,
    address: alloy_primitives::Address,
    slot: B256,
) -> Result<Response, Response> {
    let mut out = None;
    with_state(core, block, &mut |v| {
        out = Some(Response::Storage {
            value: B256::from(v.storage(address, slot).to_be_bytes()),
        });
    })?;
    out.ok_or_else(|| Response::error("unavailable", "state not read"))
}

fn with_state(core: &Core, block: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Response> {
    // Same resolution order as RpcState: fork, then history, else a typed miss.
    match core.with_fork_state(block, f) {
        Ok(()) => return Ok(()),
        Err(xone_state::Missing::ReadFailed) => {
            return Err(Response::error(
                "missing-history",
                format!("state of block {block} could not be read"),
            ));
        }
        Err(_) => {}
    }
    let (head, _) = core.head();
    let number = core.hist.read().number_of(block);
    match number.map(|n| core.with_history(n, block, f)) {
        Some(Ok(true)) => return Ok(()),
        Some(Err(e)) => {
            return Err(Response::error(
                "missing-history",
                format!("history of block {block}: {e}"),
            ));
        }
        _ => {}
    }
    let floor = head.saturating_sub(core.retention);
    Err(Response::error(
        "missing-history",
        format!(
            "state of block {} is below the retained window (floor {floor})",
            number.unwrap_or(head)
        ),
    ))
}

impl Service for StateService {
    fn name(&self) -> &str {
        "state-service"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let bind = self
            .bind
            .take()
            .ok_or_else(|| ServiceError("state service already started".into()))?;
        let core = Arc::clone(&self.core);
        let table = Arc::clone(&self.table);
        let stop = Arc::clone(&self.stop);
        let label = self.label.clone();
        let th = std::thread::Builder::new()
            .name("xone-state-svc-listen".into())
            .spawn(move || serve_loop(core, table, bind, stop))
            .map_err(|e| ServiceError(format!("state service: {e}")))?;
        self.thread = Some(th);
        eprintln!("rpc: state service listening on {label} (read-only, authenticated)");
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Writes a generated token to `path` with mode 0600. A file left by an
/// earlier run is removed first, so a wider mode on it (or a symlink in its
/// place) is never reused.
pub fn write_token_file(path: &Path, token: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{}: {e}", path.display()));
        }
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    use std::io::Write;
    writeln!(&mut f, "{token}").map_err(|e| format!("{}: {e}", path.display()))
}

/// A 32-byte hex token from the OS CSPRNG.
pub fn generate_token() -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| format!("state-service token: {e}"))?;
    Ok(alloy_primitives::hex::encode(b))
}

#[cfg(test)]
mod token_tests {
    use super::*;

    /// the token must not be a function of the clock. The old
    /// generator derived all 32 bytes from the nanosecond timestamp; replay
    /// that formula over every nanosecond around the call.
    #[test]
    fn generate_token_is_not_a_function_of_time() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        };
        let old = |t: u128| -> String {
            let mut b = [0u8; 32];
            for (i, slot) in b.iter_mut().enumerate() {
                *slot = ((t >> ((i % 16) * 8)) ^ ((i as u128) * 0x9e).wrapping_add(t << 1)) as u8;
                *slot ^= (i as u8).wrapping_mul(0x5d);
            }
            alloy_primitives::hex::encode(b)
        };
        let lo = now();
        let tok = generate_token().unwrap();
        let hi = now();
        assert_eq!(tok.len(), 64);
        assert!(
            (lo..=hi).all(|t| old(t) != tok),
            "token derived from the clock"
        );
        let a = alloy_primitives::hex::decode(&tok).unwrap();
        let b = alloy_primitives::hex::decode(generate_token().unwrap()).unwrap();
        assert!(a.iter().zip(&b).filter(|(x, y)| x != y).count() > 8);
    }

    /// The old clock generator ties byte `i` to byte `i + 16`: their XOR depends only on the low
    /// byte of `t << 1`. True when one of those 128 values explains all 16 pairs.
    fn clock_shaped(b: &[u8]) -> bool {
        (0..=255u8).step_by(2).any(|low| {
            (0..16u8).all(|i| {
                let j = i + 16;
                let add = |k: u8| k.wrapping_mul(0x9e).wrapping_add(low);
                b[usize::from(i)] ^ b[usize::from(j)]
                    == add(i) ^ add(j) ^ i.wrapping_mul(0x5d) ^ j.wrapping_mul(0x5d)
            })
        })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// Every token is 32 bytes, tokens made one after another differ, and none has
        /// the structure of the old clock generator.
        #[test]
        fn prop_tokens_are_32_random_bytes(n in 2usize..8) {
            let toks: Vec<Vec<u8>> = (0..n)
                .map(|_| alloy_primitives::hex::decode(generate_token().unwrap()).unwrap())
                .collect();
            for (i, a) in toks.iter().enumerate() {
                proptest::prop_assert_eq!(a.len(), 32);
                proptest::prop_assert!(!clock_shaped(a), "clock-shaped token {:?}", a);
                for b in &toks[i + 1..] {
                    proptest::prop_assert_ne!(a, b);
                }
            }
        }
    }

    /// A token file left with a wide mode is replaced by a 0600 one.
    #[test]
    fn token_file_is_0600_even_over_a_wider_file() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("xone-tok-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("rpc-state.token");
        std::fs::write(&p, "old\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_token_file(&p, "new").unwrap();
        let m = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o600);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod bind_tests {
    use super::*;

    fn dir(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-sbind-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_free_path_binds_and_a_stale_socket_is_replaced() {
        let d = dir("free");
        let p = d.join("s.sock");
        drop(bind_addr(p.to_str().unwrap()).unwrap()); // the socket file stays behind
        assert!(p.exists());
        bind_addr(p.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_data_file_and_a_live_socket_are_kept_and_bind_fails() {
        let d = dir("keep");
        let f = d.join("data");
        std::fs::write(&f, "x").unwrap();
        let e = bind_addr(f.to_str().unwrap()).err().unwrap();
        assert!(e.contains("not a socket"), "{e}");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "x");
        let live = d.join("live.sock");
        let l = UnixListener::bind(&live).unwrap();
        let e = bind_addr(live.to_str().unwrap()).err().unwrap();
        assert!(e.contains("another process is listening"), "{e}");
        UnixStream::connect(&live).unwrap();
        drop(l);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod accept_tests {
    use super::*;

    /// a passing accept failure is retried; only a broken listener stops the service.
    #[test]
    fn passing_accept_errors_retry_and_a_broken_listener_stops() {
        let os = io::Error::from_raw_os_error;
        assert_eq!(
            after_accept_error(&io::Error::from(io::ErrorKind::WouldBlock)),
            AcceptStep::Idle
        );
        // ECONNABORTED 103, EMFILE 24, ENFILE 23, ENOBUFS 105, ENOMEM 12
        for e in [103, 24, 23, 105, 12] {
            assert_eq!(after_accept_error(&os(e)), AcceptStep::Retry, "errno {e}");
        }
        for e in [9, 22, 88] {
            assert_eq!(after_accept_error(&os(e)), AcceptStep::Stop, "errno {e}");
        }
    }

    /// at most `MAX_SESSIONS` sessions hold a thread; a slot is given back when its
    /// session ends.
    #[test]
    fn audit_sec1304_sessions_are_capped_and_slots_come_back() {
        let live = Arc::new(AtomicUsize::new(0));
        let held: Vec<Slot> = (0..MAX_SESSIONS)
            .filter_map(|_| Slot::take(&live))
            .collect();
        assert_eq!(held.len(), MAX_SESSIONS);
        assert!(Slot::take(&live).is_none(), "over the cap");
        drop(held);
        assert_eq!(live.load(Ordering::Acquire), 0);
        assert!(Slot::take(&live).is_some());
    }

    /// a reader past its deadline fails, so a slow `hello` cannot hold a session.
    #[test]
    fn audit_sec1304_a_hello_past_its_deadline_is_refused() {
        let mut src: &[u8] = &[1, 0, 0, 0, b'1'];
        let mut late = Deadline {
            inner: &mut src,
            deadline: Instant::now(),
        };
        let mut b = [0u8; 1];
        assert_eq!(
            io::Read::read(&mut late, &mut b).map_err(|e| e.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        let mut on_time = Deadline {
            inner: &mut src,
            deadline: Instant::now() + HELLO_DEADLINE,
        };
        assert_eq!(io::Read::read(&mut on_time, &mut b).ok(), Some(1));
    }
}
