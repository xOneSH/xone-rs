//! The 0x88 pool of a gap block from an archive RPC (`--snap.gap-rpc`), for a snap sync whose state
//! peers are geth-XDC nodes: geth serves snap/1 only for its recent snapshot layers, so the 0x88
//! state of a gap block below the pivot is not on the wire (`spec/snap/pivot.md`).
//!
//! The source is untrusted. `eth_getProof(0x88, slots, G)` is asked for exactly the slots that
//! `gap_snapshot::build` reads (the candidates length and entries, then the cap of each; geth reads
//! the same in `rebuildGapSnapshotFromState`, `engine_v2/engine.go:1349-1360`), and every proof is
//! verified: the account against the state root of the header of `G`, which the node holds and has
//! linked, each slot against the storage root of that account (`xone_snap::rpcproof`). A forged field
//! or node fails; a source that withholds fails the sync with a typed error, never an empty pool.
//! At most 4 requests a second; the requests of one round go in one JSON-RPC batch. A busy source
//! (HTTP 429 or 5xx, or a dropped connection) is asked again with backoff; several sources
//! can be given (`--snap.gap-rpc a,b`), each tried in turn.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    time::{Duration, Instant},
};

use alloy_primitives::{hex, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use serde_json::{json, Value};
use xone_consensus::v2::gap_snapshot;
use xone_primitives::WideBalance;
use xone_snap::rpcproof::{verify_account, verify_slot};
use xone_state::{system_contracts::validator_0x88, Account, StateRead};

use crate::observe::wire;

/// Slots per request: geth has no cap, public gateways often do.
const BATCH: usize = 64;
/// the largest JSON-RPC answer read from the gap-fill endpoint. The largest answers are blocks with
/// their transactions and receipts; 256 MiB is far above any of them.
const MAX_ANSWER: u64 = 256 << 20;
/// The whole-call limit of one answer read.
pub(crate) const ANSWER_DEADLINE: Duration = Duration::from_secs(300);
/// A request every 250 ms at most.
const GAP: Duration = Duration::from_millis(250);
/// Rounds of "read, ask for what was missing": length, entries, caps, and slack.
const ROUNDS: usize = 16;
/// Retries of one request that met HTTP 429, a 5xx or a broken connection (a local xOne RPC
/// answered 429 to the first batch of a snap sync and the sync stopped).
const RETRIES: u32 = 6;
/// First backoff of a retry, doubled each time up to [`RETRY_CAP`].
const RETRY_BASE: Duration = Duration::from_millis(500);
/// Longest wait between two tries, a `Retry-After` header included.
const RETRY_CAP: Duration = Duration::from_secs(30);

/// The URLs of a `--snap.gap-rpc` value: one, or several separated by commas, tried in order.
pub fn urls(v: &str) -> Vec<&str> {
    v.split(',')
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .collect()
}

/// One `eth_getProof` answer, in request order.
pub struct Reply {
    pub account: Option<Account>,
    pub account_proof: Vec<Bytes>,
    pub slots: Vec<(U256, Vec<Bytes>)>,
}

pub trait ProofFetch {
    fn proof(&mut self, slots: &[B256]) -> Result<Reply, String>;

    /// One answer per chunk, in order: the requests of a round at once.
    fn proofs(&mut self, chunks: &[&[B256]]) -> Result<Vec<Reply>, String> {
        chunks.iter().map(|c| self.proof(c)).collect()
    }
}

/// `gap_snapshot::build` over the slots fetched so far; a slot not fetched yet is recorded and reads
/// as zero, and the caller asks for it and reads again.
struct Lazy<'a> {
    known: &'a BTreeMap<B256, U256>,
    miss: RefCell<BTreeSet<B256>>,
}

impl StateRead for Lazy<'_> {
    fn account(&self, _: Address) -> Option<Account> {
        None
    }
    fn storage(&self, a: Address, slot: B256) -> U256 {
        if a != validator_0x88::ADDRESS {
            return U256::ZERO;
        }
        match self.known.get(&slot) {
            Some(v) => *v,
            None => {
                self.miss.borrow_mut().insert(slot);
                U256::ZERO
            }
        }
    }
}

/// The pool of gap block `g` (state root `root`, from the verified header), every byte proven.
pub fn pool(f: &mut impl ProofFetch, root: B256, g: u64) -> Result<Vec<Address>, String> {
    let mut known: BTreeMap<B256, U256> = BTreeMap::new();
    let mut storage_root: Option<B256> = None;
    for _ in 0..ROUNDS {
        let lazy = Lazy {
            known: &known,
            miss: RefCell::default(),
        };
        let built = gap_snapshot::build(&lazy, g);
        let miss: Vec<B256> = lazy.miss.into_inner().into_iter().collect();
        if miss.is_empty() {
            return built.map(|p| p.candidates).map_err(|e| e.to_string());
        }
        let chunks: Vec<&[B256]> = miss.chunks(BATCH).collect();
        let replies = f.proofs(&chunks)?;
        if replies.len() != chunks.len() {
            return Err("the batch holds another number of answers than asked".into());
        }
        for (chunk, r) in chunks.into_iter().zip(replies) {
            verify_account(
                root,
                validator_0x88::ADDRESS,
                r.account.as_ref(),
                &r.account_proof,
            )
            .map_err(|e| e.to_string())?;
            let acc = r.account.ok_or("no 0x88 account at the gap block")?;
            if *storage_root.get_or_insert(acc.storage_root) != acc.storage_root {
                return Err("the storage root changed between answers".into());
            }
            if r.slots.len() != chunk.len() {
                return Err("the answer holds another number of slots than asked".into());
            }
            for (slot, (v, p)) in chunk.iter().zip(r.slots) {
                verify_slot(acc.storage_root, *slot, v, &p).map_err(|e| e.to_string())?;
                known.insert(*slot, v);
            }
        }
    }
    Err(format!("the pool needs more than {ROUNDS} rounds of slots"))
}

/// The source answered, with an error, that it no longer holds the state of the block (geth: `state
/// 0x... is not available`, `missing trie node`; xOne: `no state for block hash 0x...`). A transport failure, a bad proof or a forged field is
/// not this: those still fail the sync.
pub fn state_unavailable(err: &str) -> bool {
    err.contains("rpc error:")
        && !no_such_method(err)
        && (err.contains("is not available")
            || err.contains("missing trie node")
            // an xOne node past its state window
            || err.contains("no state for block")
            || err.contains("outside the retained state window")
            || err.contains("too far below the head to prove")
            // an older xOne node named a block below its window a damaged datadir
            || err.contains("undone does not give the state root"))
}

/// The source answered that it has no such JSON-RPC method (public gateways answer `the method
/// eth_getProof does not exist/is not available`, which is not a pruned state).
pub fn no_such_method(err: &str) -> bool {
    err.contains("rpc error:")
        && (err.contains("-32601")
            || err.contains("does not exist/is not available")
            || err.contains("Method not found")
            || err.contains("method not found"))
}

/// The host part of a `--snap.gap-rpc` URL for a log line or an error, without path, query or
/// user info (a URL can carry an API key).
pub fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    auth.rsplit_once('@').map_or(auth, |(_, h)| h).to_string()
}

/// Why [`probe_state`] found the node unfit, or could not tell.
#[derive(Debug, PartialEq, Eq)]
pub enum Probe {
    /// The node answered that it has no state at `number` (its head `head`).
    Pruned { head: u64, number: u64, why: String },
    /// The node has no `eth_getProof`: it cannot serve a gap block at any depth.
    NoProof(String),
    /// Not reachable, or an answer that is not about state.
    Other(String),
}

/// `eth_blockNumber`, then the 0x88 account proof `depth` blocks below that head, when
/// `needed(head)`. `Ok(None)` when not needed, `Ok(Some((head, number)))` when the node holds it.
pub fn probe_state(
    url: &str,
    depth: u64,
    needed: impl FnOnce(u64) -> bool,
) -> Result<Option<(u64, u64)>, Probe> {
    let mut rpc = Rpc::new(url, 0).map_err(Probe::Other)?;
    probe_with(&mut |m, p| rpc.call(m, p), depth, needed)
}

fn probe_with(
    call: &mut dyn FnMut(&str, Value) -> Result<Value, String>,
    depth: u64,
    needed: impl FnOnce(u64) -> bool,
) -> Result<Option<(u64, u64)>, Probe> {
    let head = call("eth_blockNumber", json!([]))
        .and_then(|v| quantity(&v))
        .map_err(Probe::Other)?;
    let head = u64::try_from(head).map_err(|_| Probe::Other("head above 2^64".into()))?;
    if !needed(head) {
        return Ok(None);
    }
    let number = head.saturating_sub(depth);
    let params = json!([
        format!("{:#x}", validator_0x88::ADDRESS),
        Vec::<String>::new(),
        format!("{number:#x}")
    ]);
    match call("eth_getProof", params) {
        Ok(_) => Ok(Some((head, number))),
        Err(e) if no_such_method(&e) => Err(Probe::NoProof(e)),
        Err(e) if state_unavailable(&e) => Err(Probe::Pruned {
            head,
            number,
            why: e,
        }),
        Err(e) => Err(Probe::Other(e)),
    }
}

/// A JSON-RPC endpoint over HTTP(S), blocking.
pub struct Rpc {
    target: wire::Target,
    number: u64,
    last: Option<Instant>,
    pub requests: u64,
    /// Requests asked again after a 429, a 5xx or a broken connection.
    pub retries: u64,
    /// How a retry waits (a test does not sleep).
    pause: fn(Duration),
}

/// Why one try of a request failed.
enum Try {
    /// Busy or broken in transit: asked again, after `wait` when the source named one.
    Again(String, Option<Duration>),
    Fail(String),
}

impl Rpc {
    /// `url`: `https://host[:port][/path]` or `http://...`. Plain HTTP is allowed: the answers are
    /// verified, so the channel needs no trust.
    pub fn new(url: &str, number: u64) -> Result<Self, String> {
        Ok(Self {
            target: wire::parse_target(url, ["https", "http"], "/")?,
            number,
            last: None,
            requests: 0,
            retries: 0,
            pause: std::thread::sleep,
        })
    }

    /// Consensus RLP of the block access list at `hash` (`eth_getRawBlockAccessList`).
    /// The bytes are not trusted until `try_apply_bal_block` checks the header commitment.
    pub fn raw_block_access_list(&mut self, hash: B256) -> Result<Bytes, String> {
        let v = self.call("eth_getRawBlockAccessList", json!([format!("{hash:#x}")]))?;
        if v.is_null() {
            return Err("no block access list".into());
        }
        let s = v.as_str().ok_or("not a hex string")?;
        let h = s.strip_prefix("0x").unwrap_or(s);
        let b = hex::decode(h).map_err(|e| e.to_string())?;
        Ok(Bytes::from(b))
    }

    /// The address behind `hash` from the archive node's preimage table (`debug_preimage`), checked
    /// by its hash: the source is not trusted. For an account above 2^256, whose address the
    /// executor needs and snap/1 does not carry.
    pub fn preimage(&mut self, hash: B256) -> Result<Address, String> {
        let v = self.call("debug_preimage", json!([format!("{hash:#x}")]))?;
        let b = hex::decode(v.as_str().ok_or("not a string")?).map_err(|e| e.to_string())?;
        let a: [u8; 20] = b
            .as_slice()
            .try_into()
            .map_err(|_| "not 20 bytes".to_string())?;
        let a = Address::from(a);
        if alloy_primitives::keccak256(a) != hash {
            return Err("the preimage does not hash to the key".into());
        }
        Ok(a)
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let v = self.post(&body)?;
        if let Some(e) = v.get("error") {
            return Err(format!("rpc error: {e}"));
        }
        v.get("result").cloned().ok_or_else(|| "no result".into())
    }

    /// `method` once per entry of `params`, in one JSON-RPC batch (one request against the rate);
    /// the results in the order of `params`.
    fn call_batch(&mut self, method: &str, params: Vec<Value>) -> Result<Vec<Value>, String> {
        let n = params.len();
        let body: Vec<Value> = params
            .into_iter()
            .enumerate()
            .map(|(i, p)| json!({"jsonrpc":"2.0","id":i,"method":method,"params":p}))
            .collect();
        let v = self.post(&Value::Array(body))?;
        let mut out: Vec<Option<Value>> = vec![None; n];
        for a in v.as_array().ok_or("not a batch answer")? {
            if let Some(e) = a.get("error") {
                return Err(format!("rpc error: {e}"));
            }
            let i = a
                .get("id")
                .and_then(Value::as_u64)
                .and_then(|i| usize::try_from(i).ok())
                .filter(|i| *i < n)
                .ok_or("a batch answer with an unknown id")?;
            out[i] = Some(a.get("result").cloned().ok_or("no result")?);
        }
        out.into_iter()
            .map(|r| r.ok_or_else(|| "a batch answer is missing".to_string()))
            .collect()
    }

    fn post(&mut self, body: &Value) -> Result<Value, String> {
        let body = body.to_string();
        let mut wait = RETRY_BASE;
        let mut tries = 0u32;
        loop {
            match self.post_once(&body) {
                Ok(v) => return Ok(v),
                Err(Try::Fail(e)) => return Err(e),
                Err(Try::Again(e, _)) if tries >= RETRIES => {
                    return Err(format!("{e} (after {RETRIES} retries)"))
                }
                Err(Try::Again(e, after)) => {
                    tries += 1;
                    self.retries += 1;
                    let w = after.unwrap_or(wait).min(RETRY_CAP);
                    // one line for the first retry of a source, then one per 20
                    if self.retries == 1 || self.retries.is_multiple_of(20) {
                        eprintln!(
                            "snap: --snap.gap-rpc {}: {e}; retry {tries} of {RETRIES} in {} ms ({} retries so far)",
                            self.target.host,
                            w.as_millis(),
                            self.retries
                        );
                    }
                    (self.pause)(w);
                    wait = (wait * 2).min(RETRY_CAP);
                }
            }
        }
    }

    fn post_once(&mut self, body: &str) -> Result<Value, Try> {
        if let Some(t) = self.last {
            if let Some(w) = GAP.checked_sub(t.elapsed()) {
                std::thread::sleep(w);
            }
        }
        self.last = Some(Instant::now());
        self.requests += 1;
        let t = &self.target;
        let again = |e: String| Try::Again(e, None);
        let (mut s, _) =
            wire::connect(t, true, Duration::from_secs(10)).map_err(|e| again(e.to_string()))?;
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            t.path,
            t.host,
            body.len()
        );
        s.write_all(req.as_bytes())
            .map_err(|e| again(e.to_string()))?;
        let raw = read_answer(&mut s, MAX_ANSWER, ANSWER_DEADLINE).map_err(again)?;
        if let Some((code, after)) = busy(&raw) {
            return Err(Try::Again(format!("http {code}"), after));
        }
        http_json(&raw).map_err(Try::Fail)
    }
}

/// The status of an answer that asks to come back later: 429 or a 5xx, with its `Retry-After`
/// in seconds when given. `None` for any other status.
fn busy(raw: &[u8]) -> Option<(u16, Option<Duration>)> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let mut lines = head.lines();
    let code: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    if code != 429 && !(500..600).contains(&code) {
        return None;
    }
    let after = lines
        .filter_map(|l| l.strip_prefix("retry-after:"))
        .find_map(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    Some((code, after))
}

/// The finalized execution block (number, hash) of the operator's beacon node (`--snap.beacon`):
/// `GET /eth/v1/beacon/blinded_blocks/finalized` (`execution_payload_header`), else
/// `/eth/v2/beacon/blocks/finalized` (`execution_payload`), `{block_number, block_hash}`. The pivot
/// of an Ethereum snap sync. Trusted as the operator's own consensus client; the state downloaded
/// for it is still checked against the header's state root.
///
/// the blinded block first. A checkpoint-synced Lighthouse keeps its blocks blinded and
/// rebuilds the full one from the execution client, which is the node still downloading: on the
/// box Hoodi run the full-block endpoint answered 500 and the sync stopped.
pub fn beacon_finalized(url: &str) -> Result<(u64, B256), String> {
    match beacon_finalized_exec(url)? {
        Finalized::At(n, h) => Ok((n, h)),
        Finalized::Hash(h) => Err(format!(
            "no execution payload envelope for the finalized block; only its parent {h} is known"
        )),
    }
}

/// The finalized execution block of `--snap.beacon`: its number and hash, or under Gloas only the
/// hash when the envelope is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finalized {
    /// Number and hash.
    At(u64, B256),
    /// Hash only: the bid's `parent_block_hash`. The number comes from a peer header.
    Hash(B256),
}

/// [`beacon_finalized`], with the Gloas bid fallback: a consensus client anchored at a finalized
/// checkpoint has no envelope for the anchor block and answers 404 until finality moves past it.
/// The full block still holds the bid, whose `parent_block_hash` is the execution block of the
/// finalized state.
pub fn beacon_finalized_exec(url: &str) -> Result<Finalized, String> {
    let blinded = match beacon_get(url, "/eth/v1/beacon/blinded_blocks/finalized")
        .and_then(|v| finalized_of(&v, "execution_payload_header"))
    {
        Ok((n, h)) => return Ok(Finalized::At(n, h)),
        Err(e) => e,
    };
    let block = beacon_get(url, "/eth/v2/beacon/blocks/finalized");
    let full = match block
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|v| finalized_of(v, "execution_payload"))
    {
        Ok((n, h)) => return Ok(Finalized::At(n, h)),
        Err(e) => e,
    };
    // Gloas (ePBS, Sepolia since the Amsterdam fork): the block holds a bid without a block
    // number; the payload's own envelope names number and hash
    let env = match beacon_get(url, "/eth/v1/beacon/execution_payload_envelopes/finalized")
        .and_then(|v| envelope_finalized(&v))
    {
        Ok((n, h)) => return Ok(Finalized::At(n, h)),
        Err(e) => e,
    };
    block
        .and_then(|v| bid_parent(&v))
        .map(Finalized::Hash)
        .map_err(|bid| format!("{full} (envelope: {env}; bid: {bid}) (blinded block: {blinded})"))
}

/// Pause before the first re-ask of a finalized-block read that failed in transit, doubled up to
/// [`BEACON_RETRY_CAP`].
#[cfg(not(test))]
const BEACON_RETRY_BASE: Duration = Duration::from_secs(5);
#[cfg(test)]
const BEACON_RETRY_BASE: Duration = Duration::ZERO;
/// Longest pause between two re-asks of the beacon node.
const BEACON_RETRY_CAP: Duration = Duration::from_secs(60);
/// Most re-asks of one finalized-block read: about nine minutes of waiting in all.
const BEACON_RETRIES: u32 = 12;

/// Whether a failed finalized-block read ([`beacon_finalized_exec`]) is a matter of timing: a read
/// that timed out (EAGAIN is how a socket read timeout shows), a dropped or refused connection, an
/// empty or unfinished answer, HTTP 429 or a 5xx, or a 404 (the finalized block or its envelope is not
/// there yet). Anything else (a malformed URL, TLS, a refusal such as 401 or 403, a body that is not
/// the expected JSON) is the operator's to fix and is not asked again.
pub(crate) fn beacon_error_is_transient(e: &str) -> bool {
    let e = e.to_ascii_lowercase();
    const IO: [&str; 11] = [
        "os error 11)",
        "resource temporarily unavailable",
        "timed out",
        "would block",
        "answer not complete",
        "empty answer",
        "connection reset",
        "connection refused",
        "connection aborted",
        "broken pipe",
        "unexpected eof",
    ];
    if IO.iter().any(|m| e.contains(m)) {
        return true;
    }
    e.match_indices("http http/1.1 ").any(|(i, m)| {
        e[i + m.len()..]
            .split_whitespace()
            .next()
            .and_then(|c| c.parse::<u16>().ok())
            .is_some_and(|c| c == 404 || c == 429 || (500..600).contains(&c))
    })
}

/// [`beacon_finalized_exec`], asked again with backoff while it fails in transit
/// ([`beacon_error_is_transient`]), up to [`BEACON_RETRIES`] times. `pause` waits and returns false
/// when the caller must stop; `say` gets one line per re-ask. A failure that is not transient is
/// returned at once, and so is the last one when the tries are used up.
pub fn beacon_finalized_retrying(
    url: &str,
    pause: &mut dyn FnMut(Duration) -> bool,
    say: &mut dyn FnMut(&str),
) -> Result<Finalized, String> {
    let mut wait = BEACON_RETRY_BASE;
    let mut tries = 0u32;
    loop {
        let e = match beacon_finalized_exec(url) {
            Ok(f) => return Ok(f),
            Err(e) => e,
        };
        if !beacon_error_is_transient(&e) || tries >= BEACON_RETRIES {
            return Err(e);
        }
        tries += 1;
        say(&format!(
            "--snap.beacon did not answer in time ({}); asking again in {} s (retry {tries} of {BEACON_RETRIES})",
            e.chars().take(160).collect::<String>(),
            wait.as_secs()
        ));
        if !pause(wait) {
            return Err(e);
        }
        wait = (wait * 2).min(BEACON_RETRY_CAP);
    }
}

/// `data.message.body.signed_execution_payload_bid.message.parent_block_hash` of a Gloas block: the
/// latest execution block of its (pre-envelope) state. Zero is refused.
fn bid_parent(v: &Value) -> Result<B256, String> {
    let at = "data.message.body.signed_execution_payload_bid.message";
    let m = descend(
        v,
        &[
            "data",
            "message",
            "body",
            "signed_execution_payload_bid",
            "message",
        ],
    )?;
    let h = m
        .get("parent_block_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no {at}.parent_block_hash"))?
        .parse::<B256>()
        .map_err(|e| format!("{at}.parent_block_hash: {e}"))?;
    if h == B256::ZERO {
        return Err(format!("{at}.parent_block_hash is zero"));
    }
    Ok(h)
}

/// `GET /eth/v1/beacon/execution_payload_envelopes/{id}` (Gloas): the parent of
/// `data.message.payload`.
///
/// the finalized beacon state is the block state, before its envelope. Its latest
/// execution block is the bid's parent, and a checkpoint-synced consensus client anchored there
/// sends that block as the head. A pivot at the envelope's own block is one block above it, so
/// `forkchoiceUpdated` to the parent finds no state, and the node stays there while finality
/// does not move. The parent is the pivot; the envelope's block then imports on top of it.
fn envelope_finalized(v: &Value) -> Result<(u64, B256), String> {
    let p = descend(v, &["data", "message", "payload"])?;
    let (n, _) = payload_numbers(p, "data.message.payload")?;
    let parent = p
        .get("parent_hash")
        .and_then(Value::as_str)
        .ok_or("no data.message.payload.parent_hash")?
        .parse::<B256>()
        .map_err(|e| format!("data.message.payload.parent_hash: {e}"))?;
    let n = n
        .checked_sub(1)
        .ok_or("data.message.payload.block_number: 0 has no parent")?;
    Ok((n, parent))
}

/// The member `path` of `v`, one key at a time: the error names the first key that is missing, so a
/// response without `message` is not reported as a payload without a block number.
fn descend<'a>(v: &'a Value, path: &[&str]) -> Result<&'a Value, String> {
    let mut at = v;
    let mut seen = String::new();
    for key in path {
        if !seen.is_empty() {
            seen.push('.');
        }
        seen.push_str(key);
        at = at
            .get(key)
            .filter(|m| !m.is_null())
            .ok_or_else(|| format!("no {seen}"))?;
    }
    Ok(at)
}

/// `block_number` (a decimal string) and `block_hash` of an execution payload object found at `at`.
fn payload_numbers(p: &Value, at: &str) -> Result<(u64, B256), String> {
    let n = p
        .get("block_number")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no {at}.block_number"))?
        .parse::<u64>()
        .map_err(|e| format!("{at}.block_number: {e}"))?;
    let h = p
        .get("block_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no {at}.block_hash"))?
        .parse::<B256>()
        .map_err(|e| format!("{at}.block_hash: {e}"))?;
    Ok((n, h))
}

pub(crate) fn beacon_get(url: &str, path: &str) -> Result<Value, String> {
    beacon_get_with(url, path, &[])
}

/// [`beacon_get`] with extra `Name: value` request headers (an API key of a hosted beacon
/// API). A header with a control character or without a name is refused; errors never echo it.
pub(crate) fn beacon_get_with(url: &str, path: &str, headers: &[String]) -> Result<Value, String> {
    let mut extra = String::new();
    for h in headers {
        let ok = h
            .split_once(':')
            .is_some_and(|(n, _)| !n.trim().is_empty() && !n.contains(|c: char| c.is_whitespace()))
            && !h.chars().any(char::is_control);
        if !ok {
            return Err("a --beacon.api.header is not `Name: value`".into());
        }
        extra.push_str(h);
        extra.push_str("\r\n");
    }
    let t = wire::parse_target(url, ["https", "http"], "/")?;
    let (mut s, _) = wire::connect(&t, true, Duration::from_secs(10)).map_err(|e| e.to_string())?;
    let req = format!(
        "GET {}{path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\n{extra}Connection: close\r\n\r\n",
        t.path.trim_end_matches('/'),
        t.authority()
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    http_json(&read_answer(&mut s, MAX_ANSWER, ANSWER_DEADLINE)?)
}

/// An HTTP answer read up to `max` bytes (the beacon read had no cap) and within `total` for the
/// whole call: a peer that sends one byte per read timeout cannot hold the caller for ever. The
/// deadline is checked between reads, so a call may overrun it by one socket read timeout.
/// A TLS peer that closes without close_notify ends the read with an error after the body, so an
/// error with bytes read is not a failure.
pub(crate) fn read_answer(r: &mut impl Read, max: u64, total: Duration) -> Result<Vec<u8>, String> {
    let end = Instant::now() + total;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let mut res = Ok(());
    loop {
        if Instant::now() >= end {
            return Err(format!("answer not complete within {}s", total.as_secs()));
        }
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                res = Err(e);
                break;
            }
        }
        if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max {
            return Err(format!("answer larger than {max} bytes"));
        }
    }
    if raw.is_empty() {
        return Err(res.err().map_or("empty answer".into(), |e| e.to_string()));
    }
    Ok(raw)
}

fn finalized_of(v: &Value, field: &str) -> Result<(u64, B256), String> {
    let p = descend(v, &["data", "message", "body", field])?;
    payload_numbers(p, &format!("data.message.body.{field}"))
}

/// Whether a header block has `Transfer-Encoding` with `chunked` as the last coding (RFC 9112
/// 6.1): the name in any case, any spacing, a list such as `gzip, chunked`.
fn is_chunked(head: &str) -> bool {
    head.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(n, v)| {
            n.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.rsplit(',')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("chunked"))
        })
    })
}

/// The JSON body of an HTTP/1.1 response (status 200, identity or chunked).
pub(crate) fn http_json(raw: &[u8]) -> Result<Value, String> {
    let at = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no end of headers")?;
    let head = String::from_utf8_lossy(&raw[..at]).to_ascii_lowercase();
    if !head.starts_with("http/1.1 200") && !head.starts_with("http/1.0 200") {
        return Err(format!("http {}", head.lines().next().unwrap_or("")));
    }
    let mut body = &raw[at + 4..];
    let owned;
    if is_chunked(&head) {
        let mut out = Vec::new();
        loop {
            let nl = body
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or("bad chunk")?;
            let n = usize::from_str_radix(
                String::from_utf8_lossy(&body[..nl])
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim(),
                16,
            )
            .map_err(|_| "bad chunk size")?;
            body = &body[nl + 2..];
            if n == 0 {
                break;
            }
            out.extend_from_slice(body.get(..n).ok_or("short chunk")?);
            body = body.get(n + 2..).ok_or("short chunk")?;
        }
        owned = out;
        body = &owned;
    }
    serde_json::from_slice(body).map_err(|e| e.to_string())
}

fn quantity(v: &Value) -> Result<U256, String> {
    let s = v.as_str().ok_or("not a quantity")?;
    let h = s.strip_prefix("0x").ok_or("quantity without 0x")?;
    if h.is_empty() {
        return Err("empty quantity".into());
    }
    U256::from_str_radix(h, 16).map_err(|e| e.to_string())
}

fn hash(v: &Value) -> Result<B256, String> {
    let b = hex::decode(v.as_str().ok_or("not hex")?).map_err(|e| e.to_string())?;
    (b.len() == 32)
        .then(|| B256::from_slice(&b))
        .ok_or("not 32 bytes".into())
}

fn nodes(v: &Value) -> Result<Vec<Bytes>, String> {
    v.as_array()
        .ok_or("proof is not a list")?
        .iter()
        .map(|n| {
            hex::decode(n.as_str().ok_or("node is not hex")?)
                .map(Bytes::from)
                .map_err(|e| e.to_string())
        })
        .collect()
}

impl Rpc {
    fn proof_params(&self, slots: &[B256]) -> Value {
        let keys: Vec<String> = slots.iter().map(|s| format!("{s:#x}")).collect();
        json!([
            format!("{:#x}", validator_0x88::ADDRESS),
            keys,
            format!("{:#x}", self.number)
        ])
    }
}

impl ProofFetch for Rpc {
    fn proof(&mut self, slots: &[B256]) -> Result<Reply, String> {
        let r = self.call("eth_getProof", self.proof_params(slots))?;
        reply_of(&r)
    }

    fn proofs(&mut self, chunks: &[&[B256]]) -> Result<Vec<Reply>, String> {
        if chunks.len() < 2 {
            return chunks.iter().map(|c| self.proof(c)).collect();
        }
        let params = chunks.iter().map(|c| self.proof_params(c)).collect();
        self.call_batch("eth_getProof", params)?
            .iter()
            .map(reply_of)
            .collect()
    }
}

/// One `eth_getProof` result.
fn reply_of(r: &Value) -> Result<Reply, String> {
    let balance = quantity(&r["balance"])?;
    let acc = Account {
        nonce: quantity(&r["nonce"])?.saturating_to::<u64>(),
        balance: WideBalance::from_be_bytes(&balance.to_be_bytes_trimmed_vec()),
        storage_root: hash(&r["storageHash"])?,
        code_hash: hash(&r["codeHash"])?,
    };
    let empty = acc.nonce == 0
        && balance.is_zero()
        && acc.storage_root == Account::default().storage_root
        && acc.code_hash == KECCAK256_EMPTY;
    let sp = r["storageProof"].as_array().ok_or("no storageProof")?;
    Ok(Reply {
        account: (!empty).then_some(acc),
        account_proof: nodes(&r["accountProof"])?,
        slots: sp
            .iter()
            .map(|s| Ok((quantity(&s["value"])?, nodes(&s["proof"])?)))
            .collect::<Result<_, String>>()?,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_block_outside_the_window_of_an_xone_node_is_state_unavailable() {
        for m in [
            "state of block 110075850 is outside the retained state window (oldest 110075900)",
            "more than 1000000 state changes between block 7 and the head 9: too far below the head to prove",
            // the message of an older xOne node
            "damaged datadir: the head state with blocks 110075851..=110078991 undone does not give the state root of block 110075850",
        ] {
            let e = format!(r#"rpc error: {{"code":-32000,"message":"{m}"}}"#);
            assert!(super::state_unavailable(&e), "{m}");
        }
        assert!(!super::state_unavailable(
            r#"rpc error: {"code":-32000,"message":"damaged datadir: changeset of block 9"}"#
        ));
    }

    #[test]
    fn gap_rpc_urls_are_split_on_commas() {
        assert_eq!(super::urls("http://a:1"), ["http://a:1"]);
        assert_eq!(
            super::urls(" http://a:1 , https://b/x,,"),
            ["http://a:1", "https://b/x"]
        );
        assert!(super::urls("").is_empty());
    }

    #[test]
    fn busy_answers_are_429_and_5xx_with_retry_after() {
        let a = |s: &str| super::busy(s.as_bytes());
        assert_eq!(
            a("HTTP/1.1 429 Too Many Requests\r\n\r\n"),
            Some((429, None))
        );
        assert_eq!(
            a("HTTP/1.1 503 Service Unavailable\r\nRetry-After: 3\r\n\r\n"),
            Some((503, Some(std::time::Duration::from_secs(3))))
        );
        assert_eq!(a("HTTP/1.1 200 OK\r\n\r\n{}"), None);
        assert_eq!(a("HTTP/1.1 404 Not Found\r\n\r\n"), None);
    }

    /// A local HTTP server that answers each connection with the next of `answers`.
    fn serve(answers: Vec<&'static str>) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for a in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut s, &mut buf);
                let _ = std::io::Write::write_all(&mut s, a.as_bytes());
            }
        });
        url
    }

    /// A local beacon node that answers each connection with the next of `answers`.
    fn serve_owned(answers: Vec<String>) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for a in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut s, &mut buf);
                let _ = std::io::Write::write_all(&mut s, a.as_bytes());
            }
        });
        url
    }

    fn finalized_block() -> String {
        let body = format!(
            r#"{{"data":{{"message":{{"body":{{"execution_payload_header":{{"block_number":"4196000","block_hash":"0x{}"}}}}}}}}}}"#,
            "ab".repeat(32)
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// A read that fails in transit is asked again; the node answers at the second round.
    #[test]
    fn a_beacon_node_that_does_not_answer_the_first_read_is_asked_again() {
        // round one: the three endpoints each close the connection with no answer, as a node that
        // cannot answer in time does for a client whose read timed out; round two answers
        let mut answers = vec![String::new(), String::new(), String::new()];
        answers.push(finalized_block());
        let url = serve_owned(answers);
        let mut said = Vec::new();
        let got = super::beacon_finalized_retrying(&url, &mut |_| true, &mut |l| {
            said.push(l.to_string())
        })
        .unwrap();
        assert!(matches!(got, super::Finalized::At(4_196_000, _)), "{got:?}");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("retry 1 of"), "{said:?}");
    }

    /// A node that never answers is asked a bounded number of times, then its error is returned.
    #[test]
    fn a_beacon_node_that_never_answers_is_asked_a_bounded_number_of_times() {
        let url = serve_owned(vec![
            String::new();
            3 * (super::BEACON_RETRIES as usize + 1)
        ]);
        let mut pauses = 0u32;
        let e = super::beacon_finalized_retrying(
            &url,
            &mut |_| {
                pauses += 1;
                true
            },
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(pauses, super::BEACON_RETRIES);
        assert!(super::beacon_error_is_transient(&e), "{e}");
    }

    /// A stop asked for while waiting ends the retries at once.
    #[test]
    fn a_stop_while_waiting_for_the_beacon_node_ends_the_retries() {
        let url = serve_owned(vec![String::new(); 3]);
        let mut pauses = 0u32;
        let r = super::beacon_finalized_retrying(
            &url,
            &mut |_| {
                pauses += 1;
                false
            },
            &mut |_| {},
        );
        assert!(r.is_err());
        assert_eq!(pauses, 1);
    }

    /// An answer that is not what was asked for is the operator's to fix: no second ask.
    #[test]
    fn a_beacon_answer_that_is_not_the_expected_json_is_not_asked_again() {
        let bad = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string();
        let url = serve_owned(vec![bad.clone(), bad.clone(), bad]);
        let mut pauses = 0u32;
        let e = super::beacon_finalized_retrying(
            &url,
            &mut |_| {
                pauses += 1;
                true
            },
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(pauses, 0, "{e}");
    }

    #[test]
    fn beacon_errors_that_are_timing_are_told_from_the_rest() {
        for e in [
            "Resource temporarily unavailable (os error 11)",
            "x (envelope: http http/1.1 404 not found; bid: Resource temporarily unavailable (os error 11))",
            "answer not complete within 300s",
            "empty answer",
            "http http/1.1 404 not found",
            "Connection refused (os error 111)",
            "http http/1.1 503 service unavailable",
            "http http/1.1 429 too many requests",
        ] {
            assert!(super::beacon_error_is_transient(e), "{e}");
        }
        for e in [
            "http http/1.1 401 unauthorized",
            "http http/1.1 403 forbidden",
            "no data.message.body.execution_payload.block_hash",
            "a --beacon.api.header is not `Name: value`",
            "bad URL host",
            "no end of headers",
        ] {
            assert!(!super::beacon_error_is_transient(e), "{e}");
        }
    }

    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 39\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x9\"}";

    #[test]
    fn a_busy_gap_rpc_is_asked_again_with_backoff() {
        let url = serve(vec![
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
            OK,
        ]);
        let mut r = super::Rpc::new(&url, 1).unwrap();
        r.pause = |_| {};
        let v = r.call("eth_blockNumber", serde_json::json!([])).unwrap();
        assert_eq!(v, "0x9");
        assert_eq!((r.requests, r.retries), (3, 2));
    }

    #[test]
    fn a_gap_rpc_that_stays_busy_fails_after_the_retries() {
        let busy = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n";
        let url = serve(vec![busy; super::RETRIES as usize + 1]);
        let mut r = super::Rpc::new(&url, 1).unwrap();
        r.pause = |_| {};
        let e = r
            .call("eth_blockNumber", serde_json::json!([]))
            .unwrap_err();
        assert!(e.contains("http 429") && e.contains("retries"), "{e}");
        assert_eq!(r.retries, u64::from(super::RETRIES));
    }

    #[test]
    fn a_client_error_is_not_retried() {
        let url = serve(vec!["HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"]);
        let mut r = super::Rpc::new(&url, 1).unwrap();
        r.pause = |_| {};
        assert!(r.call("eth_blockNumber", serde_json::json!([])).is_err());
        assert_eq!(r.retries, 0);
    }

    #[test]
    fn an_xone_node_past_its_state_window_is_state_unavailable() {
        assert!(super::state_unavailable(
            r#"rpc error: {"code":-32000,"message":"no state for block hash 0x04649a"}"#
        ));
        assert!(!super::state_unavailable(
            "no state for block hash 0x04649a"
        ));
    }

    use super::*;
    use alloy_primitives::keccak256;
    use xone_snap::mpt::Trie;
    use xone_state::system_contracts::{dyn_array_slot, mapping_slot};

    /// A 0x88 state with `n` candidates, served as proofs; `lie` flips one slot value.
    struct Fake {
        slots: BTreeMap<B256, U256>,
        acc_trie: Trie,
        sto_trie: Trie,
        acc: Account,
        lie: bool,
        calls: usize,
        batched: bool,
        batches: usize,
    }

    fn fake(n: u64, lie: bool) -> (Fake, B256, Vec<Address>) {
        let w = |s: U256| B256::from(s.to_be_bytes::<32>());
        let mut slots = BTreeMap::new();
        slots.insert(w(U256::from(validator_0x88::CANDIDATES)), U256::from(n));
        let mut want = Vec::new();
        let mut order = Vec::new();
        for i in 0..n {
            let a = Address::repeat_byte(u8::try_from(i + 1).unwrap());
            slots.insert(
                w(dyn_array_slot(U256::from(validator_0x88::CANDIDATES), i, 1)),
                U256::from_be_slice(a.as_slice()),
            );
            let cap = U256::from(1000 + i * 10);
            slots.insert(
                w(mapping_slot(
                    B256::left_padding_from(a.as_slice()),
                    validator_0x88::VALIDATORS_STATE,
                )
                .wrapping_add(U256::from(1))),
                cap,
            );
            order.push((a, cap));
        }
        order.sort_by_key(|a| std::cmp::Reverse(a.1));
        want.extend(order.into_iter().map(|(a, _)| a));
        let leaves = slots
            .iter()
            .map(|(k, v)| (keccak256(k), alloy_rlp::encode(v)))
            .collect();
        let sto_trie = Trie::build(&leaves);
        let acc = Account {
            storage_root: sto_trie.root,
            ..Default::default()
        };
        let mut al = BTreeMap::new();
        al.insert(keccak256(validator_0x88::ADDRESS), acc.rlp());
        for i in 1..20u8 {
            al.insert(
                keccak256(Address::repeat_byte(0xa0 + i)),
                Account::default().rlp(),
            );
        }
        let acc_trie = Trie::build(&al);
        let root = acc_trie.root;
        (
            Fake {
                slots,
                acc_trie,
                sto_trie,
                acc,
                lie,
                calls: 0,
                batched: false,
                batches: 0,
            },
            root,
            want,
        )
    }

    impl ProofFetch for Fake {
        fn proofs(&mut self, chunks: &[&[B256]]) -> Result<Vec<Reply>, String> {
            if self.batched {
                self.batches += 1;
            }
            chunks.iter().map(|c| self.proof(c)).collect()
        }

        fn proof(&mut self, slots: &[B256]) -> Result<Reply, String> {
            self.calls += 1;
            Ok(Reply {
                account: Some(self.acc.clone()),
                account_proof: self.acc_trie.prove(keccak256(validator_0x88::ADDRESS)),
                slots: slots
                    .iter()
                    .map(|s| {
                        let mut v = self.slots.get(s).copied().unwrap_or_default();
                        if self.lie && v == U256::from(1000) {
                            v += U256::from(1);
                        }
                        (v, self.sto_trie.prove(keccak256(s)))
                    })
                    .collect(),
            })
        }
    }

    #[test]
    fn host_of_drops_path_query_and_user_info() {
        assert_eq!(host_of("http://127.0.0.1:8545"), "127.0.0.1:8545");
        assert_eq!(
            host_of("https://u:key@rpc.example/v1/abc?k=1"),
            "rpc.example"
        );
        assert_eq!(host_of("rpc.example:80/x"), "rpc.example:80");
    }

    /// a pruned node answers "historical state ... is not available" one epoch back.
    #[test]
    fn a_pruned_gap_rpc_is_found_before_the_sync() {
        let mut call = |m: &str, p: Value| -> Result<Value, String> {
            match m {
                "eth_blockNumber" => Ok(json!("0x3e8")),
                "eth_getProof" => {
                    assert_eq!(p[2], json!("0x1f4"));
                    Err(r#"rpc error: {"code":-32000,"message":"historical state 0x27c0 is not available"}"#.into())
                }
                _ => unreachable!(),
            }
        };
        match probe_with(&mut call, 500, |_| true) {
            Err(Probe::Pruned { head, number, .. }) => assert_eq!((head, number), (1000, 500)),
            r => panic!("{r:?}"),
        }
    }

    /// the public gateways answer "the method eth_getProof does not exist/is not available": that is
    /// no proof method, not a pruned state.
    #[test]
    fn a_gap_rpc_without_eth_getproof_is_not_called_pruned() {
        let e = r#"rpc error: {"code":-32601,"message":"the method eth_getProof does not exist/is not available"}"#;
        assert!(no_such_method(e));
        assert!(!state_unavailable(e));
        let mut call = |m: &str, _: Value| -> Result<Value, String> {
            if m == "eth_blockNumber" {
                Ok(json!("0x3e8"))
            } else {
                Err(e.into())
            }
        };
        assert!(matches!(
            probe_with(&mut call, 500, |_| true),
            Err(Probe::NoProof(_))
        ));
    }

    #[test]
    fn an_archive_gap_rpc_passes_and_other_errors_do_not_stop_the_sync() {
        let mut ok = |m: &str, _: Value| -> Result<Value, String> {
            Ok(if m == "eth_blockNumber" {
                json!("0x3e8")
            } else {
                json!({})
            })
        };
        assert_eq!(probe_with(&mut ok, 500, |_| true), Ok(Some((1000, 500))));
        assert_eq!(probe_with(&mut ok, 500, |_| false), Ok(None));
        let mut down =
            |_: &str, _: Value| -> Result<Value, String> { Err("connection refused".into()) };
        assert!(matches!(
            probe_with(&mut down, 500, |_| true),
            Err(Probe::Other(_))
        ));
    }

    #[test]
    fn the_pool_is_read_through_proofs_in_stake_order() {
        let (mut f, root, want) = fake(150, false);
        let got = pool(&mut f, root, 100).unwrap();
        assert_eq!(got, want);
        assert!(f.calls >= 3, "length, entries, caps are separate rounds");
        // a round is one batch, however many chunks it has
        let (mut f, root, want) = fake(150, false);
        f.batched = true;
        assert_eq!(pool(&mut f, root, 100).unwrap(), want);
        assert!(
            f.batches <= 5 && f.calls > f.batches,
            "{} batches, {} chunks",
            f.batches,
            f.calls
        );
    }

    #[test]
    fn a_forged_slot_value_is_refused() {
        let (mut f, root, _) = fake(10, true);
        let e = pool(&mut f, root, 100).unwrap_err();
        assert!(e.contains("storage proof"), "{e}");
    }

    #[test]
    fn a_wrong_state_root_is_refused() {
        let (mut f, _, _) = fake(10, false);
        let e = pool(&mut f, B256::repeat_byte(7), 100).unwrap_err();
        assert!(e.contains("account proof"), "{e}");
    }

    #[test]
    fn audit_an_answer_is_read_up_to_its_cap_for_the_beacon_and_the_gap_endpoint() {
        let mut ok = std::io::Cursor::new(vec![7u8; 16]);
        assert_eq!(read_answer(&mut ok, 16, ANSWER_DEADLINE).unwrap().len(), 16);
        let mut big = std::io::Cursor::new(vec![7u8; 17]);
        assert_eq!(
            read_answer(&mut big, 16, ANSWER_DEADLINE).unwrap_err(),
            "answer larger than 16 bytes"
        );
        // an endless peer is cut at the cap, not read to the end
        let mut endless = std::io::repeat(1u8);
        assert!(read_answer(&mut endless, 1024, ANSWER_DEADLINE).is_err());
        let mut none = std::io::Cursor::new(Vec::new());
        assert_eq!(
            read_answer(&mut none, 16, ANSWER_DEADLINE).unwrap_err(),
            "empty answer"
        );
    }

    /// One byte per 20 ms, as a peer that drips: each read is fast, the call never ends.
    struct Drip;
    impl Read for Drip {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(Duration::from_millis(20));
            b[0] = b'x';
            Ok(1)
        }
    }

    #[test]
    fn a_dripping_peer_is_cut_at_the_whole_call_deadline() {
        let t = Instant::now();
        let e = read_answer(&mut Drip, u64::MAX, Duration::from_millis(200)).unwrap_err();
        assert!(e.contains("not complete within"), "{e}");
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn beacon_finalized_block_parses() {
        let v = json!({"version":"fulu","data":{"message":{"slot":"1","body":{"execution_payload":{
            "block_number":"1234567",
            "block_hash":"0x6d4fb4f4c7159eeff0ff081e586948d640393f0512028dca3e63831f25fee49e"}}}}});
        let (n, h) = finalized_of(&v, "execution_payload").unwrap();
        assert_eq!(n, 1_234_567);
        assert_eq!(
            h.to_string(),
            "0x6d4fb4f4c7159eeff0ff081e586948d640393f0512028dca3e63831f25fee49e"
        );
        assert!(finalized_of(&json!({"data":{}}), "execution_payload").is_err());
        // the blinded block of a checkpoint-synced Lighthouse names the same fields
        let b = json!({"data":{"message":{"body":{"execution_payload_header":{
            "block_number":"4038708",
            "block_hash":"0x796a5082e2e3d3edef96f17f3af96215df302a695ea55be0b019cecac6cfad24"}}}}});
        assert_eq!(
            finalized_of(&b, "execution_payload_header").unwrap().0,
            4_038_708
        );
        assert!(finalized_of(&b, "execution_payload").is_err());
    }

    /// the error names the first missing part of the response, not the block number of a payload that
    /// is not there; a wrong value names its field.
    #[test]
    fn a_malformed_beacon_answer_names_the_part_that_is_missing() {
        let f = |v: serde_json::Value| finalized_of(&v, "execution_payload").unwrap_err();
        assert_eq!(f(json!({})), "no data");
        assert_eq!(f(json!({"data": null})), "no data");
        assert_eq!(f(json!({"data": {}})), "no data.message");
        assert_eq!(f(json!({"data": {"message": {}}})), "no data.message.body");
        assert_eq!(
            f(json!({"data": {"message": {"body": {}}}})),
            "no data.message.body.execution_payload"
        );
        let at = "data.message.body.execution_payload";
        assert_eq!(
            f(json!({"data": {"message": {"body": {"execution_payload": {}}}}})),
            format!("no {at}.block_number")
        );
        let body = |n: serde_json::Value, h: serde_json::Value| json!({"data": {"message": {"body": {"execution_payload": {"block_number": n, "block_hash": h}}}}});
        let hash = json!("0x6d4fb4f4c7159eeff0ff081e586948d640393f0512028dca3e63831f25fee49e");
        assert!(f(body(json!("12x"), hash.clone())).starts_with(&format!("{at}.block_number: ")));
        assert_eq!(
            f(body(json!("1"), json!(null))),
            format!("no {at}.block_hash")
        );
        assert!(f(body(json!("1"), json!("0x12"))).starts_with(&format!("{at}.block_hash: ")));
        assert_eq!(
            envelope_finalized(&json!({"data": {}})).unwrap_err(),
            "no data.message"
        );
        assert_eq!(
            envelope_finalized(&json!({"data": {"message": {}}})).unwrap_err(),
            "no data.message.payload"
        );
        assert!(finalized_of(&body(json!("7"), hash), "execution_payload").is_ok());
    }

    #[test]
    fn a_missing_gloas_envelope_falls_back_to_the_bid_parent() {
        // Step 3: a checkpoint-anchored consensus client has no envelope for the anchor
        let at = "data.message.body.signed_execution_payload_bid.message";
        let bid = |p: serde_json::Value| {
            json!({"version":"gloas","data":{"message":{"body":{
            "signed_execution_payload_bid":{"message":{"parent_block_hash":p,
            "block_hash":"0x9fd8f557aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}}})
        };
        let h = bid_parent(&bid(json!(
            "0x6ce73f850f85aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        )))
        .unwrap();
        assert_eq!(
            h.to_string(),
            "0x6ce73f850f85aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            bid_parent(&bid(json!(
                "0x0000000000000000000000000000000000000000000000000000000000000000"
            )))
            .unwrap_err(),
            format!("{at}.parent_block_hash is zero")
        );
        assert_eq!(
            bid_parent(&bid(json!(null))).unwrap_err(),
            format!("no {at}.parent_block_hash")
        );
        assert!(bid_parent(&bid(json!("0x12"))).is_err());
        // a pre-Gloas block has no bid
        assert!(
            bid_parent(&json!({"data":{"message":{"body":{"execution_payload":{}}}}})).is_err()
        );
    }

    #[test]
    fn a_gloas_envelope_pivots_at_the_parent_the_finalized_state_commits_to() {
        // the pivot is the payload's parent, the block the finalized state commits to
        let v = json!({"version":"gloas","data":{"message":{"payload":{
            "block_number":"10966018",
            "parent_hash":"0x6ce73f850f85aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "block_hash":"0x796a5082e2e3d3edef96f17f3af96215df302a695ea55be0b019cecac6cfad24"}}}});
        let (n, h) = envelope_finalized(&v).unwrap();
        assert_eq!(n, 10_966_017);
        assert_eq!(
            h.to_string(),
            "0x6ce73f850f85aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert!(envelope_finalized(&json!({"data":{"message":{}}})).is_err());
        let no_parent = json!({"data":{"message":{"payload":{"block_number":"7",
            "block_hash":"0x796a5082e2e3d3edef96f17f3af96215df302a695ea55be0b019cecac6cfad24"}}}});
        assert_eq!(
            envelope_finalized(&no_parent).unwrap_err(),
            "no data.message.payload.parent_hash"
        );
        let genesis = json!({"data":{"message":{"payload":{"block_number":"0",
            "parent_hash":"0x0000000000000000000000000000000000000000000000000000000000000000",
            "block_hash":"0x796a5082e2e3d3edef96f17f3af96215df302a695ea55be0b019cecac6cfad24"}}}});
        assert!(envelope_finalized(&genesis).is_err());
        // a Gloas block has a bid, not a payload: the block-body reader finds no number
        let bid = json!({"data":{"message":{"body":{"signed_execution_payload_bid":{"message":{
            "block_hash":"0x796a5082e2e3d3edef96f17f3af96215df302a695ea55be0b019cecac6cfad24"}}}}}});
        assert!(finalized_of(&bid, "execution_payload").is_err());
    }

    #[test]
    fn http_bodies_plain_and_chunked() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n{\"result\":\"0x1\"}\n";
        assert_eq!(http_json(plain).unwrap()["result"], "0x1");
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{\"resu\r\na\r\nlt\":\"0x1\"}\r\n0\r\n\r\n";
        assert_eq!(http_json(chunked).unwrap()["result"], "0x1");
        assert!(http_json(b"HTTP/1.1 429 Too Many\r\n\r\n").is_err());
        for h in [
            "Transfer-Encoding:chunked",
            "transfer-encoding: gzip, Chunked",
        ] {
            let raw = format!("HTTP/1.1 200 OK\r\n{h}\r\n\r\n7\r\n{{\"a\":1}}\r\n0\r\n\r\n");
            assert_eq!(http_json(raw.as_bytes()).unwrap()["a"], 1, "{h}");
        }
    }
}
