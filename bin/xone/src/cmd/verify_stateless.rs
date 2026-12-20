//! `xone verify stateless`: check a range of blocks from RPC endpoints without holding
//! the state. Each block comes with its `debug_executionWitness`; it is executed on the witness
//! only (`xone_executor::stateless::execute`), and the state root, receipts root, gas used and
//! bloom are compared with the header. The headers must link by parent hash from a trusted anchor
//! hash. Blocks are independent, so workers verify them in parallel; a failed block is recorded
//! and the run goes on.
//!
//! Verdicts: `ok`, `root_mismatch` (a root, the gas used, the bloom or the requests differ from
//! the header), `missing_witness` (no witness, or the witness lacks data the block needs),
//! `fetch_timeout` (an endpoint timed out), `fetch_error` (the block was not served),
//! `exec_error` (the block does not decode or does not execute) and `chain_break` (the block
//! executes but its parent is not the previous block), `seal_invalid` (the header links but the
//! validators did not make it) and `seal_unchecked` (an earlier header failed, or a V2 epoch switch
//! or a V1 checkpoint inside the range has a list nothing trusted vouches for, so this one cannot
//! be checked). Not in this version: `--state proofs` and a contract-code cache.
//!
//! `--data-dir <dir>` keeps `progress.json`: the highest block of a contiguous run of `ok` blocks
//! from the anchor and its hash, written by temp file and rename. A run that finds it resumes
//! after that block (the hash is checked against the endpoint like an `--anchor`). `--block-list
//! <file>` verifies the listed blocks only: with no anchor the headers cannot be linked or sealed,
//! so that mode is reported `"anchored": false`. `--rps` limits the RPC calls per second of all
//! workers together.
//!
//! Seal checks (on unless `--no-seal-check`): the headers are followed in block order with
//! [`xone_sync::seal::SealChain`], so a chain that links by hash but was not signed by the
//! anchor epoch's masternodes (V1 seal, V2 quorum certificate and leader signature) is refused.
//! The only trusted input is `--anchor`; the epoch's masternodes are read from the epoch opening
//! header found by walking back from it. A new list that nothing trusted vouches for (a V2 epoch
//! switch, or a V1 checkpoint sealed by a masternode it adds, or listing a masternode the old list
//! lacks, a key twice, fewer than two distinct ones, or fewer than two thirds of the distinct
//! masternodes of the epoch the run started in) is not trusted: that block and
//! the ones after it are `seal_unchecked`, and a run with `--follow` or `--data-dir` stops there
//! until it is started again from a new trusted `--anchor` (see docs/ops/verify-stateless.md).
//! A list set from a trusted source is accepted when the checkpoint carries it exactly, and the
//! floor then follows it.

use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use clap::ArgMatches;
use serde_json::{json, Value};
use xone_chainspec::ChainSpec;
use xone_primitives::Header;
use xone_rpc_client::Client;
use xone_sync::seal::SealChain;

use super::verify_proofs::{proofs_block, Stats};

const VERDICTS: [&str; 10] = [
    "ok",
    "root_mismatch",
    "missing_witness",
    "fetch_timeout",
    "fetch_error",
    "exec_error",
    "chain_break",
    "seal_invalid",
    "seal_unchecked",
    "proof_invalid",
];

struct Row {
    n: u64,
    hash: Option<B256>,
    parent: Option<B256>,
    header: Option<Header>,
    /// `--state proofs`: what the trace and proof fetches did for this block.
    stats: Option<Value>,
    verdict: &'static str,
    detail: String,
    ms: u64,
}

fn row(n: u64, verdict: &'static str, detail: impl Into<String>) -> Row {
    Row {
        n,
        hash: None,
        parent: None,
        header: None,
        stats: None,
        verdict,
        detail: detail.into(),
        ms: 0,
    }
}

pub(super) fn is_timeout(e: &str) -> bool {
    let e = e.to_ascii_lowercase();
    e.contains("timed out") || e.contains("timeout")
}

/// `--rps`: one slot every `interval` for the calls of all workers.
struct Limiter {
    interval: Duration,
    next: Mutex<Instant>,
}

static LIMIT: OnceLock<Limiter> = OnceLock::new();

/// Waits for the next call slot when `--rps` is set.
pub(super) fn throttle() {
    let Some(l) = LIMIT.get() else { return };
    let at = {
        let mut next = l
            .next
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = (*next).max(Instant::now());
        *next = at + l.interval;
        at
    };
    let now = Instant::now();
    if at > now {
        std::thread::sleep(at - now);
    }
}

/// One call; a busy endpoint (HTTP 429 or 503, or JSON-RPC error -32005 "limit exceeded") is asked again after a wait that doubles from
/// 100 ms to 2 s, eight times (about 10 s in all).
pub(super) fn call(c: &Client, method: &str, params: Value) -> Result<Value, String> {
    let mut wait = Duration::from_millis(100);
    for _ in 0..8 {
        throttle();
        match c.raw(method, params.clone()) {
            Err(
                xone_rpc_client::Error::Http { status: 429 | 503 }
                | xone_rpc_client::Error::Rpc { code: -32005, .. },
            ) => {
                std::thread::sleep(wait);
                wait = (wait * 2).min(Duration::from_secs(2));
            }
            r => return r.map_err(|e| e.to_string()),
        }
    }
    throttle();
    c.raw(method, params).map_err(|e| e.to_string())
}

/// The first endpoint that serves a value; `Ok(None)` answers (a `null`) count as not served.
pub(super) fn first(
    cs: &[Client],
    what: &str,
    f: impl Fn(&Client) -> Result<Option<Value>, String>,
) -> Result<Value, String> {
    let mut why = format!("{what}: not served");
    for c in cs {
        match f(c) {
            Ok(Some(v)) => return Ok(v),
            Ok(None) => why = format!("{what}: the endpoint has no answer for it"),
            Err(e) => why = format!("{what}: {e}"),
        }
    }
    Err(why)
}

/// The header of block `n`: `debug_getRawHeader`, else the header of `debug_getRawBlock`.
pub(super) fn fetch_header(spec: &ChainSpec, rpcs: &[Client], n: u64) -> Result<Header, String> {
    let tag = format!("0x{n:x}");
    let raw = first(rpcs, "debug_getRawHeader", |c| {
        call(c, "debug_getRawHeader", json!([tag])).map(|v| v.is_string().then_some(v))
    })
    .or_else(|_| {
        first(rpcs, "debug_getRawBlock", |c| {
            call(c, "debug_getRawBlock", json!([tag])).map(|v| v.is_string().then_some(v))
        })
    })?;
    let bytes = alloy_primitives::hex::decode(raw.as_str().unwrap_or_default())
        .map_err(|e| format!("header {n}: hex: {e}"))?;
    let mut buf = bytes.as_slice();
    let h = match Header::decode_spec(&mut buf, spec.xdpos.subnet) {
        Ok(h) if buf.is_empty() => h,
        _ => {
            xone_sync::import::decode_block_layout(&bytes, spec.xdpos.subnet)
                .map_err(|e| format!("header {n}: rlp: {e}"))?
                .0
        }
    };
    if h.number != n {
        return Err(format!("the endpoint served block {} for {n}", h.number));
    }
    Ok(h)
}

/// The seal checker, started from the anchor: the anchor must be block `from - 1` of the endpoint.
fn seal_chain(a: &Args, number: u64, hash: B256) -> Result<SealChain, String> {
    let fetch = |n: u64| fetch_header(&a.spec, &a.rpcs, n);
    let head = fetch(number)?;
    if head.hash() != hash {
        return Err(format!(
            "--anchor is not the hash of block {number} on the endpoint (it has {:#x})",
            head.hash()
        ));
    }
    let sc = SealChain::start(&a.spec, &head, &fetch).map_err(|e| format!("seal check: {e}"))?;
    Ok(match &a.derive_pool {
        // the answers are proven against the gap block's state root, so the source is not trusted
        Some(url) => {
            let url = url.clone();
            sc.derive_pool(Box::new(move |g, root| {
                let mut rpc = xone_node::services::gaprpc::Rpc::new(&url, g)?;
                xone_node::services::gaprpc::pool(&mut rpc, root, g)
            }))
        }
        None => sc,
    })
}

fn verify_block(spec: &ChainSpec, rpcs: &[Client], wits: &[Client], n: u64, proofs: bool) -> Row {
    let t = Instant::now();
    let mut r = verify_inner(spec, rpcs, wits, n, proofs);
    r.ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX);
    r
}

fn verify_inner(spec: &ChainSpec, rpcs: &[Client], wits: &[Client], n: u64, proofs: bool) -> Row {
    let tag = format!("0x{n:x}");
    let raw = match first(rpcs, "debug_getRawBlock", |c| {
        call(c, "debug_getRawBlock", json!([tag])).map(|v| v.is_string().then_some(v))
    }) {
        Ok(v) => v,
        Err(e) => {
            return row(
                n,
                if is_timeout(&e) {
                    "fetch_timeout"
                } else {
                    "fetch_error"
                },
                e,
            )
        }
    };
    let bytes = match alloy_primitives::hex::decode(raw.as_str().unwrap_or_default()) {
        Ok(b) => b,
        Err(e) => return row(n, "exec_error", format!("block hex: {e}")),
    };
    let (header, body) = match xone_sync::import::decode_block(&bytes) {
        Ok(x) => x,
        Err(e) => return row(n, "exec_error", format!("block rlp: {e}")),
    };
    let (hash, parent) = (header.hash(), header.parent_hash);
    let done = |verdict, detail: String| Row {
        n,
        hash: Some(hash),
        parent: Some(parent),
        header: Some(header.clone()),
        stats: None,
        verdict,
        detail,
        ms: 0,
    };
    if header.number != n {
        return done(
            "exec_error",
            format!("the endpoint served block {} for {n}", header.number),
        );
    }
    if proofs {
        let mut st = Stats::default();
        let (verdict, detail) = proofs_block(spec, rpcs, wits, &header, &body, &mut st);
        let mut r = done(verdict, detail);
        r.stats = Some(st.to_json());
        return r;
    }
    let wv = match first(wits, "debug_executionWitness", |c| {
        call(c, "debug_executionWitness", json!([tag])).map(|v| (!v.is_null()).then_some(v))
    }) {
        Ok(v) => v,
        Err(e) => {
            return done(
                if is_timeout(&e) {
                    "fetch_timeout"
                } else {
                    "missing_witness"
                },
                e,
            )
        }
    };
    let w = match xone_executor::stateless::ExtWitness::from_rpc(&wv, spec.ethereum_rules) {
        Ok(w) => w,
        Err(e) => return done("missing_witness", e),
    };
    let (verdict, detail) = judge(
        xone_executor::stateless::execute(spec, &header, &body, &w),
        &header,
    );
    done(verdict, detail)
}

/// The verdict of one stateless run against the header it ran.
pub(super) fn judge(
    res: Result<xone_executor::BlockOutcome, String>,
    header: &Header,
) -> (&'static str, String) {
    match res {
        Err(e) => {
            let verdict = if e.starts_with("missing witness data") || e.contains("witness") {
                "missing_witness"
            } else if e.starts_with("invalid gas used")
                || e.starts_with("invalid bloom")
                || e.starts_with("invalid requests hash")
                || e.starts_with("invalid block access list")
            {
                "root_mismatch"
            } else {
                "exec_error"
            };
            (verdict, e)
        }
        Ok(out) if out.state_root != header.state_root => (
            "root_mismatch",
            format!(
                "state root: header {:#x}, executed {:#x}",
                header.state_root, out.state_root
            ),
        ),
        Ok(out) if out.receipt_root != header.receipt_root => (
            "root_mismatch",
            format!(
                "receipts root: header {:#x}, executed {:#x}",
                header.receipt_root, out.receipt_root
            ),
        ),
        Ok(_) => ("ok", String::new()),
    }
}

struct Args {
    rpcs: Vec<Client>,
    wits: Vec<Client>,
    anchor: B256,
    from: u64,
    to: Option<u64>,
    list: Option<Vec<u64>>,
    data_dir: Option<PathBuf>,
    /// The progress file this run resumes from.
    resumed: Option<Progress>,
    workers: usize,
    report: Option<String>,
    spec: ChainSpec,
    seal: bool,
    /// `--state proofs`
    proofs: bool,
    /// `--follow.derive-pool`: the endpoint the 0x88 pool of a gap block is proven from.
    derive_pool: Option<String>,
    /// `--follow`: keep going as the head moves; `poll` is the wait between looks at the head.
    follow: bool,
    poll: Duration,
}

fn clients(
    urls: Vec<&String>,
    timeout: Duration,
    ca: Option<&[u8]>,
) -> Result<Vec<Client>, String> {
    urls.into_iter()
        .map(|u| {
            let c = Client::new(u)
                .map(|c| c.with_timeout(timeout))
                .map_err(|e| e.to_string())?;
            // the extra CA only means something for an https endpoint
            match ca {
                Some(pem) if u.starts_with("https://") => {
                    c.with_ca_pem(pem).map_err(|e| format!("--tls-ca: {e}"))
                }
                _ => Ok(c),
            }
        })
        .collect()
}

fn parse(s: &ArgMatches) -> Result<Args, String> {
    let num = |k: &str| -> Result<Option<u64>, String> {
        s.get_one::<String>(k)
            .map(|v| v.parse().map_err(|_| format!("--{k}: not a number")))
            .transpose()
    };
    let timeout = Duration::from_secs(num("timeout")?.unwrap_or(30).max(1));
    let urls = |k: &str| -> Vec<&String> {
        s.get_many::<String>(k)
            .map(Iterator::collect)
            .unwrap_or_default()
    };
    let ca = s
        .get_one::<String>("tls-ca")
        .map(|p| std::fs::read(p).map_err(|e| format!("--tls-ca {p}: {e}")))
        .transpose()?;
    let rpcs = clients(urls("rpc"), timeout, ca.as_deref())?;
    let wits = if s.contains_id("witness-rpc") {
        clients(urls("witness-rpc"), timeout, ca.as_deref())?
    } else {
        clients(urls("rpc"), timeout, ca.as_deref())?
    };
    let list = s
        .get_one::<String>("block-list")
        .map(|p| read_block_list(Path::new(p)))
        .transpose()?;
    if list.as_ref().is_some_and(|l| l.first() == Some(&0)) {
        return Err("--block-list: block 0 is the genesis and has no parent to execute on".into());
    }
    let data_dir = s.get_one::<String>("data-dir").map(PathBuf::from);
    let cache_mb = num("code-cache-mb")?.unwrap_or(256);
    if let (Some(d), None) = (&data_dir, &list) {
        super::code_cache::init(d, cache_mb.saturating_mul(1 << 20))
            .map_err(|e| format!("--code-cache-mb: {e}"))?;
    }
    let progress_in = match (&data_dir, &list) {
        (Some(d), None) => read_progress(&d.join(PROGRESS))?,
        _ => None,
    };
    let anchor_arg = s
        .get_one::<String>("anchor")
        .map(|a| {
            a.parse::<B256>()
                .map_err(|_| "--anchor: not a 0x block hash".to_string())
        })
        .transpose()?;
    let from_arg = num("from")?;
    let (anchor, from) = match (&progress_in, &list) {
        (_, Some(l)) => (B256::ZERO, l.first().copied().unwrap_or(0)),
        (Some(p), None) => {
            let next = p.verified_through + 1;
            if from_arg.is_some_and(|f| f > next) {
                return Err(format!(
                    "--from {} is above the next block of the progress file ({next}): blocks would be skipped",
                    from_arg.unwrap_or_default()
                ));
            }
            if anchor_arg.is_some_and(|a| a != p.hash) && from_arg.is_none_or(|f| f == next) {
                return Err("--anchor differs from the hash in the progress file".into());
            }
            (p.hash, next)
        }
        (None, None) => {
            let from = from_arg.ok_or("--from is required (or --data-dir with a progress file)")?;
            if from == 0 {
                return Err("--from must be at least 1".into());
            }
            (
                anchor_arg.ok_or("--anchor is required (or --data-dir with a progress file)")?,
                from,
            )
        }
    };
    let to = num("to")?;
    if to.is_some_and(|t| t < from) && progress_in.is_none() {
        return Err("--to is below --from".into());
    }
    let poll_ms = match num("poll")? {
        Some(0) => return Err("--poll must be at least 1".into()),
        Some(p) => p.saturating_mul(1000),
        None => 2000,
    };
    let rps = s
        .get_one::<String>("rps")
        .map(|v| {
            v.parse::<f64>()
                .ok()
                .filter(|r| r.is_finite() && *r > 0.0)
                .ok_or_else(|| "--rps: not a positive number".to_string())
        })
        .transpose()?;
    if let Some(r) = rps {
        let interval = Duration::from_secs_f64(1.0 / r);
        let _ = LIMIT.set(Limiter {
            interval,
            next: Mutex::new(Instant::now()),
        });
    }
    let workers = match num("workers")? {
        Some(0) => return Err("--workers must be at least 1".into()),
        Some(n) => usize::try_from(n).map_err(|_| "--workers: too large".to_string())?,
        None => std::thread::available_parallelism().map_or(1, usize::from),
    };
    let mut cfg = xone_node::Config::default();
    if let Some(n) = s.get_one::<String>("network") {
        cfg.set("network", n).map_err(|e| e.to_string())?;
    }
    cfg.override_genesis = s.get_one::<String>("genesis").map(Into::into);
    cfg.chainspec = s.get_one::<String>("chainspec").map(Into::into);
    let (_, spec, _) = xone_node::datadir::resolve(&cfg).map_err(|e| e.to_string())?;
    let seal = !s.get_flag("no-seal-check") && list.is_none();
    if let Some(p) = &progress_in {
        if p.chain_id != spec.chain_id {
            return Err(format!(
                "the progress file is for chain {}, the chain spec is chain {}",
                p.chain_id, spec.chain_id
            ));
        }
        if seal && !p.seal_checked {
            return Err("the progress file covers blocks whose seals were not checked (it was written with --no-seal-check); use another --data-dir or --no-seal-check".into());
        }
    }
    Ok(Args {
        rpcs,
        wits,
        anchor,
        from,
        to,
        list,
        data_dir,
        resumed: progress_in,
        workers,
        report: s.get_one::<String>("report").cloned(),
        spec,
        seal,
        proofs: s.get_one::<String>("state").is_some_and(|v| v == "proofs"),
        derive_pool: s
            .get_flag("follow.derive-pool")
            .then(|| urls("rpc").first().map(|u| (*u).clone()))
            .flatten(),
        follow: s.get_flag("follow"),
        poll: Duration::from_millis(poll_ms),
    })
}

/// Blocks `--follow` remembers to find the common block after a reorg.
const REORG_DEPTH: usize = 256;

const PROGRESS: &str = "progress.json";

/// `<data-dir>/progress.json`: every block from the anchor through `verified_through` was `ok`.
#[derive(Clone, Debug)]
struct Progress {
    chain_id: u64,
    verified_through: u64,
    hash: B256,
    seal_checked: bool,
}

fn read_progress(path: &Path) -> Result<Option<Progress>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let bad = |what: &str| format!("{}: {what}", path.display());
    let v: Value = serde_json::from_str(&raw).map_err(|e| bad(&e.to_string()))?;
    if v["version"] != 1 {
        return Err(bad("unknown version"));
    }
    Ok(Some(Progress {
        chain_id: v["chain_id"].as_u64().ok_or_else(|| bad("no chain_id"))?,
        verified_through: v["verified_through"]
            .as_u64()
            .ok_or_else(|| bad("no verified_through"))?,
        hash: v["hash"]
            .as_str()
            .and_then(|h| h.parse().ok())
            .ok_or_else(|| bad("no hash"))?,
        seal_checked: v["seal_checked"]
            .as_bool()
            .ok_or_else(|| bad("no seal_checked"))?,
    }))
}

/// Temp file and rename, so a stop in the middle leaves the old file.
fn write_progress(dir: &Path, p: &Progress) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let body = json!({
        "version": 1,
        "chain_id": p.chain_id,
        "verified_through": p.verified_through,
        "hash": format!("{:#x}", p.hash),
        "seal_checked": p.seal_checked,
    });
    let tmp = dir.join("progress.json.tmp");
    std::fs::write(&tmp, format!("{body:#}\n")).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, dir.join(PROGRESS)).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Block numbers, separated by newlines, spaces or commas; `a-b` is a range; `#` starts a comment.
/// Sorted and without duplicates.
fn read_block_list(path: &Path) -> Result<Vec<u64>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("");
        for t in line.split(|c: char| c == ',' || c.is_whitespace()) {
            if t.is_empty() {
                continue;
            }
            let bad = || {
                format!(
                    "{}:{}: not a block number or range: {t}",
                    path.display(),
                    i + 1
                )
            };
            let (a, b) = match t.split_once('-') {
                Some((a, b)) => (
                    a.parse::<u64>().map_err(|_| bad())?,
                    b.parse::<u64>().map_err(|_| bad())?,
                ),
                None => {
                    let n = t.parse::<u64>().map_err(|_| bad())?;
                    (n, n)
                }
            };
            if b < a || b - a >= 10_000_000 {
                return Err(bad());
            }
            out.extend(a..=b);
        }
    }
    out.sort_unstable();
    out.dedup();
    if out.is_empty() {
        return Err(format!("{}: no blocks", path.display()));
    }
    Ok(out)
}

fn quantity(v: &Value) -> Option<u64> {
    u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()
}

pub fn verify_cmd(m: &ArgMatches) -> ExitCode {
    let Some(("stateless", s)) = m.subcommand() else {
        return super::fail("verify: a subcommand is required (stateless)");
    };
    match run(s) {
        Ok(failed) => ExitCode::from(u8::from(failed)),
        Err(e) => {
            eprintln!("xone verify stateless: {e}");
            ExitCode::from(2)
        }
    }
}

/// Returns whether any block failed.
fn run(s: &ArgMatches) -> Result<bool, String> {
    let a = parse(s)?;
    let chain = first(&a.rpcs, "eth_chainId", |c| {
        c.raw("eth_chainId", json!([]))
            .map(Some)
            .map_err(|e| e.to_string())
    })?;
    if quantity(&chain) != Some(a.spec.chain_id) {
        return Err(format!(
            "the endpoint is chain {}, the chain spec is chain {}",
            quantity(&chain).map_or_else(|| chain.to_string(), |c| c.to_string()),
            a.spec.chain_id
        ));
    }
    let head_number = || -> Result<u64, String> {
        quantity(&first(&a.rpcs, "eth_blockNumber", |c| {
            c.raw("eth_blockNumber", json!([]))
                .map(Some)
                .map_err(|e| e.to_string())
        })?)
        .ok_or_else(|| "eth_blockNumber: not a quantity".to_string())
    };
    let to = match (&a.list, a.to) {
        (Some(l), _) => l.last().copied().unwrap_or(0),
        (None, Some(t)) => t,
        (None, None) => head_number()?,
    };
    if to < a.from && !a.follow {
        if a.resumed.is_some() {
            println!(
                "{}",
                json!({"summary": {"from": a.from, "to": to, "blocks": 0, "anchored": true,
                    "resumed_from": a.from - 1, "verified_through": a.from - 1}})
            );
            return Ok(false);
        }
        return Err(format!(
            "nothing to verify: the head {to} is below --from {}",
            a.from
        ));
    }
    if a.list.is_some() {
        eprintln!("xone verify stateless: --block-list has no anchor: the headers are not linked or sealed (anchored: false)");
    }
    if a.seal && a.derive_pool.is_some() {
        // the pool is proven from state; the penalties are the switch header's own
        eprintln!("xone verify stateless: penalties: header-trusted (epoch switches past the anchor: pool proven from state, penalties bound by the old list, blocks mined and the previous penalties)");
    }
    let seal_checked = a.seal && a.resumed.as_ref().is_none_or(|p| p.seal_checked);
    let mut sealer = if a.seal {
        Some(
            seal_chain(&a, a.from - 1, a.anchor)
                .map_err(|e| format!("{e} (--no-seal-check skips it)"))?,
        )
    } else {
        None
    };
    let mut report = a
        .report
        .as_ref()
        .map(|p| std::fs::File::create(p).map_err(|e| format!("{p}: {e}")))
        .transpose()?;
    let started = Instant::now();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut failed = false;
    let mut seal_dead = false;
    // --state proofs: lazy accounts, slots, codes, headers; blocks with no trace; first-pass fetches
    let mut lazy = [0u64; 6];
    let mut frontier: Option<Progress> = None;
    let (mut stopped, mut dirty, mut last_write) = (false, false, Instant::now());
    let mut io_error: Option<String> = None;
    // the pass covers pass_from..=pass_to; --follow runs more passes as the head moves
    let (mut pass_from, mut pass_to) = (a.from, to);
    let mut prev_hash = a.list.is_none().then_some(a.anchor);
    let mut processed = 0u64;
    let mut reorgs = 0u64;
    // (number, hash) of the last blocks accepted, to find the common block after a reorg
    let mut recent: VecDeque<(u64, B256)> = VecDeque::new();
    if a.list.is_none() {
        recent.push_back((a.from - 1, a.anchor));
    }
    loop {
        if pass_to >= pass_from {
            let list = &a.list;
            let block_at = |i: u64| -> Option<u64> {
                match list {
                    Some(l) => l.get(usize::try_from(i).ok()?).copied(),
                    None => Some(pass_from + i).filter(|b| *b <= pass_to),
                }
            };
            processed += list
                .as_ref()
                .map_or(pass_to - pass_from + 1, |l| l.len() as u64);
            let next = AtomicU64::new(0);
            let (tx, rx) = mpsc::channel::<Row>();
            std::thread::scope(|sc| {
                for _ in 0..a.workers {
                    let (tx, next, spec, rpcs, wits) =
                        (tx.clone(), &next, &a.spec, &a.rpcs, &a.wits);
                    let (block_at, proofs) = (&block_at, a.proofs);
                    sc.spawn(move || loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(n) = block_at(i) else { return };
                        if tx.send(verify_block(spec, rpcs, wits, n, proofs)).is_err() {
                            return;
                        }
                    });
                }
                drop(tx);
                // rows come back in any order; they are checked and written in block order
                let mut wait: BTreeMap<u64, Row> = BTreeMap::new();
                let mut at = 0u64;
                for r in rx {
                    wait.insert(r.n, r);
                    while let Some(mut r) = block_at(at).and_then(|b| wait.remove(&b)) {
                        let linked = r.parent.zip(prev_hash).map(|(p, q)| p == q);
                        if linked == Some(false) && r.verdict == "ok" {
                            r.verdict = "chain_break";
                            r.detail = format!(
                                "parent {:#x} is not the previous block {:#x}",
                                r.parent.unwrap_or_default(),
                                prev_hash.unwrap_or_default()
                            );
                        }
                        // the seal is checked on a header that links to the one accepted before it; once
                        // one header is missing, unlinked or refused, none after it has an accepted parent
                        let seal = match sealer.as_mut() {
                            None => "off".to_string(),
                            Some(sc) => match r.header.as_ref() {
                                Some(h) if !seal_dead && linked == Some(true) => {
                                    match sc.check(h) {
                                        Ok(true) => "ok".to_string(),
                                        Ok(false) => {
                                            seal_dead = true;
                                            "unchecked".to_string()
                                        }
                                        Err(e) => {
                                            seal_dead = true;
                                            format!("invalid: {e}")
                                        }
                                    }
                                }
                                _ => {
                                    seal_dead = true;
                                    "unchecked".to_string()
                                }
                            },
                        };
                        if seal.starts_with("invalid")
                            && !matches!(r.verdict, "fetch_timeout" | "fetch_error")
                        {
                            // a header the validators did not make: what executing it gave does not matter
                            r.detail = if r.verdict == "ok" {
                                seal.clone()
                            } else {
                                format!("{seal}; execution: {}: {}", r.verdict, r.detail)
                            };
                            r.verdict = "seal_invalid";
                        } else if r.verdict == "ok" && seal == "unchecked" {
                            r.verdict = "seal_unchecked";
                            r.detail = "an earlier header was refused or missing, or an epoch switch or checkpoint list cannot be verified".into();
                        }
                        let line = json!({
                            "block": r.n,
                            "hash": r.hash.map(|h| format!("{h:#x}")),
                            "verdict": r.verdict,
                            "linked": linked,
                            "seal": seal,
                            "proofs": r.stats,
                            "detail": r.detail,
                            "ms": r.ms,
                        });
                        if r.verdict != "ok" {
                            failed = true;
                            println!("{line}");
                        }
                        if let Some(f) = report.as_mut() {
                            use std::io::Write as _;
                            if let Err(e) = writeln!(f, "{line}") {
                                io_error.get_or_insert(e.to_string());
                            }
                        }
                        *counts.entry(r.verdict).or_default() += 1;
                        if let Some(st) = &r.stats {
                            for (i, k) in
                                ["accounts", "slots", "codes", "headers"].iter().enumerate()
                            {
                                lazy[i] += st["lazy"][k].as_u64().unwrap_or(0);
                            }
                            lazy[4] += u64::from(st["trace"] != "ok");
                            lazy[5] += st["proofs"].as_u64().unwrap_or(0)
                                + st["codes"].as_u64().unwrap_or(0);
                        }
                        // the progress pointer moves only over a contiguous run of ok blocks
                        if let Some(dir) = a.data_dir.as_ref().filter(|_| a.list.is_none()) {
                            match (r.verdict == "ok" && !stopped, r.hash) {
                                (true, Some(h)) => {
                                    frontier = Some(Progress {
                                        chain_id: a.spec.chain_id,
                                        verified_through: r.n,
                                        hash: h,
                                        seal_checked,
                                    });
                                    dirty = true;
                                }
                                _ => stopped = true,
                            }
                            if dirty && last_write.elapsed() >= Duration::from_secs(1) {
                                if let Some(p) = &frontier {
                                    if let Err(e) = write_progress(dir, p) {
                                        io_error.get_or_insert(e);
                                    }
                                }
                                dirty = false;
                                last_write = Instant::now();
                            }
                        }
                        if a.list.is_none() {
                            prev_hash = r.hash;
                            if let (true, Some(h)) = (r.verdict == "ok", r.hash) {
                                recent.push_back((r.n, h));
                                if recent.len() > REORG_DEPTH {
                                    recent.pop_front();
                                }
                            }
                        }
                        at += 1;
                    }
                }
            });

            if a.follow && a.list.is_none() {
                println!(
                    "{}",
                    json!({"follow": {"from": pass_from, "verified_through": pass_to, "blocks": pass_to - pass_from + 1,
                        "failed": failed, "reorgs": reorgs}})
                );
            }
        }
        if let (Some(dir), Some(p), true) = (a.data_dir.as_ref(), frontier.as_ref(), dirty) {
            if let Err(e) = write_progress(dir, p) {
                io_error.get_or_insert(e);
            }
            dirty = false;
        }
        if !a.follow || failed || io_error.is_some() {
            break;
        }
        // wait for a head above the last block checked; a reorg below it is handled first
        let mut head_fails = 0;
        loop {
            std::thread::sleep(a.poll);
            let head = match head_number() {
                Ok(h) => {
                    head_fails = 0;
                    h
                }
                Err(e) => {
                    head_fails += 1;
                    if head_fails >= 10 {
                        return Err(format!("--follow: the head cannot be read: {e}"));
                    }
                    continue;
                }
            };
            let probe = head.min(pass_to);
            let known = recent.iter().find(|(n, _)| *n == probe).map(|(_, h)| *h);
            let moved = match (known, fetch_header(&a.spec, &a.rpcs, probe)) {
                (Some(want), Ok(h)) => h.hash() != want,
                (Some(_), Err(_)) => false,
                _ => false,
            };
            if moved {
                // the last block both chains share, found by hash from the newest
                let mut common = None;
                for (n, h) in recent.iter().rev() {
                    if *n > head {
                        continue;
                    }
                    if fetch_header(&a.spec, &a.rpcs, *n).is_ok_and(|x| x.hash() == *h) {
                        common = Some((*n, *h));
                        break;
                    }
                }
                let Some((m, h)) = common else {
                    return Err(format!(
                        "--follow: the chain changed below block {probe} and no block of the last {REORG_DEPTH} is shared with it"
                    ));
                };
                reorgs += 1;
                let line = json!({"reorg": {"was_through": pass_to, "common": m, "hash": format!("{h:#x}")}});
                println!("{line}");
                if let Some(f) = report.as_mut() {
                    use std::io::Write as _;
                    if let Err(e) = writeln!(f, "{line}") {
                        io_error.get_or_insert(e.to_string());
                    }
                }
                recent.retain(|(n, _)| *n <= m);
                prev_hash = Some(h);
                pass_to = m;
                if sealer.is_some() {
                    sealer = Some(
                        seal_chain(&a, m, h)
                            .map_err(|e| format!("--follow: after the reorg: {e}"))?,
                    );
                    seal_dead = false;
                }
                stopped = false;
                if let Some(dir) = a.data_dir.as_ref() {
                    // the pointer goes down to the common block
                    let p = Progress {
                        chain_id: a.spec.chain_id,
                        verified_through: m,
                        hash: h,
                        seal_checked,
                    };
                    if let Err(e) = write_progress(dir, &p) {
                        return Err(format!("report: {e}"));
                    }
                    frontier = Some(p);
                }
            }
            if head > pass_to {
                pass_from = pass_to + 1;
                pass_to = head;
                break;
            }
        }
    }
    if let (Some(dir), Some(p), true) = (a.data_dir.as_ref(), frontier.as_ref(), dirty) {
        if let Err(e) = write_progress(dir, p) {
            io_error.get_or_insert(e);
        }
    }
    if let Some(e) = io_error {
        return Err(format!("report: {e}"));
    }
    let mut by = serde_json::Map::new();
    for v in VERDICTS {
        by.insert(v.into(), counts.get(v).copied().unwrap_or(0).into());
    }
    println!(
        "{}",
        json!({"summary": {
            "from": a.from, "to": pass_to, "blocks": processed, "workers": a.workers,
            "reorgs": a.follow.then_some(reorgs),
            "anchored": a.list.is_none(),
            "state": if a.proofs { "proofs" } else { "witness" },
            "proofs": a.proofs.then(|| json!({
                "fetched": lazy[5],
                "lazy_fetches": lazy[..4].iter().sum::<u64>(),
                "lazy": {"accounts": lazy[0], "slots": lazy[1], "codes": lazy[2], "headers": lazy[3]},
                "blocks_without_trace": lazy[4],
            })),
            "resumed_from": a.resumed.as_ref().map(|p| p.verified_through),
            "verified_through": frontier.as_ref().map(|p| p.verified_through)
                .or(a.resumed.as_ref().map(|p| p.verified_through)),
            "verdicts": by, "seconds": started.elapsed().as_secs_f64(),
        }})
    );
    Ok(failed)
}
