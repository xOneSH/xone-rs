//! `qnet-verify`: lab tool. For QNet (chain 5051) blocks it checks the ML-DSA-65 half of the
//! block seal and of every QC signature in the extra data, from read-only JSON-RPC calls and the
//! public keys in the role-key registry. It holds and needs no private key. Usage and limits:
//! `qnet-verify/README.md`.
//!
//! ```text
//! qnet-verify --rpc URL [--capture FILE] BLOCK...   # numbers, or `--last N` for the N latest
//! qnet-verify --fixture FILE                        # offline, from a capture
//! ```
//!
//! Exit code: 0 every block passed, 1 a block failed a check or could not be read, 2 usage error
//! or a fixture that cannot be read.

#[path = "verify.rs"]
mod verify;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use serde_json::{json, Value};
use verify::{Epoch, Fixture, Storage, EPOCH, REGISTRY};
use xone_rpc_client::{Client, Error};

/// The least time between two HTTP requests: keeps the call rate low on a public endpoint.
const PACE: Duration = Duration::from_millis(400);
/// Storage slots per JSON-RPC batch (a public endpoint may count each item as one call).
const BATCH: usize = 4;
/// Waits after an HTTP 429 (rate limited) answer, then the call is tried again.
const BACKOFF: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(40),
];

struct Rpc {
    client: Client,
    last: RefCell<Option<Instant>>,
    blocks: RefCell<BTreeMap<u64, Value>>,
    storage: RefCell<BTreeMap<(u64, B256), B256>>,
}

impl Rpc {
    fn pace(&self) {
        if let Some(t) = *self.last.borrow() {
            let wait = PACE.saturating_sub(t.elapsed());
            std::thread::sleep(wait);
        }
        *self.last.borrow_mut() = Some(Instant::now());
    }

    /// `f` once, then again after each [`BACKOFF`] wait while the endpoint answers HTTP 429.
    fn paced<T>(&self, f: impl Fn() -> Result<T, Error>) -> Result<T, Error> {
        let mut waits = BACKOFF.iter();
        loop {
            self.pace();
            match f() {
                Err(Error::Http { status: 429 }) => match waits.next() {
                    Some(w) => std::thread::sleep(*w),
                    None => return Err(Error::Http { status: 429 }),
                },
                r => return r,
            }
        }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.paced(|| self.client.raw(method, params.clone()))
            .map_err(|e| format!("{method}: {e}"))
    }

    fn block(&self, n: u64) -> Result<Value, String> {
        if let Some(b) = self.blocks.borrow().get(&n) {
            return Ok(b.clone());
        }
        let b = self.call("eth_getBlockByNumber", json!([format!("{n:#x}"), false]))?;
        if b.is_null() {
            return Err(format!("block {n}: not found"));
        }
        self.blocks.borrow_mut().insert(n, b.clone());
        Ok(b)
    }

    fn round(&self, n: u64) -> Result<u64, String> {
        let b = self.block(n)?;
        let extra = verify::hex_bytes(b.get("extraData").and_then(Value::as_str).unwrap_or(""))?;
        verify::decode_extra(&extra)
            .map(|(r, _)| r)
            .map_err(|e| format!("block {n}: {e}"))
    }

    /// The epoch-switch block of block `n`: the first block whose round is at or above the
    /// epoch's start round `round - round % EPOCH`. Rounds rise by at least one per block, so it
    /// lies in `[n - round % EPOCH, n]` (binary search).
    fn epoch_of(&self, n: u64) -> Result<Epoch, String> {
        let r = self.round(n)?;
        let start = r - r % EPOCH;
        let (mut lo, mut hi) = (n.saturating_sub(r % EPOCH), n);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.round(mid)? >= start {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        let b = self.block(lo)?;
        let validators =
            verify::hex_bytes(b.get("validators").and_then(Value::as_str).unwrap_or(""))?;
        Ok(Epoch {
            switch_block: lo,
            masternodes: verify::addresses(&validators)?,
        })
    }
}

impl Storage for Rpc {
    fn get(&self, block: u64, slots: &[B256]) -> Result<Vec<B256>, String> {
        let missing: Vec<B256> = slots
            .iter()
            .filter(|s| !self.storage.borrow().contains_key(&(block, **s)))
            .copied()
            .collect();
        for chunk in missing.chunks(BATCH) {
            let calls: Vec<(&str, Value)> = chunk
                .iter()
                .map(|s| {
                    (
                        "eth_getStorageAt",
                        json!([REGISTRY.to_string(), s.to_string(), format!("{block:#x}")]),
                    )
                })
                .collect();
            let answers = self
                .paced(|| self.client.batch(&calls))
                .map_err(|e| format!("eth_getStorageAt batch: {e}"))?;
            for (s, a) in chunk.iter().zip(answers) {
                let a = a.map_err(|e| format!("eth_getStorageAt {s} at {block}: {e}"))?;
                let v = verify::quantity(a.as_str().unwrap_or(""))?;
                self.storage
                    .borrow_mut()
                    .insert((block, *s), B256::from(v.to_be_bytes::<32>()));
            }
        }
        let st = self.storage.borrow();
        Ok(slots.iter().map(|s| st[&(block, *s)]).collect())
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: qnet-verify --rpc URL [--capture FILE] (BLOCK... | --last N)\n       qnet-verify --fixture FILE"
    );
    std::process::exit(2)
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("qnet-verify: {msg}");
    std::process::exit(2)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut rpc, mut capture, mut fixture, mut last, mut blocks) =
        (None, None, None, None, Vec::new());
    while let Some(a) = args.next() {
        match a.as_str() {
            "--rpc" => rpc = Some(args.next().unwrap_or_else(|| usage())),
            "--capture" => capture = Some(args.next().unwrap_or_else(|| usage())),
            "--fixture" => fixture = Some(args.next().unwrap_or_else(|| usage())),
            "--last" => {
                last = Some(
                    args.next()
                        .and_then(|n| n.parse::<u64>().ok())
                        .unwrap_or_else(|| usage()),
                )
            }
            "-h" | "--help" => usage(),
            n => blocks.push(n.parse::<u64>().unwrap_or_else(|_| usage())),
        }
    }

    if let Some(path) = fixture {
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        let f = Fixture::from_json(&v).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        let r = f.verify().unwrap_or_else(|e| fail(format!("{path}: {e}")));
        print!("{}", r.render());
        std::process::exit(if r.passed() { 0 } else { 1 });
    }

    let url = rpc.unwrap_or_else(|| usage());
    let client = Client::new(&url).unwrap_or_else(|e| fail(format!("{url}: {e}")));
    let rpc = Rpc {
        client,
        last: RefCell::new(None),
        blocks: RefCell::new(BTreeMap::new()),
        storage: RefCell::new(BTreeMap::new()),
    };
    let chain_id = rpc
        .call("eth_chainId", json!([]))
        .and_then(|v| verify::quantity(v.as_str().unwrap_or("")))
        .and_then(|v| u64::try_from(v).map_err(|_| "chain id above u64".into()))
        .unwrap_or_else(|e| fail(e));
    let genesis_hash = rpc
        .block(0)
        .and_then(|b| {
            let h = verify::hex_bytes(b.get("hash").and_then(Value::as_str).unwrap_or(""))?;
            (h.len() == 32)
                .then(|| B256::from_slice(&h))
                .ok_or_else(|| "genesis hash is not 32 bytes".to_string())
        })
        .unwrap_or_else(|e| fail(e));
    if let Some(n) = last {
        let head = rpc
            .call("eth_blockNumber", json!([]))
            .and_then(|v| verify::quantity(v.as_str().unwrap_or("")))
            .unwrap_or_else(|e| fail(e));
        let head = u64::try_from(head).unwrap_or_else(|_| fail("block number above u64"));
        blocks.extend(head.saturating_sub(n.saturating_sub(1))..=head);
    }
    if blocks.is_empty() {
        usage();
    }
    if capture.is_some() && blocks.len() != 1 {
        fail("--capture takes exactly one block");
    }

    let mut failed = 0usize;
    for &n in &blocks {
        let run = || -> Result<(verify::Report, Epoch, Epoch), String> {
            let block = rpc.block(n)?;
            let seal_epoch = rpc.epoch_of(n)?;
            let vote_epoch = match seal_epoch.switch_block == n {
                true => rpc.epoch_of(n - 1)?,
                false => seal_epoch.clone(),
            };
            let r = verify::verify(&verify::Input {
                chain_id,
                genesis_hash,
                block: &block,
                seal_epoch: &seal_epoch,
                vote_epoch: &vote_epoch,
                storage: &rpc,
            })?;
            Ok((r, seal_epoch, vote_epoch))
        };
        match run() {
            Ok((r, seal_epoch, vote_epoch)) => {
                print!("{}", r.render());
                failed += usize::from(!r.passed());
                if let Some(path) = &capture {
                    let f = Fixture {
                        chain_id,
                        genesis_hash,
                        block: rpc.block(n).unwrap_or_else(|e| fail(e)),
                        seal_epoch,
                        vote_epoch,
                        storage: rpc.storage.borrow().clone(),
                    };
                    let text =
                        serde_json::to_string_pretty(&f.to_json()).unwrap_or_else(|e| fail(e));
                    std::fs::write(path, text + "\n")
                        .unwrap_or_else(|e| fail(format!("{path}: {e}")));
                    eprintln!("captured block {n} to {path}");
                }
            }
            Err(e) => {
                println!("block {n}\nRESULT: ERROR ({e})");
                failed += 1;
            }
        }
    }
    println!(
        "SUMMARY: {} of {} blocks passed",
        blocks.len() - failed,
        blocks.len()
    );
    std::process::exit(if failed == 0 { 0 } else { 1 });
}
