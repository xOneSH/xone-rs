//! `xone sync-status` (#659): a human-readable view of a running node's sync progress over its
//! RPC, with the reason when it does not move. Read-only; one sample per `--interval`.
//!
//! States: `empty` (no block above genesis), `syncing` (eth_syncing reports a target), `caught up`
//! (not syncing and the head is fresh), `stale head` (not syncing but the head is older than
//! `--max-age`), and `no progress` when the head did not move between two samples, with the peer
//! count as the likely blocker. A sample that could not be read is printed as `unreachable`.
//!
//! `--json` prints one object per sample with a stable `stage` (`empty`, `syncing`, `caught-up`,
//! `stale-head`, `no-progress`, `unreachable`) and the fields of the sample; see
//! docs/operator/sync-status.md. It carries no address, peer id, path or key.

use std::{process::ExitCode, time::Duration};

use clap::ArgMatches;
use serde_json::{json, Value};

use super::wait::{rpc, split_url};

fn q(v: &Value) -> Option<u64> {
    u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub head: u64,
    pub head_time: u64,
    /// `Some(highest)` while eth_syncing reports progress.
    pub target: Option<u64>,
    pub peers: Option<u64>,
}

fn sample(hp: &str, path: &str, to: Duration) -> Result<Sample, String> {
    let head =
        q(&rpc(hp, path, "eth_blockNumber", to)?).ok_or("eth_blockNumber: not a quantity")?;
    let b = rpc_params(
        hp,
        path,
        "eth_getBlockByNumber",
        json!(["latest", false]),
        to,
    )?;
    let head_time = b.get("timestamp").and_then(q).unwrap_or(0);
    let target = match rpc(hp, path, "eth_syncing", to)? {
        Value::Bool(false) => None,
        v => Some(v.get("highestBlock").and_then(q).unwrap_or(head)),
    };
    let peers = rpc(hp, path, "net_peerCount", to).ok().as_ref().and_then(q);
    Ok(Sample {
        head,
        head_time,
        target,
        peers,
    })
}

fn rpc_params(hp: &str, path: &str, m: &str, params: Value, to: Duration) -> Result<Value, String> {
    // eth_getBlockByNumber needs params; the shared helper sends none
    let req = json!({"jsonrpc":"2.0","id":1,"method":m,"params":params}).to_string();
    super::wait::post(hp, path, &req, to, m)
}

/// The stable stage of `now` (the `stage` of `--json`): the same cases as `describe`.
pub fn stage(now: &Sample, prev: Option<&Sample>, wall: u64, max_age: u64) -> &'static str {
    let age = wall.saturating_sub(now.head_time);
    let fresh = now.target.is_none() && age <= max_age;
    if prev.is_some_and(|p| p.head == now.head) && !fresh {
        "no-progress"
    } else if now.head == 0 && now.target.is_none_or(|t| t > 0) && now.head_time == 0 {
        "empty"
    } else if now.target.is_some() {
        "syncing"
    } else if age > max_age {
        "stale-head"
    } else {
        "caught-up"
    }
}

/// The `--json` object of one sample.
pub fn to_json(now: &Sample, prev: Option<&Sample>, wall: u64, max_age: u64) -> Value {
    json!({
        "stage": stage(now, prev, wall, max_age),
        "head": now.head,
        "head_time": now.head_time,
        "head_age_s": wall.saturating_sub(now.head_time),
        "target": now.target,
        "behind": now.target.map(|t| t.saturating_sub(now.head)),
        "peers": now.peers,
    })
}

/// The one-line status of `now`, given the previous sample (if any) and the wall clock.
pub fn describe(now: &Sample, prev: Option<&Sample>, wall: u64, max_age: u64) -> String {
    let age = wall.saturating_sub(now.head_time);
    let peers = now
        .peers
        .map_or("peers unknown".to_owned(), |p| format!("{p} peers"));
    let base = if now.head == 0 && now.target.is_none_or(|t| t > 0) && now.head_time == 0 {
        "empty: no block above genesis yet".to_owned()
    } else if let Some(t) = now.target {
        let pct = if t == 0 {
            100.0
        } else {
            now.head as f64 * 100.0 / t as f64
        };
        format!(
            "syncing: block {} of {t} ({pct:.1} %), {} behind",
            now.head,
            t.saturating_sub(now.head)
        )
    } else if age > max_age {
        format!(
            "stale head: block {} is {age} s old (not syncing)",
            now.head
        )
    } else {
        format!("caught up: block {}, {age} s old", now.head)
    };
    let stalled =
        prev.is_some_and(|p| p.head == now.head) && !(now.target.is_none() && age <= max_age);
    if stalled {
        let why = match now.peers {
            Some(0) => "no peers connected",
            None => "peer count unavailable",
            Some(_) => "peers connected but no new blocks imported",
        };
        format!("{base}; no progress since the last sample: {why} ({peers})")
    } else {
        format!("{base} ({peers})")
    }
}

pub fn sync_status(m: &ArgMatches) -> ExitCode {
    let s = |k: &str| m.get_one::<String>(k).map(String::as_str);
    let (hp, path) = match split_url(s("rpc").unwrap_or("http://127.0.0.1:8545")) {
        Ok(x) => x,
        Err(e) => return super::fail(e),
    };
    let num = |k: &str, d: u64| s(k).and_then(|v| v.parse().ok()).unwrap_or(d);
    let (interval, max_age, count) = (
        num("interval", 10).max(1),
        num("max-age", 60),
        num("count", 1),
    );
    let to = Duration::from_secs(5);
    let as_json = m.get_flag("json");
    let mut prev: Option<Sample> = None;
    let mut i = 0u64;
    loop {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        match sample(&hp, &path, to) {
            Ok(now) => {
                if as_json {
                    println!("{}", to_json(&now, prev.as_ref(), wall, max_age));
                } else {
                    println!("{}", describe(&now, prev.as_ref(), wall, max_age));
                }
                prev = Some(now);
            }
            // the last good sample is now stale: say so rather than repeat it
            Err(e) if as_json => println!("{}", json!({"stage": "unreachable", "error": e})),
            Err(e) => println!(
                "unreachable: {e}{}",
                if prev.is_some() {
                    " (previous status is stale)"
                } else {
                    ""
                }
            ),
        }
        i += 1;
        if count != 0 && i >= count {
            return ExitCode::SUCCESS;
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(head: u64, head_time: u64, target: Option<u64>, peers: Option<u64>) -> Sample {
        Sample {
            head,
            head_time,
            target,
            peers,
        }
    }

    #[test]
    fn states_are_distinguishable() {
        assert!(describe(&s(0, 0, None, Some(0)), None, 1000, 60).starts_with("empty"));
        let d = describe(&s(50, 900, Some(200), Some(3)), None, 1000, 60);
        assert!(
            d.starts_with("syncing: block 50 of 200 (25.0 %), 150 behind"),
            "{d}"
        );
        assert!(describe(&s(200, 990, None, Some(3)), None, 1000, 60).starts_with("caught up"));
        assert!(describe(&s(200, 100, None, Some(3)), None, 1000, 60).starts_with("stale head"));
    }

    #[test]
    fn no_progress_names_the_blocker() {
        let a = s(50, 900, Some(200), Some(0));
        let d = describe(&a, Some(&a.clone()), 1000, 60);
        assert!(
            d.contains("no progress") && d.contains("no peers connected"),
            "{d}"
        );
        // a fresh, caught-up head between two blocks is not a stall
        let c = s(200, 995, None, Some(3));
        assert!(!describe(&c, Some(&c.clone()), 1000, 60).contains("no progress"));
    }

    #[test]
    fn stage_matches_the_text_and_the_json_carries_the_sample() {
        let cases = [
            (s(0, 0, None, Some(0)), None, "empty"),
            (s(50, 900, Some(200), Some(3)), None, "syncing"),
            (s(200, 990, None, Some(3)), None, "caught-up"),
            (s(200, 100, None, Some(3)), None, "stale-head"),
            (
                s(50, 900, Some(200), Some(0)),
                Some(s(50, 900, Some(200), Some(0))),
                "no-progress",
            ),
            (
                s(200, 995, None, Some(3)),
                Some(s(200, 995, None, Some(3))),
                "caught-up",
            ),
        ];
        for (now, prev, want) in cases {
            assert_eq!(stage(&now, prev.as_ref(), 1000, 60), want, "{now:?}");
        }
        let j = to_json(&s(50, 900, Some(200), None), None, 1000, 60);
        assert_eq!(
            j,
            json!({"stage":"syncing","head":50,"head_time":900,"head_age_s":100,"target":200,"behind":150,"peers":null})
        );
    }
}
