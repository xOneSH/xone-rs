//! Health endpoints of other clients on the HTTP JSON-RPC port, so a load balancer probe
//! written for one of them works unchanged: geth's empty `GET`, Besu `/liveness` and
//! `/readiness`, Nethermind `/health`, Erigon `/health` with its checks. Read-only; they run
//! after the same Host, JWT and CORS checks as JSON-RPC.

use crate::api::Backend;
use serde_json::{json, Map, Value};

/// What the endpoints read, taken once per request.
pub(crate) struct Facts {
    pub peers: usize,
    /// `eth_syncing`: (start, current, highest) while syncing.
    pub syncing: Option<(u64, u64, u64)>,
    pub head: u64,
    pub head_time: u64,
    /// The `/readyz` causes (`health_nodeStatus`); `None` without a readiness source.
    pub not_ready: Option<Vec<String>>,
    /// Besu `isInitialSyncPhaseDone`; `None` when the node does not track it.
    pub initial_sync: Option<bool>,
}

impl Facts {
    pub(crate) fn of(be: &Backend) -> Self {
        let (head, hash) = be.chain.head();
        Self {
            peers: be.net.peer_count(),
            syncing: be.chain.syncing(),
            head,
            head_time: be.chain.header(hash).map_or(0, |h| h.timestamp),
            not_ready: be.net.not_ready_reasons(),
            initial_sync: be.net.initial_sync_done(),
        }
    }
}

/// An answer: HTTP status and JSON body.
pub(crate) type Answer = (u16, Vec<u8>);

/// The paths served here (case-insensitive, as Erigon matches `/health`).
pub(crate) fn is_path(path: &str) -> bool {
    ["/liveness", "/readiness", "/health"]
        .iter()
        .any(|p| path.eq_ignore_ascii_case(p))
}

fn query_param<'a>(query: Option<&'a str>, name: &str) -> Option<&'a str> {
    query?.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == name).then_some(v)
    })
}

fn pretty(v: &Value) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap_or_else(|_| b"{}".to_vec())
}

/// Besu `LivenessCheck`: always up while the server answers.
pub(crate) fn besu_liveness() -> Answer {
    (200, pretty(&json!({"status": "UP"})))
}

/// One Besu numeric parameter: the default, the parsed value, or the error text for a bad one.
fn besu_param(query: Option<&str>, name: &str, default: i64) -> Result<i64, String> {
    match query_param(query, name) {
        None => Ok(default),
        Some(v) => match v.parse::<i64>() {
            Ok(n) if n >= 0 => Ok(n),
            _ => Err(format!("invalid {name} parameter: {v}")),
        },
    }
}

/// Besu `ReadinessCheck`: at least `minPeers` peers (default 1), the initial sync done, and, while
/// syncing, at most `maxBlocksBehind` blocks behind (default 2); `checks` says each part.
pub(crate) fn besu_readiness(f: &Facts, query: Option<&str>) -> Answer {
    let mut checks = Map::new();
    let mut healthy = true;
    let peers = besu_param(query, "minPeers", 1);
    let required = peers.as_ref().map_or(1, |n| *n);
    let current = i64::try_from(f.peers).unwrap_or(i64::MAX);
    let peers_ok = peers.is_ok() && current >= required;
    let mut pd = json!({"status": peers_ok, "currentPeers": current, "requiredPeers": required});
    if let Err(e) = &peers {
        pd["error"] = json!(e);
    }
    checks.insert("peers".into(), pd);
    healthy &= peers_ok;
    // checked apart from `sync`, as Besu does (snap sync has no sync status in its first stage)
    if f.initial_sync == Some(false) {
        checks.insert(
            "initialSync".into(),
            json!({"status": false, "complete": false}),
        );
        healthy = false;
    }
    if let Some((_, cur, high)) = f.syncing {
        let behind = i64::try_from(high.saturating_sub(cur)).unwrap_or(i64::MAX);
        let max = besu_param(query, "maxBlocksBehind", 2);
        let ok = max.as_ref().is_ok_and(|m| behind <= *m);
        let mut sd = json!({
            "status": ok,
            "blocksBehind": behind,
            "maxBlocksBehind": max.as_ref().map_or(2, |m| *m),
        });
        if let Err(e) = &max {
            sd["error"] = json!(e);
        }
        checks.insert("sync".into(), sd);
        healthy &= ok;
    }
    let body = json!({"status": if healthy { "UP" } else { "DOWN" }, "checks": checks});
    (if healthy { 200 } else { 503 }, pretty(&body))
}

/// Nethermind's words for a readiness cause, as `health_nodeStatus` says them.
pub(crate) fn words(w: &str) -> String {
    match w {
        "syncing" => "Still syncing".to_owned(),
        "no_peers" => "Node is not connected to any peers".to_owned(),
        "no_head" => "No head block".to_owned(),
        "stale_head" => "The head block is older than the readiness limit".to_owned(),
        "degraded" => "The node is degraded".to_owned(),
        "shutting_down" => "The node is shutting down".to_owned(),
        "no_consensus_client" => {
            "No consensus client is driving the node (no engine_forkchoiceUpdated in 120 s)"
                .to_owned()
        }
        other => other.to_owned(),
    }
}

/// Nethermind `/health` (HealthChecks UI report of the `node-health` check): 200 Healthy or
/// 503 Unhealthy, from the same causes as `health_nodeStatus`.
pub(crate) fn nethermind(f: &Facts) -> Answer {
    let Some(why) = f.not_ready.as_ref() else {
        return (503, pretty(&json!({"status": "Unhealthy", "entries": {}})));
    };
    let healthy = why.is_empty();
    let status = if healthy { "Healthy" } else { "Unhealthy" };
    let msgs: Vec<String> = why.iter().map(|w| words(w)).collect();
    let description = if msgs.is_empty() {
        String::new()
    } else {
        format!("{}.", msgs.join(". "))
    };
    let body = json!({
        "status": status,
        "totalDuration": "00:00:00",
        "entries": {
            "node-health": {
                "data": {
                    "IsSyncing": why.iter().any(|w| w == "syncing"),
                    "Errors": why,
                },
                "description": description,
                "duration": "00:00:00",
                "status": status,
                "tags": [],
            }
        }
    });
    (if healthy { 200 } else { 503 }, pretty(&body))
}

/// One Erigon check: `None` disabled, `Some(Ok)` healthy, `Some(Err)` the error text.
type Check = Option<Result<(), String>>;

fn erigon_text(c: &Check) -> String {
    match c {
        None => "DISABLED".into(),
        Some(Ok(())) => "HEALTHY".into(),
        Some(Err(e)) => format!("ERROR: {e}"),
    }
}

fn erigon_answer(fields: &[(&str, Check)]) -> Answer {
    let bad = fields.iter().any(|(_, c)| matches!(c, Some(Err(_))));
    let body: Map<String, Value> = fields
        .iter()
        .map(|(k, c)| ((*k).to_owned(), Value::String(erigon_text(c))))
        .collect();
    (
        if bad { 500 } else { 200 },
        serde_json::to_vec(&Value::Object(body)).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

fn erigon_peers(f: &Facts, min: u64) -> Result<(), String> {
    let n = u64::try_from(f.peers).unwrap_or(u64::MAX);
    if n < min {
        return Err(format!("not enough peers: {n} (minimum {min})"));
    }
    Ok(())
}

/// Erigon `checkBlockNumber`: a negative number is a tag (latest, pending, …), always known.
fn erigon_block(f: &Facts, n: i64) -> Result<(), String> {
    match u64::try_from(n) {
        Ok(b) if b > f.head => Err(format!("no known block with number {b} ({b:x} hex)")),
        _ => Ok(()),
    }
}

fn atoi(s: &str) -> Result<i64, String> {
    s.parse::<i64>()
        .map_err(|_| format!("strconv.Atoi: parsing {s:?}: invalid syntax"))
}

/// Erigon `processFromHeaders`: each `X-ERIGON-HEALTHCHECK` value turns one check on; a value
/// that does not parse stops reading the rest.
pub(crate) fn erigon_headers(f: &Facts, values: &[String], now: u64) -> Answer {
    let (mut synced, mut peers, mut block, mut secs): (Check, Check, Check, Check) =
        (None, None, None, None);
    for v in values {
        let l = v.to_ascii_lowercase();
        if l == "synced" {
            synced = Some(if f.syncing.is_some() {
                Err("not synced".into())
            } else {
                Ok(())
            });
        }
        if let Some(rest) = l.strip_prefix("min_peer_count") {
            match atoi(rest) {
                Ok(n) => peers = Some(erigon_peers(f, u64::try_from(n).unwrap_or(0))),
                Err(e) => {
                    peers = Some(Err(e));
                    break;
                }
            }
        }
        if let Some(rest) = l.strip_prefix("check_block") {
            match atoi(rest) {
                Ok(n) => block = Some(erigon_block(f, n)),
                Err(e) => {
                    block = Some(Err(e));
                    break;
                }
            }
        }
        if let Some(rest) = l.strip_prefix("max_seconds_behind") {
            match atoi(rest) {
                Ok(n) if n < 0 => {
                    secs = Some(Err("bad header value".into()));
                    break;
                }
                Ok(n) => {
                    let need = i64::try_from(now).unwrap_or(i64::MAX).saturating_sub(n);
                    let got = i64::try_from(f.head_time).unwrap_or(i64::MAX);
                    secs = Some(if got < need {
                        Err(format!("timestamp too old: got ts: {got}, need: {need}"))
                    } else {
                        Ok(())
                    });
                }
                Err(e) => {
                    secs = Some(Err(e));
                    break;
                }
            }
        }
    }
    erigon_answer(&[
        ("synced", synced),
        ("min_peer_count", peers),
        ("check_block", block),
        ("max_seconds_behind", secs),
    ])
}

/// An Erigon `rpc.BlockNumber` in a JSON body: a tag, a hex or decimal string, or a number.
fn erigon_block_number(v: &Value) -> Result<i64, String> {
    match v {
        Value::Number(n) => n.as_i64().ok_or_else(|| "invalid block number".to_owned()),
        Value::String(s) => match s.as_str() {
            "latest" => Ok(-2),
            "pending" => Ok(-1),
            "earliest" => Ok(0),
            "safe" => Ok(-4),
            "finalized" | "committed" => Ok(-3),
            h => match h.strip_prefix("0x") {
                Some(x) => i64::from_str_radix(x, 16).map_err(|e| e.to_string()),
                None => h.parse::<i64>().map_err(|e| e.to_string()),
            },
        },
        _ => Err("invalid block number".into()),
    }
}

/// Erigon `processFromBody`: `{"min_peer_count": n, "known_block": b}`; a body that is not
/// that JSON makes `healthcheck_query` an error (500), as an empty one does in Erigon.
pub(crate) fn erigon_body(f: &Facts, body: &[u8]) -> Answer {
    let parsed: Result<Map<String, Value>, String> = if body.iter().all(u8::is_ascii_whitespace) {
        Err("unexpected end of JSON input".into())
    } else {
        serde_json::from_slice(body).map_err(|e| e.to_string())
    };
    let (query, peers, block): (Check, Check, Check) = match parsed {
        Err(e) => (Some(Err(e)), None, None),
        Ok(m) => {
            let peers = match m.get("min_peer_count") {
                None | Some(Value::Null) => Ok(None),
                Some(v) => v
                    .as_u64()
                    .map(Some)
                    .ok_or_else(|| "min_peer_count must be a number".to_owned()),
            };
            let block = match m.get("known_block") {
                None | Some(Value::Null) => Ok(None),
                Some(v) => erigon_block_number(v).map(Some),
            };
            match (peers, block) {
                (Err(e), _) | (_, Err(e)) => (Some(Err(e)), None, None),
                (Ok(p), Ok(b)) => (
                    Some(Ok(())),
                    p.map(|n| erigon_peers(f, n)),
                    b.map(|n| erigon_block(f, n)),
                ),
            }
        }
    };
    erigon_answer(&[
        ("healthcheck_query", query),
        ("min_peer_count", peers),
        ("check_block", block),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            peers: 0,
            syncing: None,
            head: 100,
            head_time: 1_000,
            not_ready: Some(vec![]),
            initial_sync: None,
        }
    }

    #[test]
    fn besu_readiness_waits_for_the_initial_sync() {
        let mut f = facts();
        f.peers = 2;
        f.initial_sync = Some(false);
        let a = besu_readiness(&f, None);
        assert_eq!(a.0, 503);
        assert_eq!(
            body(&a)["checks"]["initialSync"],
            json!({"status": false, "complete": false})
        );
        f.initial_sync = Some(true);
        let a = besu_readiness(&f, None);
        assert_eq!(a.0, 200);
        assert!(body(&a)["checks"].get("initialSync").is_none());
    }

    fn body(a: &Answer) -> Value {
        serde_json::from_slice(&a.1).unwrap()
    }

    #[test]
    fn besu_readiness_needs_a_peer_unless_asked_for_none() {
        let f = facts();
        let a = besu_readiness(&f, None);
        assert_eq!(a.0, 503);
        assert_eq!(body(&a)["status"], "DOWN");
        assert_eq!(body(&a)["checks"]["peers"]["requiredPeers"], 1);
        let a = besu_readiness(&f, Some("minPeers=0"));
        assert_eq!((a.0, body(&a)["status"].clone()), (200, json!("UP")));
        let a = besu_readiness(&f, Some("minPeers=x"));
        assert_eq!(a.0, 503);
        assert_eq!(
            body(&a)["checks"]["peers"]["error"],
            "invalid minPeers parameter: x"
        );
    }

    #[test]
    fn besu_readiness_counts_blocks_behind_while_syncing() {
        let f = Facts {
            peers: 3,
            syncing: Some((0, 90, 100)),
            ..facts()
        };
        let a = besu_readiness(&f, None);
        assert_eq!(a.0, 503);
        assert_eq!(body(&a)["checks"]["sync"]["blocksBehind"], 10);
        assert_eq!(besu_readiness(&f, Some("maxBlocksBehind=10")).0, 200);
        assert_eq!(besu_liveness().0, 200);
    }

    #[test]
    fn nethermind_health_reports_the_readiness_causes() {
        let f = facts();
        let a = nethermind(&f);
        assert_eq!((a.0, body(&a)["status"].clone()), (200, json!("Healthy")));
        let f = Facts {
            not_ready: Some(vec!["stale_head".into(), "no_peers".into()]),
            ..facts()
        };
        let b = body(&nethermind(&f));
        assert_eq!(b["entries"]["node-health"]["status"], "Unhealthy");
        assert_eq!(
            b["entries"]["node-health"]["description"],
            "The head block is older than the readiness limit. Node is not connected to any peers."
        );
        assert_eq!(b["entries"]["node-health"]["data"]["IsSyncing"], false);
    }

    #[test]
    fn erigon_header_checks() {
        let f = facts();
        let h = |v: &[&str]| {
            let v: Vec<String> = v.iter().map(|s| (*s).to_owned()).collect();
            erigon_headers(&f, &v, 1_010)
        };
        let a = h(&["synced", "check_block100", "max_seconds_behind20"]);
        assert_eq!(a.0, 200);
        assert_eq!(
            body(&a),
            json!({"synced": "HEALTHY", "min_peer_count": "DISABLED", "check_block": "HEALTHY", "max_seconds_behind": "HEALTHY"})
        );
        let a = h(&["min_peer_count1", "check_block101", "max_seconds_behind5"]);
        assert_eq!(a.0, 500);
        let b = body(&a);
        assert_eq!(
            b["min_peer_count"],
            "ERROR: not enough peers: 0 (minimum 1)"
        );
        assert_eq!(
            b["check_block"],
            "ERROR: no known block with number 101 (65 hex)"
        );
        assert_eq!(
            b["max_seconds_behind"],
            "ERROR: timestamp too old: got ts: 1000, need: 1005"
        );
        assert_eq!(
            body(&h(&["max_seconds_behind-1"]))["max_seconds_behind"],
            "ERROR: bad header value"
        );
    }

    #[test]
    fn erigon_body_checks() {
        let f = facts();
        let a = erigon_body(&f, b"");
        assert_eq!(a.0, 500);
        assert_eq!(
            body(&a)["healthcheck_query"],
            "ERROR: unexpected end of JSON input"
        );
        let a = erigon_body(&f, br#"{"min_peer_count":0,"known_block":"0x64"}"#);
        assert_eq!(
            (a.0, body(&a)),
            (
                200,
                json!({"healthcheck_query": "HEALTHY", "min_peer_count": "HEALTHY", "check_block": "HEALTHY"})
            )
        );
        assert_eq!(erigon_body(&f, br#"{"known_block":"0x65"}"#).0, 500);
    }

    #[test]
    fn paths_and_query() {
        assert!(is_path("/HEALTH") && is_path("/readiness") && !is_path("/"));
        assert_eq!(query_param(Some("a=1&minPeers=3"), "minPeers"), Some("3"));
    }
}
