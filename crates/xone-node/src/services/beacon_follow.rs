//! `--beacon.light` (#2087): follow the finalized execution block that the beacon sync committee
//! signs, from a beacon API with the light-client endpoints, without a consensus client. Each
//! verified finalized block is handed to engine-sync, the same backfill path the Engine API's
//! `forkchoiceUpdated` takes. The node follows finality (about two epochs behind the head), or
//! with `--beacon.light.head` the signed optimistic head (#2554).

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use alloy_primitives::B256;
use serde_json::Value;
use xone_sync::beacon_light::{verify_bootstrap, Store};

use super::{core::Core, gaprpc::beacon_get_with};
use crate::lifecycle::{Service, ServiceError};

/// #2555: the latest verified finalized beacon root, in the datadir, so a restart starts from it.
const CHECKPOINT_FILE: &str = "beacon-light.checkpoint";

/// The saved checkpoint: `0x<root> <slot>` on one line.
pub(crate) fn load_checkpoint(dir: &std::path::Path) -> Option<([u8; 32], u64)> {
    let text = std::fs::read_to_string(dir.join(CHECKPOINT_FILE)).ok()?;
    let mut it = text.split_whitespace();
    let root: B256 = it.next()?.parse().ok()?;
    let slot = it.next()?.parse().ok()?;
    Some((root.0, slot))
}

/// Writes the checkpoint through a temporary file and a rename, so a crash leaves the old one.
pub(crate) fn save_checkpoint(
    dir: &std::path::Path,
    root: [u8; 32],
    slot: u64,
) -> std::io::Result<()> {
    let tmp = dir.join(format!("{CHECKPOINT_FILE}.tmp"));
    std::fs::write(&tmp, format!("{} {slot}\n", B256::from(root)))?;
    std::fs::rename(tmp, dir.join(CHECKPOINT_FILE))
}

/// Signers needed on an update: two thirds of the 512-member committee.
const MIN_PARTICIPANTS: usize = 342;
const POLL: Duration = Duration::from_secs(12);

pub struct BeaconFollowService {
    core: Arc<Core>,
    url: String,
    checkpoint: String,
    head: bool,
    headers: Vec<String>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl BeaconFollowService {
    pub fn new(
        core: Arc<Core>,
        url: String,
        checkpoint: String,
        head: bool,
        headers: Vec<String>,
    ) -> Self {
        Self {
            core,
            url,
            checkpoint,
            head,
            headers,
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
        }
    }
}

impl Service for BeaconFollowService {
    fn name(&self) -> &str {
        "beacon-follow"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let root: B256 = self.checkpoint.parse().map_err(|_| {
            ServiceError("--beacon.light needs --beacon.checkpoint <0x root>".into())
        })?;
        let (core, url, stop) = (self.core.clone(), self.url.clone(), self.stop.clone());
        let head = self.head;
        let beacon = Beacon::new(&url, self.headers.clone());
        let t = std::thread::Builder::new()
            .name("beacon-follow".into())
            .spawn(move || follow(&core, &beacon, root.0, head, &stop))
            .map_err(|e| ServiceError(e.to_string()))?;
        self.thread = Some(t);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The beacon URLs of `--beacon.light` (#2556): each request goes to the preferred one, then
/// the others in turn; the one that answers becomes preferred. Headers go with every request.
pub(crate) struct Beacon {
    urls: Vec<String>,
    headers: Vec<String>,
    at: std::cell::Cell<usize>,
}

impl Beacon {
    pub(crate) fn new(list: &str, headers: Vec<String>) -> Self {
        let urls = list
            .split(',')
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_owned)
            .collect();
        Self {
            urls,
            headers,
            at: Default::default(),
        }
    }

    /// The host of URL `i`, for logs (a path or query may carry a key).
    fn host(&self, i: usize) -> String {
        self.urls
            .get(i)
            .and_then(|u| crate::observe::wire::parse_target(u, ["https", "http"], "/").ok())
            .map_or_else(|| format!("#{i}"), |t| t.authority())
    }

    pub(crate) fn get(&self, path: &str) -> Result<Value, String> {
        let n = self.urls.len();
        let mut last = "no --beacon.light URL".to_owned();
        for k in 0..n {
            let i = (self.at.get() + k) % n;
            match beacon_get_with(&self.urls[i], path, &self.headers) {
                Ok(v) => {
                    if i != self.at.get() {
                        eprintln!("beacon-follow: now using {}", self.host(i));
                        self.at.set(i);
                    }
                    return Ok(v);
                }
                Err(e) => {
                    if n > 1 {
                        eprintln!("beacon-follow: {} failed: {e}", self.host(i));
                    }
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// The preferred URL served a refused update: the next one is preferred.
    fn rotate(&self) {
        if self.urls.len() > 1 {
            self.at.set((self.at.get() + 1) % self.urls.len());
            eprintln!("beacon-follow: now using {}", self.host(self.at.get()));
        }
    }
}

/// The fork version in force at `slot` from `/eth/v1/config/fork_schedule` (`data` array).
pub(crate) fn fork_version_at(schedule: &Value, slot: u64) -> Option<[u8; 4]> {
    let epoch = slot / 32;
    schedule
        .as_array()?
        .iter()
        .filter(|f| {
            f["epoch"]
                .as_str()
                .and_then(|e| e.parse::<u64>().ok())
                .is_some_and(|e| e <= epoch)
        })
        .filter_map(|f| f["current_version"].as_str())
        .filter_map(|v| alloy_primitives::hex::decode(v).ok()?.try_into().ok())
        .next_back()
}

fn sleep_unless_stopped(stop: &AtomicBool, d: Duration) {
    let end = std::time::Instant::now() + d;
    while !stop.load(Ordering::Relaxed) && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn follow(core: &Core, beacon: &Beacon, flag_root: [u8; 32], head: bool, stop: &AtomicBool) {
    // #2555: a verified checkpoint saved by an earlier run is newer than the flag's; when its
    // bootstrap is no longer served, the flag's root is used
    let saved = load_checkpoint(&core.dir).map(|(r, _)| r);
    let roots: Vec<[u8; 32]> = saved.into_iter().chain([flag_root]).collect();
    let setup = |root: [u8; 32]| -> Result<(Store, [u8; 32], Value), String> {
        let gvr = beacon.get("/eth/v1/beacon/genesis")?["data"]["genesis_validators_root"]
            .as_str()
            .and_then(|s| alloy_primitives::hex::decode(s).ok()?.try_into().ok())
            .ok_or("no genesis_validators_root")?;
        let forks = beacon.get("/eth/v1/config/fork_schedule")?["data"].clone();
        let path = format!(
            "/eth/v1/beacon/light_client/bootstrap/0x{}",
            alloy_primitives::hex::encode(root)
        );
        let boot = beacon.get(&path)?;
        let (h, c) = verify_bootstrap(root, &boot["data"]).map_err(|e| e.to_string())?;
        Ok((Store::new(h, c), gvr, forks))
    };
    let (mut store, gvr, forks) = 'boot: loop {
        for root in &roots {
            match setup(*root) {
                Ok(s) => {
                    eprintln!(
                        "beacon-follow: bootstrapped from {} checkpoint {}",
                        if Some(*root) == saved {
                            "saved"
                        } else {
                            "--beacon.checkpoint"
                        },
                        B256::from(*root)
                    );
                    break 'boot s;
                }
                Err(e) => eprintln!(
                    "beacon-follow: bootstrap from {} failed: {e}",
                    B256::from(*root)
                ),
            }
        }
        sleep_unless_stopped(stop, POLL);
        if stop.load(Ordering::Relaxed) {
            return;
        }
    };
    let hand_off = |s: &Store| {
        let e = &s.finalized.execution;
        eprintln!(
            "beacon-follow: finalized slot {} execution block {} {}",
            s.finalized.beacon.slot,
            e.block_number,
            B256::from(e.block_hash)
        );
        // with a head held, the finalized block is below it: handing it over would pull the
        // head back
        if s.optimistic.is_none() {
            core.engine_request_backfill(B256::from(e.block_hash));
        }
        let root = s.finalized.beacon.hash_tree_root();
        if let Err(err) = save_checkpoint(&core.dir, root, s.finalized.beacon.slot) {
            eprintln!("beacon-follow: checkpoint not saved: {err}");
        }
    };
    hand_off(&store);
    let version = |data: &Value| {
        let slot = data["signature_slot"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        fork_version_at(&forks, slot.saturating_sub(1))
    };
    while !stop.load(Ordering::Relaxed) {
        if store.next_committee().is_none() {
            let path = format!(
                "/eth/v1/beacon/light_client/updates?start_period={}&count=1",
                store.period()
            );
            if let Ok(Value::Array(ups)) = beacon.get(&path) {
                for u in ups {
                    if let Some(v) = version(&u["data"]) {
                        if let Err(e) = store.apply_update(&u["data"], v, gvr, MIN_PARTICIPANTS) {
                            eprintln!("beacon-follow: update refused: {e}");
                            beacon.rotate();
                        }
                    }
                }
            }
        }
        if let Ok(u) = beacon.get("/eth/v1/beacon/light_client/finality_update") {
            let before = store.finalized.beacon.slot;
            match version(&u["data"])
                .map(|v| store.apply_finality_update(&u["data"], v, gvr, MIN_PARTICIPANTS))
            {
                Some(Ok(())) if store.finalized.beacon.slot > before => hand_off(&store),
                Some(Err(e)) => {
                    eprintln!("beacon-follow: finality update refused: {e}");
                    beacon.rotate();
                }
                _ => {}
            }
        }
        if head {
            if let Ok(u) = beacon.get("/eth/v1/beacon/light_client/optimistic_update") {
                match version(&u["data"])
                    .map(|v| store.apply_optimistic_update(&u["data"], v, gvr, MIN_PARTICIPANTS))
                {
                    Some(Ok(true)) => {
                        if let Some(o) = &store.optimistic {
                            let e = &o.execution;
                            eprintln!(
                                "beacon-follow: head slot {} execution block {} {}",
                                o.beacon.slot,
                                e.block_number,
                                B256::from(e.block_hash)
                            );
                            core.engine_request_backfill(B256::from(e.block_hash));
                        }
                    }
                    Some(Err(e)) => {
                        eprintln!("beacon-follow: optimistic update refused: {e}");
                        beacon.rotate();
                    }
                    _ => {}
                }
            }
        }
        sleep_unless_stopped(stop, POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fork_version_is_the_last_scheduled_at_or_before_the_epoch() {
        let s: Value = serde_json::json!([
            {"current_version": "0x50000910", "epoch": "0"},
            {"current_version": "0x60000910", "epoch": "2048"},
            {"current_version": "0x70000910", "epoch": "50688"}
        ]);
        assert_eq!(fork_version_at(&s, 0), Some([0x50, 0, 9, 0x10]));
        assert_eq!(fork_version_at(&s, 2048 * 32 - 1), Some([0x50, 0, 9, 0x10]));
        assert_eq!(fork_version_at(&s, 2048 * 32), Some([0x60, 0, 9, 0x10]));
        assert_eq!(fork_version_at(&s, 4_436_141), Some([0x70, 0, 9, 0x10]));
        assert_eq!(fork_version_at(&serde_json::json!([]), 5), None);
    }

    /// #2556: the first URL refuses the connection, the second answers with the header on the
    /// wire and becomes preferred; a header with a line break is refused before any IO.
    #[test]
    fn a_down_url_fails_over_and_the_header_goes_on_the_wire() {
        use std::io::{Read, Write};
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_url = format!("http://{}", dead.local_addr().unwrap());
        drop(dead);
        let live = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_url = format!("http://{}", live.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = live.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let body = r#"{"data":{"ok":1}}"#;
            write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let b = Beacon::new(
            &format!("{dead_url}, {live_url}"),
            vec!["X-Api-Key: s3cret".into()],
        );
        assert_eq!(b.get("/x").unwrap()["data"]["ok"], 1);
        assert_eq!(b.at.get(), 1, "the answering URL is preferred");
        assert!(server.join().unwrap().contains("\r\nX-Api-Key: s3cret\r\n"));
        let bad = Beacon::new(
            "http://127.0.0.1:9",
            vec!["X-Api-Key: a\r\nHost: evil".into()],
        );
        assert!(bad.get("/x").unwrap_err().contains("not `Name: value`"));
    }

    #[test]
    fn the_checkpoint_survives_a_save_and_garbage_is_not_one() {
        let d = std::env::temp_dir().join(format!("xone-bl-ckpt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap_or_default();
        assert_eq!(load_checkpoint(&d), None);
        save_checkpoint(&d, [7; 32], 4_436_064).unwrap_or_default();
        assert_eq!(load_checkpoint(&d), Some(([7; 32], 4_436_064)));
        save_checkpoint(&d, [8; 32], 4_436_096).unwrap_or_default();
        assert_eq!(load_checkpoint(&d), Some(([8; 32], 4_436_096)));
        std::fs::write(d.join(CHECKPOINT_FILE), "not a root").unwrap_or_default();
        assert_eq!(load_checkpoint(&d), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
