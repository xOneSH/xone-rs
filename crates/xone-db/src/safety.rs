//! Safety store interface (ADR-010). A separate store from chaindata: it holds
//! the durable signer record. Import and export of the versioned XDC slashing-protection
//! interchange (`xdc-1`) live in `xone_consensus::v2::interchange`; this crate stays the
//! byte store. The CLI is `xone account safety-export` and `safety-import`.
//! the signer's non-reversible record and is never touched by unwind, set-head,
//! restore or snapshot import. The store treats intent and record as opaque
//! bytes; `xone-consensus` owns their encoding.

/// Proof that the pair was durable (fsync of file and directory returned) before
/// this value was made. `seq` is the store's own write counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ack {
    pub seq: u64,
}

/// The last persisted pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    pub intent: Vec<u8>,
    pub record: Vec<u8>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    /// A write or sync failed. The caller must stop signing until restart (ADR-005 section 9).
    #[error("safety store I/O failure")]
    Io,
    /// A store file exists but holds no valid slot. Never treated as an empty store.
    #[error("safety store corrupt")]
    Corrupt,
    /// The record file is gone but the producer left a history: a fresh record would be a lowered
    /// one (ADR-010 section 4). Restore the directory or run the signer init.
    #[error("safety record missing while the producer has a history")]
    Missing,
}

pub trait SafetyStore {
    /// `None` only for a store that was never written. Any record returned has
    /// been synced by the load itself, so a record that was only in the page
    /// cache after a crash is made durable before the signer relies on it.
    fn load(&mut self) -> Result<Option<Loaded>, StoreError>;
    /// Write intent and record as one unit, then sync. Returns only after the sync.
    fn persist_intent(&mut self, intent: &[u8], record: &[u8]) -> Result<Ack, StoreError>;
}

/// One runtime signer identity transition recorded beside the safety store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerSwapEvent {
    pub timestamp: u64,
    pub from: Option<[u8; 20]>,
    pub to: Option<[u8; 20]>,
    pub reason: String,
}

fn hex_opt(a: Option<[u8; 20]>) -> String {
    match a {
        None => "null".to_owned(),
        Some(bytes) => {
            let mut s = String::with_capacity(44);
            s.push_str("\"0x");
            for b in bytes {
                use std::fmt::Write;
                let _ = write!(&mut s, "{b:02x}");
            }
            s.push('"');
            s
        }
    }
}

fn parse_addr_field(line: &str, key: &str) -> Option<Option<[u8; 20]>> {
    let needle = format!("\"{key}\":");
    let rest = line.split_once(&needle)?.1.trim_start();
    if rest.starts_with("null") {
        return Some(None);
    }
    let hex = rest.strip_prefix("\"0x")?;
    let hex = hex.get(..40)?;
    let mut out = [0u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Some(out))
}

/// Append a durable signer swap record to `<dir>/signer-swaps.log` and fsync file and directory.
pub fn record_signer_swap(dir: &std::path::Path, ev: &SignerSwapEvent) -> Result<(), StoreError> {
    use std::io::Write;
    std::fs::create_dir_all(dir).map_err(|_| StoreError::Io)?;
    let path = dir.join("signer-swaps.log");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(&path)
        .map_err(|_| StoreError::Io)?;
    // a crash mid-append leaves an unterminated tail; cut it so the new record starts on its own line
    let mut raw = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut raw).map_err(|_| StoreError::Io)?;
    if raw.last().is_some_and(|b| *b != b'\n') {
        let keep = raw.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        file.set_len(keep as u64).map_err(|_| StoreError::Io)?;
    }
    let reason_escaped = ev.reason.replace('\\', "\\\\").replace('"', "\\\"");
    let line = format!(
        "{{\"timestamp\":{},\"from\":{},\"to\":{},\"reason\":\"{reason_escaped}\"}}\n",
        ev.timestamp,
        hex_opt(ev.from),
        hex_opt(ev.to),
    );
    file.write_all(line.as_bytes())
        .map_err(|_| StoreError::Io)?;
    file.sync_all().map_err(|_| StoreError::Io)?;
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| StoreError::Io)?;
    Ok(())
}

/// Undo the `\\` and `\"` escapes `record_signer_swap` applies to the reason.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' {
            chars.next().unwrap_or(c)
        } else {
            c
        });
    }
    out
}

/// Read all signer swap audit records from `<dir>/signer-swaps.log`.
pub fn read_signer_swaps(dir: &std::path::Path) -> Result<Vec<SignerSwapEvent>, StoreError> {
    let path = dir.join("signer-swaps.log");
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(StoreError::Io),
    };
    // an unterminated last line is a torn append (never acknowledged): skip it, keep the rest strict
    let complete = raw.rfind('\n').map_or("", |i| &raw[..=i]);
    let mut out = Vec::new();
    for line in complete.lines().filter(|l| !l.trim().is_empty()) {
        let ts = line
            .split_once("\"timestamp\":")
            .and_then(|(_, r)| r.split(',').next())
            .and_then(|n| n.trim().parse::<u64>().ok())
            .ok_or(StoreError::Corrupt)?;
        let from = parse_addr_field(line, "from").ok_or(StoreError::Corrupt)?;
        let to = parse_addr_field(line, "to").ok_or(StoreError::Corrupt)?;
        let reason = line
            .split_once("\"reason\":\"")
            .and_then(|(_, r)| r.strip_suffix("\"}"))
            .map(unescape)
            .unwrap_or_default();
        out.push(SignerSwapEvent {
            timestamp: ts,
            from,
            to,
            reason,
        });
    }
    Ok(out)
}

#[cfg(any(test, feature = "fault-injection"))]
pub use mem::{Fault, MemStore};

#[cfg(any(test, feature = "fault-injection"))]
mod mem {
    use super::*;

    /// Where the next `persist_intent` fails. Each is one-shot.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Fault {
        /// Nothing written.
        BeforeWrite,
        /// Written, not synced. A power cycle may keep or drop it.
        AfterWrite,
        /// Sync returned an error. The write may or may not survive.
        FailSync,
        /// Synced, but the caller sees no ack.
        AfterSync,
    }

    /// In-memory store: `durable` survives a power cycle, `pending` may.
    #[derive(Default)]
    pub struct MemStore {
        durable: Option<(u64, Loaded)>,
        pending: Option<(u64, Loaded)>,
        history: Vec<Option<(u64, Loaded)>>,
        fault: Option<Fault>,
    }

    impl MemStore {
        pub fn arm(&mut self, f: Fault) {
            self.fault = Some(f);
        }

        pub fn disarm(&mut self) {
            self.fault = None;
        }

        /// Crash or power loss. `keep_unsynced` decides if an unsynced write reached the device.
        pub fn power_cycle(&mut self, keep_unsynced: bool) {
            if let Some(p) = self.pending.take() {
                if keep_unsynced {
                    self.commit(p);
                }
            }
            self.fault = None;
        }

        /// Number of durable states so far (candidates for a stale backup).
        pub fn history_len(&self) -> usize {
            self.history.len()
        }

        /// Replace the store with an older durable state (stale backup). `None` is a wiped store.
        pub fn restore(&mut self, idx: Option<usize>) {
            self.durable = idx.and_then(|i| self.history[i].clone());
            self.pending = None;
        }

        fn commit(&mut self, p: (u64, Loaded)) {
            self.history.push(Some(p.clone()));
            self.durable = Some(p);
        }
    }

    impl SafetyStore for MemStore {
        fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
            Ok(self.durable.as_ref().map(|d| d.1.clone()))
        }

        fn persist_intent(&mut self, intent: &[u8], record: &[u8]) -> Result<Ack, StoreError> {
            let seq = self.durable.as_ref().map_or(0, |d| d.0) + 1;
            let frame = (
                seq,
                Loaded {
                    intent: intent.to_vec(),
                    record: record.to_vec(),
                },
            );
            match self.fault.take() {
                Some(Fault::BeforeWrite) => Err(StoreError::Io),
                Some(Fault::AfterWrite | Fault::FailSync) => {
                    self.pending = Some(frame);
                    Err(StoreError::Io)
                }
                Some(Fault::AfterSync) => {
                    self.commit(frame);
                    Err(StoreError::Io)
                }
                None => {
                    self.commit(frame);
                    Ok(Ack { seq })
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn faults_and_power_cycle() {
            let mut s = MemStore::default();
            assert_eq!(s.load(), Ok(None));
            assert_eq!(s.persist_intent(b"i1", b"r1"), Ok(Ack { seq: 1 }));
            s.arm(Fault::BeforeWrite);
            assert!(s.persist_intent(b"i2", b"r2").is_err());
            assert_eq!(s.load().unwrap().unwrap().record, b"r1");
            s.arm(Fault::AfterWrite);
            assert!(s.persist_intent(b"i2", b"r2").is_err());
            s.power_cycle(false);
            assert_eq!(s.load().unwrap().unwrap().record, b"r1");
            s.arm(Fault::AfterWrite);
            assert!(s.persist_intent(b"i2", b"r2").is_err());
            s.power_cycle(true);
            assert_eq!(s.load().unwrap().unwrap().record, b"r2");
            s.arm(Fault::AfterSync);
            assert!(s.persist_intent(b"i3", b"r3").is_err());
            assert_eq!(s.load().unwrap().unwrap().record, b"r3");
            s.restore(Some(0));
            assert_eq!(s.load().unwrap().unwrap().record, b"r1");
            s.restore(None);
            assert_eq!(s.load(), Ok(None));
        }

        #[test]
        fn signer_swap_audit_log_round_trips() {
            let dir = std::env::temp_dir().join(format!("xone-swap-log-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            assert!(read_signer_swaps(&dir).unwrap().is_empty());
            let ev1 = SignerSwapEvent {
                timestamp: 1_700_000_000,
                from: None,
                to: Some([0xaa; 20]),
                reason: "xone_setSigner".into(),
            };
            let ev2 = SignerSwapEvent {
                timestamp: 1_700_000_060,
                from: Some([0xaa; 20]),
                to: None,
                reason: "xone_clearSigner".into(),
            };
            record_signer_swap(&dir, &ev1).unwrap();
            record_signer_swap(&dir, &ev2).unwrap();
            let got = read_signer_swaps(&dir).unwrap();
            assert_eq!(got, vec![ev1, ev2]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_torn_swap_log_append_is_dropped_not_fatal() {
            let dir = std::env::temp_dir().join(format!("xone-swap-torn-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let ev1 = SignerSwapEvent {
                timestamp: 1_700_000_000,
                from: None,
                to: Some([0xaa; 20]),
                reason: r#"say "hi" \ bye"#.into(),
            };
            let ev2 = SignerSwapEvent {
                timestamp: 1_700_000_060,
                from: Some([0xaa; 20]),
                to: Some([0xbb; 20]),
                reason: "xone_setSigner".into(),
            };
            record_signer_swap(&dir, &ev1).unwrap();
            {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(dir.join("signer-swaps.log"))
                    .unwrap();
                f.write_all(b"{\"timestamp\":17000000").unwrap();
            }
            assert_eq!(read_signer_swaps(&dir).unwrap(), vec![ev1.clone()]);
            record_signer_swap(&dir, &ev2).unwrap();
            assert_eq!(read_signer_swaps(&dir).unwrap(), vec![ev1, ev2]);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
