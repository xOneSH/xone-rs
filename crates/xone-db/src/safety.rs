//! Safety store interface (ADR-010). A separate store from chaindata: it holds
//! the durable signer record. Import and export of the versioned XDC slashing-protection
//! interchange (`xdc-1`) live in `xone_consensus::v2::interchange`; this crate stays the
//! byte store. The CLI is `xone account safety-export` and `safety-import`.
//! The safety store holds the signer's non-reversible record and is never touched by
//! unwind, set-head, restore or snapshot import. The store treats intent and record as opaque
//! bytes; `xone-consensus` owns their encoding.

pub use xone_primitives::{Ack, Loaded, SafetyStore, StoreError};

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
    let reason_escaped = ev
        .reason
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r");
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

/// Undo the `\\`, `\"`, `\n` and `\r` escapes `record_signer_swap` applies to the reason.
/// An older writer never emitted `\n` or `\r`, so its logs read the same.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' {
            match chars.next() {
                Some('n') => '\n',
                Some('r') => '\r',
                other => other.unwrap_or(c),
            }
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

        #[test]
        fn an_old_format_swap_record_still_parses() {
            let dir = std::env::temp_dir().join(format!("xone-swap-old-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let line = format!(
                "{{\"timestamp\":7,\"from\":null,\"to\":\"0x{}\",\"reason\":\"a \\\"q\\\" \\\\n b\"}}\n",
                "aa".repeat(20)
            );
            std::fs::write(dir.join("signer-swaps.log"), line).unwrap();
            let got = read_signer_swaps(&dir).unwrap();
            assert_eq!(got[0].reason, "a \"q\" \\n b");
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_newline_in_the_reason_keeps_the_log_readable() {
            let dir = std::env::temp_dir().join(format!("xone-swap-nl-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let ev = SignerSwapEvent {
                timestamp: 1,
                from: None,
                to: None,
                reason: "a\nb\r\nc".into(),
            };
            record_signer_swap(&dir, &ev).unwrap();
            assert_eq!(read_signer_swaps(&dir).unwrap(), vec![ev]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        proptest::proptest! {
            #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
            #[test]
            fn read_of_record_is_the_event(reason in "(?s).*", ts in 0u64..u64::MAX) {
                use std::sync::atomic::{AtomicU64, Ordering};
                static N: AtomicU64 = AtomicU64::new(0);
                let dir = std::env::temp_dir().join(format!(
                    "xone-swap-prop-{}-{}",
                    std::process::id(),
                    N.fetch_add(1, Ordering::Relaxed)
                ));
                let ev = SignerSwapEvent { timestamp: ts, from: Some([1; 20]), to: None, reason };
                record_signer_swap(&dir, &ev).unwrap();
                let got = read_signer_swaps(&dir).unwrap();
                let _ = std::fs::remove_dir_all(&dir);
                proptest::prop_assert_eq!(got, vec![ev]);
            }
        }
    }
}
