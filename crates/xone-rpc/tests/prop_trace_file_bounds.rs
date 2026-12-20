#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! P8 property (trace/debug family): a standard-trace file never passes its byte cap.
//! `debug_standardTraceBlockToFile` streams each transaction through `TraceJsonArray` and
//! `TraceFileWriter`, capped at `file_cap(--rpc.responsebytes)`. For any cap and any sequence
//! of per-transaction traces: bytes written never pass the cap, a success is a valid array of
//! exactly the traces appended, and a refused file leaves nothing on disk.

use proptest::prelude::*;
use serde_json::{json, Value};
use std::time::{Duration, SystemTime};
use xone_rpc::trace_file::{file_cap, TraceFileWriter, TraceJsonArray, FILE_CAP_FACTOR};

fn traces() -> impl Strategy<Value = Vec<Value>> {
    prop::collection::vec("[a-z0-9]{0,40}".prop_map(|s| json!({ "result": s })), 0..12)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn array_never_passes_cap(cap in 0usize..400, vs in traces()) {
        let mut buf = Vec::new();
        let mut kept = Vec::new();
        let built = TraceJsonArray::new(&mut buf, cap);
        let mut ok = built.is_ok();
        if let Ok(mut arr) = built {
            for v in &vs {
                if arr.append(v).is_err() { ok = false; break; }
                kept.push(v.clone());
            }
            if ok { ok = arr.finish().is_ok(); }
        }
        prop_assert!(buf.len() <= cap.max(1), "wrote {} bytes under cap {cap}", buf.len());
        if ok {
            prop_assert_eq!(serde_json::from_slice::<Vec<Value>>(&buf).unwrap(), kept);
        }
    }

    #[test]
    fn file_never_passes_cap_and_refusal_leaves_nothing(
        response_bytes in 0usize..40,
        vs in traces(),
        n in 0u64..u64::MAX,
    ) {
        let cap = file_cap(response_bytes);
        prop_assert_eq!(cap, response_bytes * FILE_CAP_FACTOR);
        let dir = std::env::temp_dir().join(format!("xone-prop-trace-{}-{n}", std::process::id()));
        let stem = "t";
        let path = dir.join("t.json");
        let res = TraceFileWriter::create(&dir, stem, cap).and_then(|mut w| {
            for v in &vs { w.append(v)?; }
            w.finish()
        });
        match res {
            Ok(_) => prop_assert!(std::fs::metadata(&path).unwrap().len() <= u64::try_from(cap).unwrap()),
            Err(_) => prop_assert!(!path.exists(), "refused trace left a file"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// The prune that runs at every file creation touches generated names only. Any
    /// set of foreign `*.json` names, older than 16 generated files, survives a new trace file.
    #[test]
    fn prune_never_removes_a_foreign_json_file(
        foreign in prop::collection::btree_set("[a-z]{1,8}", 1..6),
        n in 0u64..u64::MAX,
    ) {
        let dir = std::env::temp_dir().join(format!("xone-prop-prune-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let at = |s: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(s);
        for f in &foreign {
            let p = dir.join(format!("{f}.json"));
            std::fs::write(&p, b"keep").unwrap();
            std::fs::File::open(&p).unwrap().set_modified(at(1)).unwrap();
        }
        for i in 0..16u64 {
            let p = dir.join(format!("0x{i:064x}-{i}.json"));
            std::fs::write(&p, b"[]").unwrap();
            std::fs::File::open(&p).unwrap().set_modified(at(100 + i)).unwrap();
        }
        let w = TraceFileWriter::create(&dir, &format!("0x{:064x}-99", 99), 64).unwrap();
        w.finish().unwrap();
        for f in &foreign {
            prop_assert!(dir.join(format!("{f}.json")).exists(), "{f}.json was pruned");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
