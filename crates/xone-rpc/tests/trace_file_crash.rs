#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]
//! P5, standard-trace files (`trace_file`): a seeded generator
//! runs sequences of {complete write, writer dropped before `finish` (the error and unwind path
//! of a trace call), cap overrun, `write_body`} against a traces directory that also holds files
//! this node did not generate. After every step the directory must hold only complete JSON
//! arrays under generated names, at most `MAX_TRACE_FILES` of them, and every foreign file
//! byte for byte. Revert checks: drop the `Drop` cleanup and a half-written array stays;
//! let `prune_trace_files` take every `*.json` and a foreign file is lost.
//!
//! `XONE_P5_TRACE_SEQS` sets the number of sequences (default 200), `XONE_P5_SEED` the first seed.

use std::{fs, path::Path};

use serde_json::{json, Value};
use xone_rpc::trace_file::{
    is_generated_trace_name, prune_trace_files, write_body, TraceFileWriter, MAX_TRACE_FILES,
};

#[allow(clippy::disallowed_methods)]
fn env(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(d)
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % n.max(1)
    }
}

const FOREIGN: [(&str, &[u8]); 3] = [
    ("keep-me.json", b"{\"mine\":1}"),
    ("0xabc-1.json", b"short hash, not generated"),
    ("notes.txt", b"hello"),
];

fn stem(n: u64, bad: bool) -> String {
    format!("0x{n:064x}-{n}{}", if bad { "-bad" } else { "" })
}

fn check(dir: &Path, ctx: &str) {
    let mut generated = 0;
    for e in fs::read_dir(dir).unwrap().flatten() {
        let name = e.file_name().into_string().unwrap();
        let bytes = fs::read(e.path()).unwrap();
        if is_generated_trace_name(&name) {
            generated += 1;
            let v: Value = serde_json::from_slice(&bytes)
                .unwrap_or_else(|er| panic!("{ctx}: {name} is not complete JSON: {er}"));
            assert!(v.is_array(), "{ctx}: {name} is not an array");
        } else {
            let want = FOREIGN.iter().find(|(n, _)| *n == name);
            let Some((_, body)) = want else {
                panic!("{ctx}: unknown file {name} (an orphan partial file?)");
            };
            assert_eq!(&bytes[..], *body, "{ctx}: foreign {name} changed");
        }
    }
    assert!(generated <= MAX_TRACE_FILES, "{ctx}: {generated} traces");
    for (n, _) in FOREIGN {
        assert!(dir.join(n).exists(), "{ctx}: foreign {n} was deleted");
    }
}

fn one(seed: u64) {
    let mut r = Rng(seed);
    let dir = std::env::temp_dir().join(format!("xone-p5-trace-{}-{seed}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (n, b) in FOREIGN {
        fs::write(dir.join(n), b).unwrap();
    }
    let steps = 5 + r.below(30);
    for i in 0..steps {
        let ctx = format!("seed {seed} step {i}");
        // few distinct stems, so same-stem replacement is exercised
        let st = stem(r.below(24), r.below(2) == 0);
        let txs = r.below(6);
        match r.below(5) {
            0 => {
                let mut w = TraceFileWriter::create(&dir, &st, 1 << 16).unwrap();
                for t in 0..txs {
                    w.append(&json!({"tx": t, "pad": "x".repeat(20)})).unwrap();
                }
                let p = w.finish().unwrap();
                assert!(Path::new(&p).exists());
            }
            // crash: the writer is dropped part way, with some bytes already written
            1 => {
                let mut w = TraceFileWriter::create(&dir, &st, 1 << 16).unwrap();
                for t in 0..txs {
                    w.append(&json!({"tx": t})).unwrap();
                }
                drop(w);
            }
            // cap overrun at the k-th transaction; the caller drops the writer on the error
            2 => {
                let mut w = TraceFileWriter::create(&dir, &st, 40).unwrap();
                for t in 0..txs + 3 {
                    if w.append(&json!({"tx": t, "pad": "yyyyyyyy"})).is_err() {
                        break;
                    }
                }
                drop(w);
            }
            3 => {
                let body = serde_json::to_vec(&json!([{"a": txs}])).unwrap();
                write_body(&dir, &st, &body).unwrap();
            }
            _ => prune_trace_files(&dir, r.below(4) as usize).unwrap(),
        }
        check(&dir, &ctx);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn trace_dir_holds_only_complete_generated_files_after_any_crash_sequence() {
    let first = env("XONE_P5_SEED", 1);
    for s in first..first + env("XONE_P5_TRACE_SEQS", 200) {
        one(s);
    }
}
