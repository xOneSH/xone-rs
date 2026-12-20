#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! The Rust reader `census88` (built on the `validator_0x88` readers of `xone-state`) and the stdlib reader of
//! `labs/pq/ecrecover_census.py` must agree on one 0x88 fixture: the same voter entries, the owner once, the
//! candidate cap never. The fixture is the one of `ci/tests/test_pq_census.py`, so a change of the slot layout
//! in either reader fails here. Fixture only: no census is run and no number is claimed.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

const PY: &str = r#"
import json, sys
sys.path[:0] = ["ci/tests"]
import test_pq_census as t
T = t.Census("test_key_is_kept_without_a_preimage")
dump = T.dump_0x88(hashed=(sys.argv[1] == "hashed"))
st = t.census.Storage0x88(json.loads(dump[1])["storage"])
open(sys.argv[2], "w").write("\n".join(dump) + "\n")
print(json.dumps([[f"{c:#042x}", f"{v:#042x}", str(a)] for (c, v), a in st.voter_entries().items()]))
"#;

fn fixture(mode: &str, out: &Path) -> BTreeSet<(String, String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let p = Command::new("python3")
        .current_dir(&root)
        .args(["-I", "-c", PY, mode])
        .arg(out)
        .output()
        .expect("python3 runs");
    assert!(p.status.success(), "{}", String::from_utf8_lossy(&p.stderr));
    let rows: Vec<[String; 3]> = serde_json::from_slice(&p.stdout).unwrap();
    rows.into_iter().map(|[c, v, a]| (c, v, a)).collect()
}

fn run(dump: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_census88"))
        .arg(dump)
        .output()
        .unwrap()
}

#[test]
fn rust_and_python_readers_agree_on_the_voter_entries() {
    let dir = std::env::temp_dir().join(format!("census88-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dump = dir.join("dump.jsonl");
    let want = fixture("raw", &dump);
    let o = run(&dump);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let got: BTreeSet<_> = String::from_utf8(o.stdout)
        .unwrap()
        .lines()
        .map(|l| {
            let r: serde_json::Value = serde_json::from_str(l).unwrap();
            let f = |k: &str| r[k].as_str().unwrap().to_string();
            assert_eq!(
                f("owner"),
                format!("{:#042x}", 0xA0u8),
                "owner of the candidate"
            );
            (f("candidate"), f("voter"), f("amount"))
        })
        .collect();
    // owner 600, other voter 300; the owner is listed twice in the fixture and appears once; the cap 999 is absent
    assert_eq!(want.len(), 2);
    assert!(want.iter().any(|(_, v, a)| v.ends_with("a0") && a == "600"));
    assert!(want.iter().any(|(_, v, a)| v.ends_with("b0") && a == "300"));
    assert_eq!(got, want);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn hashed_slots_are_refused() {
    let dir = std::env::temp_dir().join(format!("census88h-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dump = dir.join("dump.jsonl");
    fixture("hashed", &dump);
    let o = run(&dump);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("raw slots are required"));
    std::fs::remove_dir_all(&dir).unwrap();
}
