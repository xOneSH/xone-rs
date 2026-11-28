#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! #2336 `--p2p.asmap` through the packaged entry point (`services::build`): a valid map loads, and a
//! file that is missing, empty or not an asmap stops the start with an error that names the flag.

mod common;

use common::scratch;
use xone_node::{datadir, services, Config};

const STAMP: &str = "xOne/v0.0.0-test/linux-x86_64/rustc1";
/// 1.0.0.0/1 is ASN 100, 128.0.0.0/1 is ASN 64512 (the `asmap::build::two_asns` program).
const TWO_ASNS: &str = "fb03ec0fb03fc0fe00fb03ec0fb03fc0fe00fb03ec0fb0fffffeff01008ce5fd0f";

fn build(dir: &std::path::Path, asmap: &std::path::Path) -> Result<services::Built, String> {
    let mut c = Config::default();
    c.set("apothem", "true").unwrap();
    c.datadir = dir.to_owned();
    c.p2p.port = 0;
    c.p2p.no_discover = true;
    c.ipc.disabled = true;
    c.set("p2p.asmap", asmap.to_str().unwrap()).unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    services::build(&c, &marker, spec, &genesis, STAMP).map_err(|e| e.to_string())
}

#[test]
fn a_valid_asmap_loads_and_a_bad_one_stops_the_start() {
    let dir = scratch("p2p-asmap");
    std::fs::create_dir_all(&dir).unwrap();
    let good = dir.join("asmap.dat");
    std::fs::write(&good, alloy_primitives::hex::decode(TWO_ASNS).unwrap()).unwrap();
    let built = build(&dir.join("a"), &good).expect("a valid map loads");
    drop(built);
    let empty = dir.join("empty.dat");
    std::fs::write(&empty, b"").unwrap();
    let junk = dir.join("junk.dat");
    std::fs::write(&junk, [0xffu8; 16]).unwrap();
    for (f, want) in [
        (dir.join("absent.dat"), "absent.dat"),
        (empty, "size 0"),
        (junk, "not an asmap"),
    ] {
        let e = build(&dir.join("b"), &f).err().expect("refused");
        assert!(e.contains("--p2p.asmap") && e.contains(want), "{e}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
