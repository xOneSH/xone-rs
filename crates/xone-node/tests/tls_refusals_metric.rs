#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `xone_tls_refusals_total{endpoint}`: every endpoint kind is on the scrape at 0 from
//! start-up, so `increase()` has a zero baseline, and one refusal moves its own endpoint from 0 to
//! 1 and no other. One test in its own binary: the refusal counters are process-wide, and nothing
//! else in this process reports a refusal.

use xone_node::observe::metrics::{encode, Snapshot};

const ENDPOINTS: [&str; 7] = [
    "rpc listener",
    "rpc client",
    "kms client",
    "custody listener",
    "observability client",
    "remote signer",
    "other",
];

fn value(out: &str, endpoint: &str) -> Option<u64> {
    let name = format!("xone_tls_refusals_total{{endpoint=\"{endpoint}\"}} ");
    out.lines()
        .find_map(|l| l.strip_prefix(name.as_str())?.parse().ok())
}

#[test]
fn every_endpoint_starts_at_zero_and_one_refusal_moves_only_its_own() {
    let s = Snapshot::default();
    let first = encode(&s);
    for e in ENDPOINTS {
        assert_eq!(value(&first, e), Some(0), "{e} at start-up");
    }
    let alert = std::io::Error::new(std::io::ErrorKind::InvalidData, "received fatal alert");
    xone_tls::Refusals::new().report("rpc listener", &alert, 0);
    let after = encode(&s);
    for e in ENDPOINTS {
        let want = u64::from(e == "rpc listener");
        assert_eq!(value(&after, e), Some(want), "{e} after one refusal");
    }
}
