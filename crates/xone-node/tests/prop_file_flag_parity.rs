#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! P8, file vs flag: a value set through the config file gets the verdict the same value
//! gets through its flag (class). Each row is a flag with a range check in `Config::set`,
//! and the TOML key of the same field.

use proptest::prelude::*;
use xone_node::Config;

/// (flag, TOML table or "", TOML key, read back the field)
type Row = (&'static str, &'static str, &'static str, fn(&Config) -> u64);

const ROWS: [Row; 5] = [
    ("pprof.push.interval", "pprof_push", "interval_secs", |c| {
        c.pprof_push.interval_secs
    }),
    (
        "db.autocompact.interval",
        "",
        "db_autocompact_interval",
        |c| c.db_autocompact_interval,
    ),
    (
        "prune.trigger.cooldown",
        "",
        "prune_trigger_cooldown",
        |c| c.prune_trigger_cooldown,
    ),
    ("snapshot.keep", "", "snapshot_keep", |c| {
        u64::from(c.snapshot_keep)
    }),
    ("db.segment-readers", "sync", "db_segment_readers", |c| {
        u64::try_from(c.sync.db_segment_readers).unwrap()
    }),
];

fn by_flag(flag: &str, v: u64) -> bool {
    let mut c = Config::default();
    c.set(flag, &v.to_string()).is_ok() && c.validate().is_ok()
}

fn by_file(row: &Row, v: u64) -> bool {
    let (_, table, key, read) = row;
    let text = if table.is_empty() {
        format!("{key} = {v}\n")
    } else {
        format!("[{table}]\n{key} = {v}\n")
    };
    match Config::from_toml(&text) {
        Ok(c) => {
            assert_eq!(read(&c), v, "{text} was not read into the field");
            c.validate().is_ok()
        }
        Err(_) => false,
    }
}

fn check(row: &Row, v: u64) {
    assert_eq!(by_flag(row.0, v), by_file(row, v), "{} = {v}", row.0);
}

/// The `[sync]` strings with a flag: (flag, TOML key of `[sync]`).
const SYNC_STRINGS: [(&str, &str); 4] = [
    ("gcmode", "gcmode"),
    ("snap.v2", "snap_v2"),
    ("history.preimages", "preimages"),
    ("db.readahead", "readahead"),
];

/// Every allowed value of the rows above, and near misses of them.
const WORDS: [&str; 14] = [
    "full", "archive", "auto", "on", "off", "all", "required", "Off", "of", "pruned", "some", "",
    "ON", "auto ",
];

fn file_verdict(text: &str) -> bool {
    Config::from_toml(text).is_ok_and(|c| c.validate().is_ok())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn a_file_value_gets_the_flag_verdict(i in 0..ROWS.len(), v in 0u64..10_000) {
        check(&ROWS[i], v);
    }

    /// A `[sync]` string from the config file is accepted exactly when its flag accepts it.
    #[test]
    fn a_file_sync_string_gets_the_flag_verdict(i in 0..SYNC_STRINGS.len(), w in 0..WORDS.len()) {
        let ((flag, key), v) = (SYNC_STRINGS[i], WORDS[w]);
        let mut c = Config::default();
        let flag_ok = c.set(flag, v).is_ok() && c.validate().is_ok();
        let file_ok = file_verdict(&format!("[sync]\n{key} = {v:?}\n"));
        prop_assert_eq!(flag_ok, file_ok, "{} = {:?}", flag, v);
    }

    /// The RPC class caps and the fee cap from the config file get the flag verdict.
    #[test]
    fn file_rpc_limits_get_the_flag_verdict(
        caps in prop::array::uniform3(0u32..4),
        fee in prop_oneof![
            Just(f64::NAN), Just(f64::INFINITY), Just(f64::NEG_INFINITY), Just(-1.0), Just(0.0),
            0.0f64..10.0,
        ],
    ) {
        let flag = format!("{},{},{}", caps[0], caps[1], caps[2]);
        let mut c = Config::default();
        let flag_ok = c.set("rpc.class.concurrency", &flag).is_ok() && c.validate().is_ok();
        let file_ok = file_verdict(&format!(
            "[limits]\nrpc_class_concurrency = [{}, {}, {}]\n",
            caps[0], caps[1], caps[2]
        ));
        prop_assert_eq!(flag_ok, file_ok, "class caps {}", flag);
        let mut c = Config::default();
        let flag_ok = c.set("rpc.txfeecap", &fee.to_string()).is_ok() && c.validate().is_ok();
        // TOML spells the specials nan, inf and -inf
        let toml = if fee.is_nan() {
            "nan".to_owned()
        } else if fee.is_infinite() {
            if fee > 0.0 { "inf" } else { "-inf" }.to_owned()
        } else {
            format!("{fee:?}")
        };
        let file_ok = file_verdict(&format!("[limits]\nrpc_tx_fee_cap = {toml}\n"));
        prop_assert_eq!(flag_ok, file_ok, "fee cap {}", toml);
    }
}

#[test]
fn the_range_edges_get_the_flag_verdict() {
    for row in &ROWS {
        for v in [0, 1, 9, 10, 3600, 3601, 4096, 4097] {
            check(row, v);
        }
    }
}
