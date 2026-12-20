//! The shipped Grafana dashboards and Prometheus alert rules name only metric
//! families the node exports: every `xone_*` name in `ops/grafana/xone-overview.json`,
//! `ops/grafana/dashboards/*.json` and `ops/prometheus/alerts.yml` must have a `# TYPE` line in
//! [`encode`]'s output.

use std::collections::BTreeSet;

use xone_node::observe::metrics::{encode, QueueStat, Snapshot};

fn exported() -> BTreeSet<String> {
    let s = Snapshot {
        head_number: Some(1),
        rpc_in_flight: vec![("c1", 0)],
        queues: vec![QueueStat {
            id: "Q1",
            ..QueueStat::default()
        }],
        // series a node emits only when it has the thing: an MDBX store, /proc, a cgroup
        db_readers: Some(xone_db::mdbx::ReaderStats {
            open: 1,
            max: 126,
            oldest: None,
            lag_txns: 1,
            slots_all: 2,
            freelist_bytes: 4096,
        }),
        db_tables: vec![("HashedAccounts", 1, 4096)],
        caches: vec![("signer_recovery", 1, 1)],
        stages: vec![("headers", 1, 0)],
        // a chain that schedules Bogota
        hegota: Some(xone_node::observe::metrics::HegotaCounts::default()),
        process: xone_node::observe::process::ProcessStats {
            disk_read_bytes: Some(1),
            disk_write_bytes: Some(1),
            cgroup_memory_bytes: Some(1),
            cgroup_memory_limit_bytes: Some(2),
            ..Default::default()
        },
        ..Snapshot::default()
    };
    encode(&s)
        .lines()
        .filter_map(|l| l.strip_prefix("# TYPE "))
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

fn names_in(text: &str) -> BTreeSet<String> {
    let b = text.as_bytes();
    let mut out = BTreeSet::new();
    let mut i = 0;
    while let Some(off) = text.get(i..).and_then(|t| t.find("xone_")) {
        let start = i + off;
        let boundary = start == 0
            || !b
                .get(start - 1)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
        let mut end = start;
        while b
            .get(end)
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        {
            end += 1;
        }
        if boundary {
            if let Some(n) = text.get(start..end) {
                out.insert(n.to_owned());
            }
        }
        i = end.max(start + 1);
    }
    out
}

fn read(rel: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

/// The dashboard files: the overview and the pack in `ops/grafana/dashboards`.
fn dashboards() -> Vec<String> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ops/grafana/dashboards");
    let mut v: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.ends_with(".json"))
        .map(|n| format!("ops/grafana/dashboards/{n}"))
        .collect();
    v.push("ops/grafana/xone-overview.json".to_owned());
    v.sort();
    v
}

#[test]
fn dashboard_and_alerts_name_only_exported_metrics() {
    let have = exported();
    assert!(have.contains("xone_head_block_age_seconds"), "{have:?}");
    let mut files = dashboards();
    files.push("ops/prometheus/alerts.yml".to_owned());
    for rel in files.iter().map(String::as_str) {
        let used = names_in(&read(rel));
        assert!(!used.is_empty(), "{rel} names no xone_ metric");
        // a histogram family is queried through its `_bucket`, `_sum` and `_count` series
        let missing: Vec<_> = used
            .iter()
            .filter(|n| {
                !have.contains(*n)
                    && !pq_metric_disabled(n)
                    && !["_bucket", "_sum", "_count"]
                        .iter()
                        .any(|s| n.strip_suffix(s).is_some_and(|b| have.contains(b)))
            })
            .collect();
        assert!(
            missing.is_empty(),
            "{rel} names unknown metrics {missing:?}"
        );
    }
}

fn pq_metric_disabled(name: &str) -> bool {
    match name {
        "xone_p2p_peers_by_transport"
        | "xone_p2p_rlpx_handshakes_total"
        | "xone_p2p_rlpx_refusals_total"
        | "xone_p2p_rlpx_downgrade_total" => !cfg!(feature = "rlpx-pq"),
        "xone_p2p_rlpx_mode" | "xone_evm_pq_verify_total" => !cfg!(feature = "pq-devnet"),
        _ => false,
    }
}

#[test]
fn dashboard_is_valid_json_with_panels() {
    let v: serde_json::Value = serde_json::from_str(&read("ops/grafana/xone-overview.json"))
        .unwrap_or_else(|e| panic!("dashboard JSON: {e}"));
    let panels = v
        .get("panels")
        .and_then(|p| p.as_array())
        .map_or(0, Vec::len);
    assert!(panels >= 10, "dashboard has {panels} panels");
    assert_eq!(v.get("uid").and_then(|u| u.as_str()), Some("xone-overview"));
}

/// the pack has the five dashboards, each with panels, a unique uid and the two variables,
/// and every uid is the file name; the xone_snap_* series are on a panel.
#[test]
fn dashboard_pack_has_five_dashboards_with_snap_panels() {
    let files = dashboards();
    assert_eq!(files.len(), 6, "{files:?}"); // the overview and the pack of five
    let mut uids = BTreeSet::new();
    for rel in &files {
        let v: serde_json::Value =
            serde_json::from_str(&read(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        let uid = v["uid"].as_str().unwrap_or_default().to_owned();
        assert!(
            rel.ends_with(&format!("/{uid}.json")),
            "{rel} has uid {uid}"
        );
        assert!(uids.insert(uid), "{rel}: duplicate uid");
        let panels = v["panels"].as_array().map_or(0, Vec::len);
        assert!(panels >= 8, "{rel} has {panels} panels");
        let vars: Vec<_> = v["templating"]["list"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x["name"].as_str())
            .collect();
        assert!(
            vars.contains(&"datasource") && vars.contains(&"instance"),
            "{rel}: {vars:?}"
        );
    }
    let sync = read("ops/grafana/dashboards/xone-sync.json");
    for m in [
        "xone_snap_phase",
        "xone_snap_accounts_total",
        "xone_snap_heal_nodes_total",
        "xone_snap_pivot_moves_total",
        "xone_snap_progress_timestamp_seconds",
        "xone_sync_stage_seconds_total",
    ] {
        assert!(names_in(&sync).contains(m), "xone-sync.json lacks {m}");
    }
}

#[test]
fn alerts_cover_head_age_peers_and_missed_turns() {
    let a = read("ops/prometheus/alerts.yml");
    for m in [
        "xone_head_block_age_seconds",
        "xone_peers",
        "xone_missed_eligible_turns_total",
    ] {
        assert!(names_in(&a).contains(m), "alerts.yml lacks {m}");
    }
}

/// The client-comparison dashboard parses, uses no `xone_*` series, and every series it queries is
/// named in `docs/ops/client-comparison.md`.
#[test]
fn client_comparison_dashboard_uses_only_documented_series() {
    let text = read("ops/grafana/client-comparison.json");
    let v: serde_json::Value = serde_json::from_str(&text).expect("client-comparison.json");
    assert_eq!(v["uid"].as_str(), Some("client-comparison"));
    let doc = read("docs/ops/client-comparison.md");
    let mut n = 0;
    for expr in v["panels"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|p| p["targets"].as_array().into_iter().flatten())
        .filter_map(|t| t["expr"].as_str())
    {
        assert!(!expr.contains("xone_"), "{expr}");
        for tok in expr.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if ["eth_exe_", "execution_layer_", "namedprocess_", "node_"]
                .iter()
                .any(|p| tok.starts_with(p))
            {
                n += 1;
                // `_bucket`, `_sum` and `_count` are documented once, on the histogram family
                let base = tok
                    .strip_suffix("_bucket")
                    .or_else(|| tok.strip_suffix("_sum"))
                    .or_else(|| tok.strip_suffix("_count"))
                    .filter(|b| *b == "execution_layer_request_times")
                    .unwrap_or(tok);
                assert!(doc.contains(base), "{tok} is not named in the doc");
            }
        }
    }
    assert!(n >= 10, "only {n} series found");
}
