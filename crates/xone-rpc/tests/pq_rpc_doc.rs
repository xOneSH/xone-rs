#![cfg(feature = "pq-devnet")]
#![allow(clippy::expect_used)] // registry construction failures should fail the test

#[test]
fn served_pq_methods_have_reference_sections() {
    let namespaces = ["eth", "xdc", "xdpos"].map(str::to_owned);
    let registry = xone_rpc::policy::registry(&namespaces).expect("known namespaces");
    let page = include_str!("../../../docs/rpc/pq.md");
    let methods: Vec<_> = registry
        .names()
        .into_iter()
        .filter(|name| {
            name.starts_with("eth_getPq") || matches!(*name, "XDPoS_getPqSchedule" | "xdc_pqPolicy")
        })
        .collect();
    assert!(
        methods.len() >= 5,
        "missing PQ methods from registry: {methods:?}"
    );
    for name in methods {
        let heading = format!("## `{name}`");
        assert!(
            page.lines().any(|line| line == heading),
            "{name} has no reference section"
        );
    }
}
