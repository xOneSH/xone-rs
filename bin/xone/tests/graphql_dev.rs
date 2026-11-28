//! #172: EIP-1767 GraphQL against a local `xone --dev --graphql` node.

mod fixture;

use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    time::Duration,
};

fn gql(n: &fixture::DevNode, query: &str) -> (u16, serde_json::Value) {
    let hostport = n.http.trim_start_matches("http://").trim_end_matches('/');
    let body = serde_json::json!({ "query": query }).to_string();
    let mut s = TcpStream::connect(hostport).expect("connect graphql");
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    write!(
        s,
        "POST /graphql HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("write graphql");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read graphql");
    let (head, json) = out.split_once("\r\n\r\n").unwrap_or((out.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or(serde_json::Value::Null);
    (status, v)
}

fn hex_field(v: &serde_json::Value, msg: &str) -> String {
    let s = v.as_str().unwrap_or("");
    assert!(s.starts_with("0x"), "{msg}: {v}");
    s.to_owned()
}

#[test]
fn graphql_eip1767_on_a_local_dev_node() {
    let n =
        fixture::DevNode::start("graphql-dev", &["--graphql"]).unwrap_or_else(|e| panic!("{e}"));
    // Keep the head still while we query.
    n.rpc("evm_setAutomine", "[false]");

    let (st, v) = gql(&n, "{block{number} chainID gasPrice syncing}");
    assert_eq!(st, 200, "{v}");
    assert!(
        v.get("errors").is_none() || v["errors"].as_array().is_some_and(|e| e.is_empty()),
        "{v}"
    );
    hex_field(&v["data"]["block"]["number"], "block.number");
    assert_eq!(v["data"]["chainID"], "0x539", "{v}");
    hex_field(&v["data"]["gasPrice"], "gasPrice");
    assert!(v["data"]["syncing"].is_null(), "{v}");

    let (st, v) = gql(&n, "{block{number,gasUsed,gasLimit,hash}}");
    assert_eq!(st, 200, "{v}");
    hex_field(&v["data"]["block"]["gasUsed"], "gasUsed");
    hex_field(&v["data"]["block"]["gasLimit"], "gasLimit");
    let hash = hex_field(&v["data"]["block"]["hash"], "hash");
    assert_eq!(hash.len(), 66, "{v}");

    // The funded --dev account: first key of the test-junk mnemonic (Hardhat / Anvil).
    const ADDR: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
    let q = format!("{{block{{account(address:\"{ADDR}\"){{address balance transactionCount}}}}}}");
    let (st, v) = gql(&n, &q);
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        v["data"]["block"]["account"]["address"]
            .as_str()
            .unwrap_or("")
            .to_lowercase(),
        ADDR.to_lowercase(),
        "{v}"
    );
    hex_field(&v["data"]["block"]["account"]["balance"], "balance");
    hex_field(
        &v["data"]["block"]["account"]["transactionCount"],
        "transactionCount",
    );

    let (st, v) = gql(&n, "{block{ estimateGas(data:{}) }}");
    assert_eq!(st, 200, "{v}");
    hex_field(&v["data"]["block"]["estimateGas"], "estimateGas");

    let (st, v) = gql(&n, "{bleh{number}}");
    assert_eq!(st, 400, "{v}");
    assert!(v.get("data").is_none(), "{v}");
    assert_eq!(
        v["errors"][0]["message"], r#"Cannot query field "bleh" on type "Query"."#,
        "{v}"
    );

    let (st, v) = gql(&n, "{blocks {number}}");
    assert_eq!(st, 400, "{v}");
    assert_eq!(
        v["errors"][0]["message"], "from block number must be specified",
        "{v}"
    );

    let (st, v) = gql(&n, "{blocks(from:0,to:0){number}}");
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["data"]["blocks"][0]["number"], "0x0", "{v}");
}
