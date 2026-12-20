//! One datadir runs under both block-executor engines: a seeded `--dev` chain with transfers
//! is written on revm, reopened on evm2 (the default, and the only engine of a node without
//! `--exec.backend`), written further, and reopened on revm. Heads, block hashes, state roots
//! and balances stay the same across each restart (`docs/ops/exec-backend.md`).
// A build without `evm2-backend` refuses `--exec.backend evm2`, so there is nothing to switch to.
#![cfg(feature = "evm2-backend")]
mod fixture;

use fixture::DevNode;
use serde_json::Value;

const SEED: &[&str] = &["--dev.seed", "engine-switch-fixture", "--dev.period", "1"];
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const SENDER: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";

fn num(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// Sends one transfer of nonce `nonce` to `0xa1..a1` and waits until it is in a block.
fn transfer(n: &DevNode, nonce: u64) {
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(KEY)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let price = u128::from(num(&n.rpc("eth_gasPrice", "[]"))) * 2;
    let to = Some(alloy_primitives::Address::repeat_byte(0xa1));
    let raw = xone_node::build_bench::sign(
        &key,
        n.chain_id,
        nonce,
        None,
        price,
        21_000,
        to,
        &alloy_primitives::Bytes::new(),
    );
    let h = n.rpc(
        "eth_sendRawTransaction",
        &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
    );
    assert!(h.is_string(), "tx {nonce}: {h}\n{}", n.log_tail());
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while num(&n.rpc(
        "eth_getTransactionCount",
        &format!(r#"["{SENDER}","latest"]"#),
    )) <= nonce
    {
        assert!(
            std::time::Instant::now() < end,
            "not mined\n{}",
            n.log_tail()
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// `(head, head hash, head state root, receiver balance)`.
fn view(n: &DevNode) -> (u64, Value, Value, Value) {
    let h = num(&n.rpc("eth_blockNumber", "[]"));
    let b = n.rpc("eth_getBlockByNumber", &format!(r#"["{h:#x}",false]"#));
    let bal = n.rpc(
        "eth_getBalance",
        r#"["0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","latest"]"#,
    );
    (h, b["hash"].clone(), b["stateRoot"].clone(), bal)
}

/// Block `h` as a restart on the other engine must serve it.
fn block(n: &DevNode, h: u64) -> (Value, Value) {
    let b = n.rpc("eth_getBlockByNumber", &format!(r#"["{h:#x}",false]"#));
    (b["hash"].clone(), b["stateRoot"].clone())
}

/// evm2 says so at start-up; revm is silent.
fn engine_line(n: &DevNode, engine: &str) {
    let log = std::fs::read_to_string(n.dir.join("node.log")).unwrap_or_default();
    let says_evm2 = log.contains("block executor runs plain EVM transactions on evm2");
    assert_eq!(
        says_evm2,
        engine == "evm2",
        "start-up on {engine}\n{}",
        n.log_tail()
    );
}

#[test]
fn one_datadir_switches_between_revm_and_evm2_and_back() {
    let with = |engine: &'static str| {
        let mut a = SEED.to_vec();
        a.extend(["--exec.backend", engine]);
        a
    };
    // revm writes blocks 1.. with two transfers
    let n = DevNode::start("switch-a", &with("revm")).unwrap();
    engine_line(&n, "revm");
    transfer(&n, 0);
    transfer(&n, 1);
    let first = view(&n);
    assert!(first.0 >= 2, "head {}\n{}", first.0, n.log_tail());
    assert_eq!(first.3, serde_json::json!("0x2"), "{first:?}");
    let datadir = n.kill_keep();

    // evm2 reopens it: same block, same root, same balance; then writes on
    let b = DevNode::start_in("switch-b", &with("evm2"), Some(&datadir)).unwrap();
    engine_line(&b, "evm2");
    assert_eq!(block(&b, first.0), (first.1.clone(), first.2.clone()));
    assert_eq!(view(&b).3, first.3);
    transfer(&b, 2);
    transfer(&b, 3);
    let second = view(&b);
    assert!(second.0 > first.0);
    assert_eq!(second.3, serde_json::json!("0x4"), "{second:?}");
    assert_eq!(block(&b, first.0), (first.1.clone(), first.2.clone()));
    let datadir = b.kill_keep();

    // revm reopens what evm2 extended
    let c = DevNode::start_in("switch-c", &with("revm"), Some(&datadir)).unwrap();
    engine_line(&c, "revm");
    assert_eq!(block(&c, second.0), (second.1.clone(), second.2.clone()));
    assert_eq!(view(&c).3, second.3);
    assert_eq!(block(&c, first.0), (first.1, first.2));
    let _ = std::fs::remove_dir_all(c.kill_keep());
}
