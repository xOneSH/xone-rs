//! `xone db ots-index build` indexes a stopped dev datadir offline, with and without call
//! frames, shows progress, and a rerun with the other mode starts over.
mod fixture;

use alloy_primitives::{Address, Bytes};
use fixture::DevNode;

const SEED: &[&str] = &["--dev.seed", "ots-index-build", "--dev.period", "1"];
/// The first developer account of the public test mnemonic and its key.
const SENDER: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

fn build(datadir: &std::path::Path, extra: &[&str]) -> (bool, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["db", "ots-index", "build", "--datadir"])
        .arg(datadir)
        .arg("--genesis")
        .arg(datadir.join("dev/genesis.json"))
        .arg("--chainspec")
        .arg(datadir.join("dev/forks.json"))
        .args(extra)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn db_ots_index_build_indexes_a_stopped_dev_datadir() {
    let n = DevNode::start("ots-build", SEED).unwrap();
    // Automine is on by default. evm_mine only waits until the sealed count
    // advances, so a block already being built can return it without the
    // transaction just submitted; both sends then share one later block.
    assert_eq!(n.rpc("evm_setAutomine", "[false]"), serde_json::json!(true));
    std::thread::sleep(std::time::Duration::from_secs(3));
    let hexnum = |v: serde_json::Value| {
        u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    let chain = hexnum(n.rpc("eth_chainId", "[]"));
    let price = u128::from(hexnum(n.rpc("eth_gasPrice", "[]"))) * 2;
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(KEY)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let sender: Address = SENDER.parse().unwrap();
    let to = Address::repeat_byte(0xa1);
    // nonce 0: a transfer; nonce 1: a creation whose init code returns no code
    let init =
        Bytes::from(alloy_primitives::hex::decode("60016001556002600255600360035500").unwrap());
    let mut sent_in = Vec::new();
    for (i, (to, gas, data)) in [
        (Some(to), 21_000, Bytes::new()),
        (None, 200_000, init.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        let raw = xone_node::build_bench::sign(&key, chain, i as u64, None, price, gas, to, &data);
        let h = n.rpc(
            "eth_sendRawTransaction",
            &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
        );
        assert!(h.is_string(), "tx {i}: {h} {}", n.log_tail());
        n.rpc("evm_mine", "[1]");
        let rec = n.rpc(
            "eth_getTransactionReceipt",
            &format!(r#"["{}"]"#, h.as_str().unwrap()),
        );
        sent_in.push(hexnum(rec["blockNumber"].clone()));
    }
    assert_eq!(sent_in.len(), 2, "expected two receipts, got {sent_in:?}");
    assert_ne!(
        sent_in[0], sent_in[1],
        "sender sends in two blocks: {sent_in:?}"
    );
    n.rpc("evm_mine", "[2]");
    let head = hexnum(n.rpc("eth_blockNumber", "[]"));
    assert!(head >= 4, "head {head}");
    let created = sender.create(1);
    let datadir = n.kill_keep();

    // without call frames: senders and targets only; the created contract is not a `to`
    let (ok, out, err) = build(&datadir, &[]);
    assert!(ok, "{out}{err}");
    assert!(
        out.contains(&format!("covers blocks 1 to {head}")) && out.contains("call frames off"),
        "{out}"
    );
    assert!(
        err.contains(&format!("{head}/{head} blocks (100%)")),
        "progress: {err}"
    );
    let idx = xone_node::ots_index::OtsIndex::open(&datadir, chain, false).unwrap();
    let blocks = |a: Address| idx.blocks(a, head + 1, true, 100, head).unwrap();
    assert_eq!(blocks(sender).len(), 2, "sender sends in two blocks");
    assert_eq!(blocks(to).len(), 1);
    assert!(blocks(created).is_empty(), "{:?}", blocks(created));
    drop(idx);

    // a second run changes nothing and writes no block
    let (ok, out, err) = build(&datadir, &[]);
    assert!(ok, "{out}{err}");
    assert!(out.contains("0 blocks written"), "{out}");

    // call frames on: the mode changed, so the rows are rebuilt, and the creation is found
    let (ok, out, err) = build(&datadir, &["--ots.index.frames"]);
    assert!(ok, "{out}{err}");
    assert!(
        out.contains(&format!("{head} blocks written")) && out.contains("call frames on"),
        "{out}"
    );
    let idx = xone_node::ots_index::OtsIndex::open(&datadir, chain, true).unwrap();
    let hit = idx.blocks(created, head + 1, true, 100, head).unwrap();
    assert_eq!(hit.len(), 1, "{hit:?}");
    assert_eq!(idx.frame_txs(created, hit[0]).unwrap(), vec![0]);
    assert_eq!(
        idx.blocks(sender, head + 1, true, 100, head).unwrap().len(),
        2
    );
    drop(idx);

    // --rebuild starts over even in the same mode
    let (ok, out, err) = build(&datadir, &["--ots.index.frames", "--rebuild"]);
    assert!(ok, "{out}{err}");
    assert!(out.contains(&format!("{head} blocks written")), "{out}");
    let _ = std::fs::remove_dir_all(datadir);
}
