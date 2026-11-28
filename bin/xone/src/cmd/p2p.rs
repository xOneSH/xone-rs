//! `xone p2p key generate|enode` and `xone p2p bootnode` (issue #178). The work is
//! `xone_node::p2p`; this reads the flags and prints.

use std::{net::SocketAddr, path::Path, process::ExitCode, sync::Arc};

use clap::ArgMatches;
use xone_node::p2p;

use super::fail;

fn arg<'a>(m: &'a ArgMatches, k: &str) -> &'a str {
    m.get_one::<String>(k).map_or("", String::as_str)
}

fn port(m: &ArgMatches, k: &str) -> Result<u16, String> {
    arg(m, k).parse().map_err(|_| format!("--{k}: not a port"))
}

pub fn p2p(m: &ArgMatches) -> ExitCode {
    let run = || -> Result<(), String> {
        match m.subcommand() {
            Some(("key", k)) => match k.subcommand() {
                Some(("generate", s)) => {
                    let key = p2p::generate_key()?;
                    p2p::write_key(Path::new(arg(s, "out")), &key)?;
                    println!(
                        "{}",
                        p2p::enode_url(&key, [127, 0, 0, 1].into(), 30303, 30303)
                    );
                    Ok(())
                }
                Some(("enode", s)) => {
                    let key = p2p::read_key(Path::new(arg(s, "nodekey")))?;
                    let ip = arg(s, "ip")
                        .parse()
                        .map_err(|_| "--ip: not an IP address")?;
                    let tcp = port(s, "port")?;
                    let udp = if s.get_one::<String>("discport").is_some() {
                        port(s, "discport")?
                    } else {
                        tcp
                    };
                    println!("{}", p2p::enode_url(&key, ip, tcp, udp));
                    Ok(())
                }
                _ => Err("p2p key: generate or enode".into()),
            },
            Some(("bootnode", s)) => {
                let key = p2p::read_key(Path::new(arg(s, "nodekey")))?;
                let addr: SocketAddr = arg(s, "addr")
                    .parse()
                    .map_err(|_| "--addr: ip:port expected")?;
                let sock =
                    std::net::UdpSocket::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
                let bound = sock.local_addr().map_err(|e| e.to_string())?;
                let ip = if bound.ip().is_unspecified() {
                    [127, 0, 0, 1].into()
                } else {
                    bound.ip()
                };
                println!("{}", p2p::enode_url(&key, ip, bound.port(), bound.port()));
                p2p::bootnode(key, sock, Arc::default())
            }
            Some(("check", s)) => check(s),
            Some((w @ ("header" | "body"), s)) => fetch(s, w == "body"),
            _ => Err("p2p: key, check or bootnode".into()),
        }
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

/// `xone p2p check` (#660): the listed peers, a network's seeds and a datadir's peer files.
fn check(s: &ArgMatches) -> Result<(), String> {
    let mut targets: Vec<String> = s
        .get_many::<String>("enode")
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    if let Some(n) = s.get_one::<String>("network") {
        let n = n
            .parse::<xone_chainspec::Network>()
            .map_err(|e| e.to_string())?;
        targets.extend(xone_node::bootnodes::of(n).into_iter().map(str::to_owned));
    }
    if let Some(d) = s.get_one::<String>("datadir") {
        for f in ["static-nodes.json", "trusted-nodes.json"] {
            let list = xone_node::enode::read_peer_file(&Path::new(d).join(f))
                .map_err(|e| format!("{d}/{f}: {e}"))?;
            targets.extend(list.iter().map(ToString::to_string));
        }
    }
    targets.dedup();
    if targets.is_empty() {
        return Err("p2p check: no peers: give enode URLs, --network or --datadir".into());
    }
    let secs: u64 = arg(s, "timeout")
        .parse()
        .map_err(|_| "--timeout: whole seconds expected")?;
    let res = xone_node::peercheck::check(&targets, std::time::Duration::from_secs(secs.max(1)))?;
    let ok = res.iter().filter(|(_, o)| o.is_ok()).count();
    for (t, o) in &res {
        println!("{}  {t}", o.describe());
    }
    println!("{ok} of {} peers usable", res.len());
    if ok == 0 {
        return Err("p2p check: no usable peer".into());
    }
    Ok(())
}

/// #2690 `xone p2p header|body`: one block's header or body as a named peer serves it.
fn fetch(s: &ArgMatches, body: bool) -> Result<(), String> {
    use alloy_primitives::hex;
    use serde_json::json;
    let (spec, genesis) = if let Some(c) = s.get_one::<String>("chain") {
        let n = c
            .parse::<xone_chainspec::EthereumNetwork>()
            .map_err(|e| e.to_string())?;
        (
            n.spec().map_err(|e| e.to_string())?,
            n.genesis().map_err(|e| e.to_string())?,
        )
    } else {
        let n = s
            .get_one::<String>("network")
            .map_or("mainnet", String::as_str)
            .parse::<xone_chainspec::Network>()
            .map_err(|e| e.to_string())?;
        (n.spec(), n.genesis().map_err(|e| e.to_string())?)
    };
    let g = genesis.to_header(&spec).map_err(|e| e.to_string())?;
    let b = arg(s, "block");
    let origin = if b.starts_with("0x") && b.len() == 66 {
        xone_node::peercheck::Origin::Hash(b.parse().map_err(|_| "block: not a 32-byte hash")?)
    } else {
        xone_node::peercheck::Origin::Number(b.parse().map_err(|_| "block: a number or a 0x hash")?)
    };
    let secs: u64 = arg(s, "timeout")
        .parse()
        .map_err(|_| "--timeout: whole seconds expected")?;
    let f = xone_node::peercheck::fetch(
        arg(s, "enode"),
        &spec,
        &g,
        origin,
        body,
        std::time::Duration::from_secs(secs.max(1)),
    )?;
    let h = &f.header;
    let rlp = s.get_flag("rlp");
    let mut out = json!({
        "peer": f.addr.to_string(),
        "eth": f.version,
        "millis": f.millis,
        "hash": h.hash(),
        "number": h.number,
    });
    if let Some(bd) = &f.body {
        out["transactions"] = bd
            .transactions
            .iter()
            .map(|t| format!("0x{}", hex::encode(&t.0)))
            .collect();
        out["uncles"] = bd.uncles.iter().map(|u| json!(u.hash())).collect();
        out["withdrawals"] = bd
            .withdrawals
            .as_ref()
            .map_or(serde_json::Value::Null, |w| {
                w.iter()
                    .map(|x| format!("0x{}", hex::encode(&x.0)))
                    .collect()
            });
    } else {
        out["header"] = json!({
            "parentHash": h.parent_hash,
            "sha3Uncles": h.uncle_hash,
            "miner": h.coinbase,
            "stateRoot": h.state_root,
            "transactionsRoot": h.tx_root,
            "receiptsRoot": h.receipt_root,
            "difficulty": h.difficulty,
            "gasLimit": h.gas_limit,
            "gasUsed": h.gas_used,
            "timestamp": h.timestamp,
            "extraData": format!("0x{}", hex::encode(&h.extra_data)),
            "mixHash": h.mix_digest,
            "baseFeePerGas": h.base_fee,
            "withdrawalsRoot": h.withdrawals_hash,
            "blobGasUsed": h.blob_gas_used,
            "excessBlobGas": h.excess_blob_gas,
            "parentBeaconBlockRoot": h.parent_beacon_root,
            "requestsHash": h.requests_hash,
            "validators": format!("0x{}", hex::encode(&h.validators)),
            "validator": format!("0x{}", hex::encode(&h.validator)),
            "penalties": format!("0x{}", hex::encode(&h.penalties)),
        });
    }
    if rlp {
        out["rlp"] = json!(format!("0x{}", hex::encode(alloy_rlp::encode(h))));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}
