//! `xone wallet-info` (#720): the public connection descriptor a wallet needs for this node, in
//! the EIP-3085 `wallet_addEthereumChain` shape, after the node's RPC has confirmed it serves the
//! intended chain. A chain id mismatch exports nothing. Credentials (user:password@, query
//! strings, fragments) never enter the descriptor.

use std::{process::ExitCode, time::Duration};

use clap::ArgMatches;
use serde_json::{json, Value};
use xone_chainspec::Network;

use super::wait::{rpc, split_url};

/// `url` without userinfo, query or fragment, and whether anything was removed.
pub fn public_url(url: &str) -> (String, bool) {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let path = path.split(['?', '#']).next().unwrap_or("");
    let clean = format!("{scheme}://{host}{path}");
    let changed = clean != url;
    (clean, changed)
}

/// Name, currency and explorer of a chain id: XDC mainnet and Apothem as published, anything
/// else a local test chain (no explorer, test currency name).
pub fn chain_meta(chain_id: u64) -> (String, Value, Vec<&'static str>) {
    let cur = |name: &str, sym: &str| json!({"name": name, "symbol": sym, "decimals": 18});
    match chain_id {
        50 => (
            "XDC Network".into(),
            cur("XDC", "XDC"),
            vec!["https://xdcscan.com"],
        ),
        51 => (
            "XDC Apothem Network".into(),
            cur("TXDC", "TXDC"),
            vec!["https://testnet.xdcscan.com"],
        ),
        n => (
            format!("xone local chain {n} (test)"),
            cur("Test XDC", "XDC"),
            vec![],
        ),
    }
}

/// The `wallet_addEthereumChain` parameter object.
pub fn descriptor(chain_id: u64, rpc_url: &str) -> Value {
    let (name, currency, explorers) = chain_meta(chain_id);
    let mut v = json!({
        "chainId": format!("{chain_id:#x}"),
        "chainName": name,
        "nativeCurrency": currency,
        "rpcUrls": [rpc_url],
    });
    if !explorers.is_empty() {
        v["blockExplorerUrls"] = json!(explorers);
    }
    v
}

pub fn wallet_info(m: &ArgMatches) -> ExitCode {
    let s = |k: &str| m.get_one::<String>(k).map(String::as_str);
    let run = || -> Result<Value, (u8, String)> {
        let e1 = |e: String| (1, e);
        let local = s("rpc").unwrap_or("http://127.0.0.1:8545");
        let want = match (s("chain-id"), s("network")) {
            (Some(c), _) => c
                .parse::<u64>()
                .map_err(|_| (1, "--chain-id: not a number".into()))?,
            (None, Some(n)) => {
                n.parse::<Network>()
                    .map_err(|e| (1, format!("--network: {e}")))?
                    .spec()
                    .chain_id
            }
            (None, None) => {
                return Err((
                    1,
                    "give --network or --chain-id: the chain the wallet is meant for".into(),
                ))
            }
        };
        let (hp, path) = split_url(local).map_err(e1)?;
        let got = rpc(&hp, &path, "eth_chainId", Duration::from_secs(5)).map_err(e1)?;
        let got = got
            .as_str()
            .and_then(|h| u64::from_str_radix(h.trim_start_matches("0x"), 16).ok())
            .ok_or_else(|| (1, format!("eth_chainId: unexpected answer {got}")))?;
        if got != want {
            return Err((
                2,
                format!(
                    "the node at {} serves chain {got}, not {want}: nothing exported",
                    public_url(local).0
                ),
            ));
        }
        let (url, stripped) = public_url(s("public-url").unwrap_or(local));
        if stripped {
            eprintln!("xone: credentials, query and fragment removed from the exported URL");
        }
        Ok(descriptor(got, &url))
    };
    match run() {
        Ok(d) => {
            println!("{}", serde_json::to_string_pretty(&d).unwrap_or_default());
            eprintln!(
                "add it from a dapp: await window.ethereum.request({{method: \"wallet_addEthereumChain\", params: [{}]}})",
                d
            );
            ExitCode::SUCCESS
        }
        Err((code, e)) => {
            eprintln!("xone: {e}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_names_the_chain_and_never_carries_credentials() {
        assert_eq!(
            public_url("http://user:secret@node.example:8545/rpc?token=abc#x"),
            ("http://node.example:8545/rpc".into(), true)
        );
        assert_eq!(
            public_url("http://127.0.0.1:8545"),
            ("http://127.0.0.1:8545".into(), false)
        );
        let d = descriptor(50, "https://rpc.example");
        assert_eq!(d["chainId"], "0x32");
        assert_eq!(d["nativeCurrency"]["symbol"], "XDC");
        assert_eq!(d["blockExplorerUrls"][0], "https://xdcscan.com");
        let a = descriptor(51, "http://x:8545");
        assert_eq!(a["nativeCurrency"]["symbol"], "TXDC");
        let local = descriptor(551, "http://127.0.0.1:8545");
        assert!(local.get("blockExplorerUrls").is_none());
        assert!(local["chainName"]
            .as_str()
            .unwrap_or_default()
            .contains("test"));
    }
}
